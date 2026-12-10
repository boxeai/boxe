---
title: Architecture
weight: 2
description: How boxe works inside, component by component, and the invariants each keeps.
---

# Architecture

How boxe works inside. For user concepts, read [the overview](../overview.md); for guarantees and threat coverage, [security](../security.md). Wire formats and schemas live in the code: [`api/v1alpha1/`](../../api/v1alpha1/), [`api/proto/`](../../api/proto/), and [`deploy/charts/boxe/`](../../deploy/charts/boxe/). Vocabulary is in [`GLOSSARY.md`](../../GLOSSARY.md).

## 1. Building blocks and constraints

| Piece | Role | How used |
|---|---|---|
| [Kata Containers](https://github.com/kata-containers/kata-containers) | MicroVM boundary (`RuntimeClass`) | Unmodified |
| [agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox) | Sandbox pod lifecycle (templates, claims) | Unmodified backend behind boxe CRDs |
| [Agent Substrate](https://github.com/agent-substrate/substrate) | External identity, shared gateway with credential injection | Reimplemented without scale machinery |
| [ate-gress](https://github.com/ate-tooling/ate-gress) | Method/path matcher and offline policy testing | Copied into `internal/pathmatch`, `internal/policy`, `internal/ctl` |
| [cert-manager](https://cert-manager.io) | Issuing and renewing boxe's CA roots | Unmodified prerequisite |

Core constraints:
- **The Guest is hostile.** Nothing inside the VM is an enforcement point.
- **One organisation, namespaces as boundaries.** Namespace users are trusted; hard multi-tenancy is not a goal.
- **Scale:** tens to low hundreds of concurrent Sandboxes, shared gateways rather than per-Sandbox proxies.
- **Kubernetes 1.37+**, where `ClusterTrustBundle` (with projection), `ValidatingAdmissionPolicy`, and `MutatingAdmissionPolicy` are GA.
- **Not supported:** raw TCP/UDP egress, IPv6, protocol-aware rules (MCP/GraphQL), per-program rules, RAM snapshots, VM reuse across Sandboxes, GPU passthrough.

## 2. Components

```
┌─────────────── control plane nodes ───────────────┐
│ agent-sandbox · boxe-controller · boxe-identity   │
│ credential providers (k8s, aws)                   │
└───────────────────────────────────────────────────┘
                                           Internet
                                              ▲
                                              │
                                      ┌──────────────┐
                                      │ boxe-egress  │  ext_proc (:8443 front-end + DNS)
                                      └──────▲───────┘  + loopback Envoy (127.0.0.1:8444)
                                             │ TLS 1.3 + H2 (CONNECT + /dns-query)
                                             │ Bearer token (aud: boxe-egress)
┌────────────── sandbox node (dedicated) ────┴───────────────────────────────┐
│ Cilium boxe-fence NetworkPolicy (egress: TCP 8443 to boxe-egress; ingress: ∅)
│  ┌─────────────────────── Kata pod (microVM) ───────────────────────────┐  │
│  │ Guest (main): root, dockerd, agent harness                           │  │
│  │ boxe-forwarder (native sidecar, NET_ADMIN): VM nftables -> :8443     │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────────┘
```

| Component | Runs as | Role |
|---|---|---|
| `boxe-forwarder` | Native sidecar inside every Sandbox pod (`NET_ADMIN`, never `privileged`, read-only rootfs) | Installs VM-local nftables (`inet boxe_guest`) to transparently redirect Guest TCP and DNS (including nested Docker bridges) over TLS 1.3 + HTTP/2 to `boxe-egress:8443`. Untrusted convenience layer only. |
| `boxe-egress` | Deployment (2+ replicas) | `boxe-extproc` (`:8443` TLS 1.3 + H2 front-end, `TokenReview` + live pod/IP/Sandbox auth, in-process DNS relay, immediate narrowing cancellation, policy engine, LDS matcher server, connection-log reader) + stock Envoy on `127.0.0.1:8444` (mTLS loopback, TLS MITM, HTTP routing) + `boxe-certminter` (MITM leaf certs over SDS). |
| `boxe-identity` | Deployment | Mints RS256 Sandbox Tokens and serves the OIDC discovery document and JWKS (`api/proto/boxe/identity/v1/`). |
| `boxe-controller` | Deployment | Reconciles `Sandbox` and `SandboxClass` into agent-sandbox objects (resolving `boxe-egress`'s ClusterIP for `boxe-forwarder`); reconciles per-namespace `boxe-fence` NetworkPolicies; writes policy/Sandbox status. |
| `boxe ca-publish` | CronJob `boxe-ca-publish` (every minute) | Publishes each CA root from its intermediate Secret into its `ClusterTrustBundle` and merges public + MITM roots into the Guest trust bundle. |
| Credential Providers | Deployments (`boxe-credprovider-k8s`, `boxe-credprovider-aws`) | Resolve Credential URIs over mTLS gRPC (`api/proto/boxe/credprovider/v1/`). Only providers touch secret stores. |
| `boxectl` | CLI | Offline policy `test`/`explain`/`lint`, and Sandbox lifecycle commands and read-only install checks (`doctor`) on the user's kubeconfig. |

All cluster components and the `boxe-forwarder` sidecar share one multi-command server binary and container image (`cmd/boxe`, image `<registry>/boxe:<tag>`), dispatched by subcommand while keeping each workload's Deployment/CronJob, ServiceAccount, RBAC, and volume mounts strictly isolated. Zero boxe DaemonSets run on sandbox nodes. Control plane and gateway run on separate nodes from dedicated, tainted sandbox nodes.

## 3. Identity and CAs

Two tiers, both SPIFFE-shaped without SPIRE:

- **Component identity:** The four mTLS Deployments (`boxe-egress`, `boxe-identity`, `boxe-credprovider-k8s`, `boxe-credprovider-aws`) each get an X.509 certificate (`spiffe://<trust-domain>/ns/boxe-system/sa/<sa>`, 24 h duration, 8 h `renewBefore`) via a cert-manager `Certificate` issued from `Issuer boxe-component-ca-intermediate`, projected alongside `ClusterTrustBundle boxe.ai:component-identity:primary` (`ca.pem`). All component-to-component RPCs (including `boxe-extproc` → loopback Envoy `127.0.0.1:8444`) use mTLS. Sandbox pods are forbidden from mounting `podCertificate` volumes (defense in depth at admission).
- **Sandbox identity:** `spiffe://<trust-domain>/ns/<namespace>/sandbox/<name>` (after the `SandboxClaim`, which shares the boxe `Sandbox`'s name). Stable across recreation by name; UIDs (`sandbox`, `claim`, `pod`) distinguish instances. An unclaimed agent-sandbox Sandbox has no identity and fails closed.
  - `boxe-forwarder` mounts a projected ServiceAccount token (`audience: boxe-egress`, `expirationSeconds: 3600`) and presents it on every HTTP/2 `CONNECT` and `POST /dns-query` to `boxe-egress:8443`.
  - `boxe-egress` verifies the token via Kubernetes `TokenReview` (positive-cached by token SHA-256 for `min(exp, 5m)`) and checks live against its trimmed Pod informer + Sandbox watches that `freshness` is green, `pod.UID == token.podUID`, `pod.Namespace`/`pod.Name` match, `DeletionTimestamp == nil`, `Status.Phase` is active, **`sourceIP == pod.Status.PodIP`**, `RuntimeClassAllowed`, `!InSystemNamespace`, and `sandboxbinding.Compute(...) == Claimed`.
- **Sandbox Tokens:** Short-lived RS256 JWTs (5–60 min) minted by `boxe-identity` (`sub` = Sandbox SPIFFE ID, UIDs claim, single `aud`), requested only by `boxe-egress` and `boxe-credprovider-aws`. `boxe-identity` checks `RuntimeClassAllowed` and `!InSystemNamespace` before minting. Served at `https://boxe-identity-issuer.boxe-system.svc` with a DNS-only TLS cert (`boxe-identity-issuer-tls`) signed by the component CA (publish externally for AWS IAM OIDC).
- **CA hierarchy:** cert-manager manages two CAs (component identity and egress MITM): each is a 10-year self-signed root (`rotationPolicy: Never`, key stable across renewal) and a 30-day intermediate renewed with a new key 10 days before expiry. Signers read only their intermediate Secret (never roots), cap leaf lifetimes at the intermediate's expiry, and serve leaf + intermediate; verifiers trust only the root, so intermediate renewals need no trust-bundle changes. `boxe-ca-publish` publishes the root `ClusterTrustBundle`s (`component-identity`, `egress-mitm`) and joins `boxe.ai/public-roots` + the MITM root into `boxe.ai:guest-trust:primary`.

## 4. Confinement

`boxe-controller` creates a `boxe-fence` NetworkPolicy in every sandbox namespace (`boxe.ai/enabled: "true"`) limiting pods labelled `boxe.ai/fenced: "true"` to TCP egress to `boxe-egress:8443` and denying all ingress (conntrack permits replies), then labels the namespace `boxe.ai/fenced: "true"`. Four admission policies (`boxe-fence-*`) stamp `boxe.ai/fenced: "true"` on Sandbox pods at creation, lock it immutable, and restrict NetworkPolicy/Cilium policy writes in enabled/fenced namespaces to `boxe-controller`.

Cilium enforces `boxe-fence` at the pod boundary (`socketLB.hostNamespaceOnly=true` is required so ClusterIP Services work from Kata VMs). Sandbox nodes require `privileged_without_host_devices = true` on containerd's Kata handler as an install prerequisite before enabling `Privileged` classes.

Inside the VM, `boxe-forwarder` installs VM-local nftables (`inet boxe_guest`) redirecting Guest TCP (including nested Docker bridges via `prerouting`) to a local listener and UDP/TCP `:53` to a local DNS listener, marking its own egress sockets with `SO_MARK 0x0b0e` to avoid loops. Because `boxe-forwarder` runs inside the VM, it is never a security boundary: a Guest that kills or bypasses it can still only reach `boxe-egress:8443` and must still pass `TokenReview` + `sourceIP == pod.Status.PodIP`.

## 5. Egress path and policy engine

1. **Forward (`boxe-forwarder`):** Reads `SO_ORIGINAL_DST` on redirected TCP connections and opens an HTTP/2 `CONNECT <origIP>:<origPort>` stream over TLS 1.3 (ALPN `h2`, pinning `boxe-egress`'s SPIFFE ID against `ca.pem`) with `Proxy-Authorization: Bearer <token>`. Redirected UDP/TCP `:53` queries are sent on the same `:8443` connection via `POST /dns-query` (`Content-Type: application/dns-message`, `Authorization: Bearer <token>`, `X-Boxe-DNS-Transport: udp|tcp`).
2. **Authenticate, DNS, & rate limits (`boxe-extproc` `:8443`):** Enforces pre-auth per-IP connection limits and post-auth per-`podUID` connection/stream/rate limits, runs fail-closed `Authenticator` checks on every stream:
   - `POST /dns-query`: handled in-process by `internal/dnsrelay` (`DecideName` + forwarding to `boxe-egress`'s `/etc/resolv.conf`; `NXDOMAIN` for uncovered names, `SERVFAIL` when stale).
   - `CONNECT`: forwards over loopback mTLS (`127.0.0.1:8444`, verifying `boxe-egress`'s component cert) to Envoy with verified `x-boxe-{identity,sandbox,policy,dialed-port,tunnel-id}` headers, tracking the active stream by `podUID`.
3. **Classify (`boxe-egress` Envoy on `127.0.0.1:8444`):** Copies verified headers into `TRANSITIVE` filter state and routes via `mitm_internal` to `mitm_listener`, inspecting the stream's initial bytes:
   - `https` rule: terminate TLS with a 15-minute leaf minted by `boxe-certminter` over SDS (new hostnames bounded to 100/s and 50,000 live leaves; past either, the handshake fails), then evaluate each HTTP request via `ext_proc`.
   - `tlsPassthrough` rule: tunnel opaque bytes (no inspection, no credentials).
   - `http` rule: evaluate cleartext HTTP requests via `ext_proc`.
   - Everything else: close.
4. **Decide & connect:** Match host, port, method, and path (`internal/policy`, `internal/pathmatch` — malformed/ambiguous paths are denied, never normalised), inject credentials if the rule specifies an effect, and dial the policed hostname directly (never the IP the Guest dialled).

Key Envoy and consistency invariants:
- **Fixed filter chains:** Policy updates push only the internal listener's `filter_chain_matcher` over LDS (keeping open streams alive). Every identity/routing filter-state key is included in the connection-pool key, and upstream TLS session resumption is disabled (`max_session_keys: 0`) so SNI sessions never cross hosts.
- **Policy compilation:** Effective policy is the union of selecting `EgressPolicy` objects in the Sandbox's namespace. Rules compile to `(hostPattern, leg, port)` slots; most-specific pattern wins; conflicts (`https` vs `tlsPassthrough`, or conflicting credential effects on one slot) reject every involved policy and deny their hosts. `Audit` rules only apply where no `Enforce` or rejected rule matches and never inject on would-deny.
- **Immediate narrowing cancellation & freshness:** `boxe-extproc` tracks active `CONNECT` streams per `podUID`; when a Sandbox's compiled slots narrow (non-additive policy change), it cancels all open streams for that Sandbox immediately. `boxe-egress` tracks positive API freshness (`internal/freshness`: active watches + 10 s heartbeat GET, stale after 30 s) and fails closed while stale.
- **Strict policy decoding:** Policy CRDs keep `x-kubernetes-preserve-unknown-fields: true`, and every reader decodes with `policy.Decode` so unknown or misspelled fields fail closed as `Invalid`. Fields whose absence widens access are only added in a new API version.

## 6. Credentials and Guest trust

- **Credential Providers:** Rules reference credentials as `boxe-secret://<provider>/<path>`. `boxe-egress` maps `<provider>` using `boxe-install`'s `credentialProviders` setting (pinning each provider's `boxe-system` service account SPIFFE ID) and calls it over mTLS gRPC. `UNAVAILABLE`/`DEADLINE_EXCEEDED` maps to 503; other errors map to 403.
  - **`k8s.boxe.ai` (`boxe-credprovider-k8s`):** Reads Secrets live (no cache), permitted only by admin-owned ConfigMap `boxe-system/boxe-credprovider-k8s-namespace-policy` (default-deny).
  - **`aws.boxe.ai` (`boxe-credprovider-aws`):** Mints a Sandbox Token (`aud: sts.amazonaws.com`), calls `AssumeRoleWithWebIdentity` with the Sandbox name as session name, and caches per `(Sandbox UID, role)`. No Kubernetes RBAC.
- **Effects:** `replaceHeaders` overwrites named headers (never on `TRACE`/`CONNECT`), `resignAwsSigV4` (`internal/sigv4`) re-signs AWS requests (streaming when `x-amz-content-sha256` is present, buffered up to `--sigv4-body-limit` otherwise), and `sandboxJwt` injects a Sandbox Token for external audiences.
- **Guest trust bundle:** `boxe-ca-publish` merges `boxe.ai/public-roots` bundles with the MITM root into `ClusterTrustBundle` `boxe.ai:guest-trust:primary`, mounted read-only at `/etc/boxe/trust/ca-bundle.pem` alongside `boxe-mitm.pem` (no init container). Standard trust env vars (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, etc.) point to it. In the base image, `boxe-guest-init` syncs the system store and a world-readable copy in `/run/boxe/trust` for nested containers via a runc wrapper.

## 7. Sandboxes and classes

- **`Sandbox` & `SandboxClass`:** A cluster-scoped, admin-only `SandboxClass` fixes typed pod settings (RuntimeClass, allowed images, resource bounds, security level `NonRoot`/`Root`/`Privileged`, class labels, placement) — never a raw pod template. Using a class requires RBAC `use` in the target namespace (`boxe-sandbox-class-use`). A `Sandbox` spec is immutable and chooses only image/command/args/env/resources within class bounds.
- **Rendering (`internal/sandboxrender`, `internal/sandboxreconcile`):** `boxe-controller` reads the class once and renders a `SandboxTemplate` (including the `boxe-forwarder` native sidecar with `boxe-egress`'s resolved ClusterIP), an empty `SandboxWarmPool` (both named `boxe-<Sandbox UID>`), and a same-named `SandboxClaim` controlled by the Sandbox. It never adopts pre-existing objects. All agent-sandbox coupling is isolated to `internal/sandboxbinding`, `internal/sandboxrender`, and `internal/sandboxreconcile`.
- **Policy selection:** Policies select on `boxe.ai/class`, class `labels`, and derived `boxe.ai/sandbox` (never set on pods). A `Sandbox` made from a `SandboxClass` is the only way to create a Sandbox; `boxe-backend-writer` blocks anyone other than `boxe-controller` / `agent-sandbox` from writing agent-sandbox objects directly.

## 8. Admission policies, install settings, and observability

- **Admission policies (`deploy/charts/boxe/templates/`):** All run in-process via CEL `ValidatingAdmissionPolicy` / `MutatingAdmissionPolicy` (no webhooks):
  - Pod & fence: `boxe-sandbox-pod` (allows `projected.sources[].serviceAccountToken` only with `audience == 'boxe-egress'` and `expirationSeconds <= 3600`), `boxe-fence-pod-stamp`, `boxe-fence-pod-label`, `boxe-fence-netpol-writers`, `boxe-fence-namespace-label`.
  - Classes, labels & backend: `boxe-sandbox-class-use`, `boxe-backend-writer` (only `boxe-controller` creates templates/warm pools/claims and only `agent-sandbox` writes its Sandboxes), `boxe-sandbox-owner`, `boxe-class-label` (`boxe.ai/class` on any pod, a class's own `boxe.ai/` labels on Sandbox pods), `boxe-sandbox-label` (pods).
  - CA issuers: `boxe-ca-issuer-guard` (scoped to `boxe-system`; restricts `Certificate`s referencing boxe's CA `Issuer`s to boxe's seven expected certificates with exact issuer, `secretName`, and subject/CA constraints, and restricts `CertificateRequest`s to `system:serviceaccount:cert-manager:cert-manager`).
- **Install settings:** ConfigMap `boxe-system/boxe-install` supplies `trustDomain`, `sandboxRuntimeClasses`, and `credentialProviders` to every component as required env vars. The trust domain is fixed at install (`boxe-install-settings` admission); an upgrade may change the other two, and the components that read them restart. Authenticated users may `get` it for `boxectl`. See [install settings](../reference/install-settings.md).
- **Observability:** Every enforcement point emits one structured decision event per decision (rate-limited per Sandbox at 100/s burst 1000 with suppression summaries; see [decision events](../reference/decision-events.md)). Prometheus metrics cover decisions, log health, freshness, policy state, and reconciles; optional alert rules live in [`deploy/monitoring/prometheus-rules.yaml`](../../deploy/monitoring/prometheus-rules.yaml).
