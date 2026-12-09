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
| [agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox) | Sandbox pod lifecycle (claims, templates, warm pools) | Unmodified backend behind boxe CRDs |
| [Agent Substrate](https://github.com/agent-substrate/substrate) | External identity, node tunnel, shared gateway with credential injection | Reimplemented without scale machinery |
| [ate-gress](https://github.com/ate-tooling/ate-gress) | Method/path matcher and offline policy testing | Copied into `internal/pathmatch`, `internal/policy`, `internal/ctl` |
| [cert-manager](https://cert-manager.io) | Issuing and renewing boxe's CA roots | Unmodified prerequisite |

Core constraints:
- **The Guest is hostile.** Nothing inside the VM is an enforcement point.
- **One organisation, Teams as namespaces.** Team members are trusted; hard multi-tenancy is not a goal.
- **Scale:** tens to low hundreds of concurrent Sandboxes, shared gateways rather than per-Sandbox proxies.
- **Kubernetes 1.37+**, where `PodCertificateRequest`, `ClusterTrustBundle`, and `MutatingAdmissionPolicy` are GA.
- **Not supported:** raw TCP/UDP egress, IPv6, protocol-aware rules (MCP/GraphQL), per-program rules, RAM snapshots, VM reuse across Sandboxes, GPU passthrough.

## 2. Components

```
               ┌─────────────── control plane nodes ───────────────┐
               │ agent-sandbox · boxe-controller · boxe-identity   │
               │ boxe-podcert · credential providers (k8s, aws)    │
               └───────────────────────────────────────────────────┘
  Callers                                                       Internet / AWS
     │                                                                ▲
     ▼                                                                │
┌─────────────┐                                               ┌──────────────┐
│ boxe-ingress│  Envoy + ext_proc + cert minter               │ boxe-egress  │
└──────┬──────┘                                               └──────▲───────┘
       │ mTLS CONNECT                                                │ mTLS CONNECT
       │                                                             │ (Sandbox Cert)
┌──────▼───────────────── sandbox node (dedicated, tainted) ─────────┴───────┐
│ boxe-node (DaemonSet, hostNetwork): nftables · Tunnel · DNS · delivery     │
│      ▲ host end of pod veth                                                │
│  ┌───┴─────────────────── Kata pod (microVM) ───────────────────────────┐  │
│  │ Guest: root, dockerd, agent harness                                  │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────────┘
```

| Component | Runs as | Role |
|---|---|---|
| `boxe-node` | DaemonSet on sandbox nodes (privileged, `hostNetwork`) | Enforces host-veth nftables + TCX confinement, runs per-Sandbox Tunnel and DNS relay, delivers ingress, holds Sandbox Certificates in memory, manages the `boxe.dev/not-enforcing` startup taint. |
| `boxe-egress` | Deployment (2+ replicas) | Stock Envoy + `boxe-extproc` (policy engine, LDS matcher server, connection-log reader) + `boxe-certminter` (MITM leaf certs over SDS). |
| `boxe-ingress` | Deployment (2+ replicas) | Stock Envoy + `boxe-ingress-extproc` (`run` authenticates Callers and evaluates IngressPolicies; `certs` mints per-hostname serving certs over SDS). |
| `boxe-identity` | Deployment | Mints Sandbox Certificates and RS256 Sandbox Tokens; serves the OIDC discovery document and JWKS (`api/proto/boxe/identity/v1/`). |
| `boxe-controller` | Deployment | Reconciles `Sandbox`, `SandboxPool`, and `SandboxClass` into agent-sandbox objects; reconciles per-Team `boxe-fence` NetworkPolicies; writes policy/Sandbox status. |
| `boxe-podcert` | Deployment | Signs component `PodCertificateRequest`s (signer `boxe.dev/component-identity`). |
| `boxe-ca publish` | CronJob `boxe-ca-publish` (every minute) | Publishes each CA root from its intermediate Secret into its `ClusterTrustBundle` and merges public + MITM roots into the Guest trust bundle. |
| Credential Providers | Deployments (`boxe-credprovider-k8s`, `boxe-credprovider-aws`) | Resolve Credential URIs over mTLS gRPC (`api/proto/boxe/credprovider/v1/`). Only providers touch secret stores. |
| `boxectl` | CLI | Offline policy `test`/`explain`/`lint`, Sandbox lifecycle commands on the user's kubeconfig, and local web console (`boxectl console`). |

Control plane and gateways run on separate nodes from dedicated, tainted sandbox nodes.

## 3. Identity and CAs

Two tiers, both SPIFFE-shaped without SPIRE:

- **Component identity:** Every boxe pod gets an X.509 certificate via the Kubernetes `PodCertificate` API (`spiffe://<trust-domain>/ns/<ns>/sa/<sa>` plus a pod/node identity extension), signed by `boxe-podcert`. All component-to-component RPCs use mTLS. Sandbox pods are forbidden from mounting `podCertificate` volumes (enforced by admission and `boxe-podcert`).
- **Sandbox identity:** `spiffe://<trust-domain>/ns/<namespace>/sandbox/<name>` (after the `SandboxClaim`, which shares the boxe `Sandbox`'s name). Stable across recreation by name; UIDs (`sandbox`, `claim`, `pod`) in the certificate extension distinguish instances. An unclaimed agent-sandbox Sandbox has no identity and fails closed.
  - `boxe-node` generates a key pair per bound Sandbox pod on its node and calls `MintSandboxCertificate` on `boxe-identity`. `boxe-identity` verifies caller identity, node match, pod binding, allowed `RuntimeClass`, and non-system namespace, then issues a 1 h cert (renewed at 90% wall-clock lifetime).
  - `boxe-egress` verifies the certificate's Sandbox and pod UIDs against live Kubernetes state on every connection. Unclaimed warm-pool VMs get no identity and no egress.
- **Sandbox Tokens:** Short-lived RS256 JWTs (5–60 min) minted by `boxe-identity` (`sub` = Sandbox SPIFFE ID, UIDs claim, single `aud`), requested only by `boxe-egress` and `boxe-credprovider-aws`. Served at `https://boxe-identity-issuer.boxe-system.svc` with a DNS-only TLS cert (`boxe-identity-issuer-tls`) signed by the component CA (publish externally for AWS IAM OIDC).
- **CA hierarchy:** cert-manager manages four CAs (component, Sandbox, ingress serving, egress MITM): each is a 10-year self-signed root (`rotationPolicy: Never`, key stable across renewal) and a 30-day intermediate renewed with a new key 10 days before expiry. Signers read only their intermediate Secret (never roots), cap leaf lifetimes at the intermediate's expiry, and serve leaf + intermediate; verifiers trust only the root, so intermediate renewals need no trust-bundle changes. `boxe-ca-publish` publishes the root `ClusterTrustBundle`s and joins public roots + the MITM root into `boxe.dev:guest-trust:primary`.

## 4. Confinement

Two mechanisms currently run together while boxe transitions to Cilium-based fencing (see [roadmap](roadmap.md)):

### Host-veth confinement (`boxe-node`)
Kata mirrors packets between the pod's `eth0` and the VM TAP with `tc`, bypassing pod-namespace netfilter, and all containers run inside the VM. `boxe-node` enforces on the host end of the pod's veth in the root network namespace (`internal/enforce`, `internal/nodeagent`):
- **Single nftables table (`inet boxe`):** Fixed chains with per-Sandbox maps/sets updated atomically. Unregistered pod interfaces hit a standing drop; system pods are exempt by namespace.
  - **Outbound:** Drop spoofed source IP; redirect TCP to the Sandbox's Tunnel listener and port 53 (TCP/UDP) to its DNS relay; drop everything else (other UDP, ICMP, IPv6).
  - **Inbound:** Allow only replies to redirected connections and ingress deliveries from `boxe-node`'s marked (`0x0b0e`), `SO_BINDTODEVICE`-bound socket; drop everything else.
  - **Node output:** Drop any packet with a Sandbox's source IP.
- **Hardening and tamper checks:** On kernels 6.9+, `inet boxe` uses `owner` + `persist` flags. `boxe-node` verifies the table exactly on kernel netlink events and every 2 s, attaches TCX head (`boxe_head`) and egress (`boxe_to_guest`, checking `skb->priority` `0x0b0e0001`) BPF programs on kernels 6.6+, quarantines pod veths carrying bypass hooks (XDP, ahead-of-head TCX, bridges, upper devices, MPLS input, netdev chains), and re-taints the node (`boxe.dev/not-enforcing:NoSchedule`) on tamper or failure.
- **Pod registration:** `boxe-node` registers a pod only when bound to an identity, running an allowed `RuntimeClass`, outside `kube-system`/`boxe-system`, and (for `Privileged` pods) confirmed via CRI to have `privileged_without_host_devices = true`.
- **Consequences:** Nested Docker containers are confined identically; kubelet cannot reach Sandboxes (exec probes only); `boxe-node` emits `NotAppliedToSandboxes` Warning Events when its TCX head skips CNI `NetworkPolicy` programs.

### Cilium NetworkPolicy fence (Stage 1)
`boxe-controller` creates a `boxe-fence` NetworkPolicy in every Team namespace (`boxe.dev/team: "true"`) limiting pods labelled `boxe.dev/fenced: "true"` to TCP egress to `boxe-egress:8443` and ingress from `boxe-egress`/`boxe-ingress`, then labels the namespace `boxe.dev/fenced: "true"`. Four admission policies (`boxe-fence-*`) stamp `boxe.dev/fenced: "true"` on Sandbox pods at creation, lock it immutable, and restrict NetworkPolicy/Cilium policy writes in Team/fenced namespaces to `boxe-controller`. Cilium runs with `socketLB.hostNamespaceOnly=true` and `endpointRoutes.enabled=true`.

## 5. Egress path and policy engine

1. **DNS:** `boxe-node`'s per-Sandbox DNS relay forwards only names covered by the Sandbox's `EgressPolicy` set; everything else gets `NXDOMAIN` (TTL 0), or `SERVFAIL` when policy/API freshness is unknown.
2. **Tunnel:** Guest TCP is redirected to the Sandbox's Tunnel on `boxe-node`, which opens an mTLS HTTP/2 `CONNECT` to `boxe-egress` presenting the Sandbox Certificate and original IP:port.
3. **Authenticate & classify (`boxe-egress`):** Envoy + `boxe-extproc` verify the Sandbox cert and live UIDs, then inspect the stream's initial bytes:
   - `https` rule: terminate TLS with a 15-minute leaf minted by `boxe-certminter` over SDS, then evaluate each HTTP request.
   - `tlsPassthrough` rule: tunnel opaque bytes (no inspection, no credentials).
   - `http` rule: evaluate cleartext HTTP requests.
   - Everything else: close.
4. **Decide & connect:** Match host, port, method, and path (`internal/policy`, `internal/pathmatch` — malformed/ambiguous paths are denied, never normalised), inject credentials if the rule specifies an effect, and dial the policed hostname directly (never the IP the Guest dialled).

Key Envoy and consistency invariants:
- **Fixed filter chains:** Policy updates push only the internal listener's `filter_chain_matcher` over LDS (keeping open tunnels alive). Every identity/routing filter-state key is included in the connection-pool key, and upstream TLS session resumption is disabled (`max_session_keys: 0`) so SNI sessions never cross hosts.
- **Policy compilation:** Effective policy is the union of selecting `EgressPolicy` objects in the Sandbox's namespace. Rules compile to `(hostPattern, leg, port)` slots; most-specific pattern wins; conflicts (`https` vs `tlsPassthrough`, or conflicting credential effects on one slot) reject every involved policy and deny their hosts. `Audit` rules only apply where no `Enforce` or rejected rule matches and never inject on would-deny.
- **Narrowing resets & freshness:** When a Sandbox's compiled slots narrow, `boxe-node` resets its tunnels immediately and again after `-narrowing-window` (default 90 s). `boxe-node` and both gateways track positive API freshness (`internal/freshness`: active watches + 10 s heartbeat GET, stale after 30 s) and fail closed while stale.
- **Strict policy decoding:** Policy CRDs keep `x-kubernetes-preserve-unknown-fields: true`, and every reader decodes with `policy.Decode` / `ingresspolicy.Decode` so unknown or misspelled fields fail closed as `Invalid`. Fields whose absence widens access are only added in a new API version.

## 6. Credentials and Guest trust

- **Credential Providers:** Rules reference credentials as `boxe-secret://<provider>/<path>`. `boxe-egress` maps `<provider>` using `boxe-install`'s `credentialProviders` setting (pinning each provider's `boxe-system` service account SPIFFE ID) and calls it over mTLS gRPC. `UNAVAILABLE`/`DEADLINE_EXCEEDED` maps to 503; other errors map to 403.
  - **`k8s.boxe.dev` (`boxe-credprovider-k8s`):** Reads Secrets live (no cache), permitted only by admin-owned ConfigMap `boxe-system/boxe-credprovider-k8s-namespace-policy` (default-deny).
  - **`aws.boxe.dev` (`boxe-credprovider-aws`):** Mints a Sandbox Token (`aud: sts.amazonaws.com`), calls `AssumeRoleWithWebIdentity` with the Sandbox name as session name, and caches per `(Sandbox UID, role)`. No Kubernetes RBAC.
- **Effects:** `replaceHeaders` overwrites named headers (never on `TRACE`/`CONNECT`), `resignAwsSigV4` (`internal/sigv4`) re-signs AWS requests (streaming when `x-amz-content-sha256` is present, buffered up to `--sigv4-body-limit` otherwise), `sandboxToken` attaches a 15-minute token for ingress-domain hosts, and `sandboxJwt` injects a Sandbox Token for external audiences.
- **Guest trust bundle:** `boxe-ca-publish` merges `boxe.dev/public-roots` bundles with the MITM root into `ClusterTrustBundle` `boxe.dev:guest-trust:primary`, mounted read-only at `/etc/boxe/trust/ca-bundle.pem` alongside `boxe-mitm.pem` (no init container). Standard trust env vars (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, etc.) point to it. In the base image, `boxe-guest-init` syncs the system store and a world-readable copy in `/run/boxe/trust` for nested containers via a runc wrapper.

## 7. Ingress

All inbound traffic enters through `boxe-ingress` at `<port>-<sandbox>.<namespace>.<ingress-domain>`:
- **Callers:** Person (OIDC browser login via `login.<ingress-domain>` setting a host-only `__Host-` cookie, or OIDC bearer token), Service (component mTLS cert), or Sandbox (Sandbox Token from `boxe-egress`).
- **Delivery:** `boxe-ingress` authenticates the Caller, checks `IngressPolicy` and declared `spec.ports`, strips caller identity headers, sets `boxe-caller`, and opens an mTLS HTTP/2 `CONNECT` to `boxe-node:9444`. `boxe-node` re-checks live binding/UIDs and dials the port from its marked socket. Refusals return a uniform `403 not_allowed` (creators see exact reasons).
- **Serving certs:** Minted on demand per exact hostname (15 min leaves) from a name-constrained ingress CA, bounded by `--max-leaves` (1024) and `--new-name-rate` (1/s, burst 64).
- **Creator stamp:** Admission policies stamp immutable `boxe.dev/creator` from the API requester so `IngressPolicy` `creator` rules work without impersonation.

## 8. Sandboxes, classes, and pools

- **`Sandbox` & `SandboxClass`:** A cluster-scoped, admin-only `SandboxClass` fixes typed pod settings (RuntimeClass, allowed images, resource bounds, security level `NonRoot`/`Root`/`Privileged`, class labels, placement) — never a raw pod template. Using a class requires RBAC `use` in the target namespace (`boxe-sandbox-class-use`). A `Sandbox` spec is immutable and chooses only image/command/args/env/resources within class bounds plus `spec.ports`.
- **Rendering (`internal/sandboxrender`, `internal/sandboxreconcile`):** `boxe-controller` reads the class once and renders a `SandboxTemplate`, an empty `SandboxWarmPool` (both named `boxe-<Sandbox UID>`), and a same-named `SandboxClaim` controlled by the Sandbox. It never adopts pre-existing objects. All agent-sandbox coupling is isolated to `internal/sandboxbinding`, `internal/sandboxrender`, and `internal/sandboxreconcile`.
- **Warm starts (`SandboxPool`):** Renders `{className, replicas}` into a live-tracked `SandboxTemplate` + `SandboxWarmPool` (`Recreate`). Only a Sandbox whose spec is exactly `{className}` claims from a matching pool after verifying live template hash equality.
- **Policy selection:** Policies select on `boxe.dev/class`, class `labels`, and derived `boxe.dev/sandbox` (never set on pods). A `Sandbox` or `SandboxPool` made from a `SandboxClass` is the only way to create a Sandbox; `boxe-backend-writer` blocks anyone other than `boxe-controller` / `agent-sandbox` from writing agent-sandbox objects directly.

## 9. Admission policies, install settings, and observability

- **Admission policies (`deploy/charts/boxe/templates/`):** All run in-process via CEL `ValidatingAdmissionPolicy` / `MutatingAdmissionPolicy` (no webhooks):
  - Pod & fence: `boxe-sandbox-pod`, `boxe-fence-pod-stamp`, `boxe-fence-pod-label`, `boxe-fence-netpol-writers`, `boxe-fence-namespace-label`.
  - Classes, labels & backend: `boxe-sandbox-class-use`, `boxe-backend-writer` (only `boxe-controller` creates templates/warm pools/claims and only `agent-sandbox` writes its Sandboxes), `boxe-sandbox-owner`, `boxe-class-label` (pods), `boxe-sandbox-label` (pods).
  - Creator stamp: `boxe-creator-stamp-boxe-sandbox` (mutating), `boxe-creator-boxe-sandbox`, `boxe-creator-pod` (validating).
  - Node: `boxe-node-own-node-taint`, `boxe-node-certificate-events`.
- **Install settings:** Immutable ConfigMap `boxe-system/boxe-install` supplies `trustDomain`, `ingressDomain`, `ingressAudience`, `sandboxRuntimeClasses`, and `credentialProviders` to every component as required env vars. Authenticated users may `get` it for `boxectl`. See [install settings](../reference/install-settings.md).
- **Observability:** Every enforcement point emits one structured decision event per decision (rate-limited per Sandbox at 100/s burst 1000 with suppression summaries; see [decision events](../reference/decision-events.md)). Prometheus metrics cover decisions, log health, freshness, policy state, and reconciles; optional alert rules live in [`deploy/monitoring/prometheus-rules.yaml`](../../deploy/monitoring/prometheus-rules.yaml).
