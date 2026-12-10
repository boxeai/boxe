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
| [Firecracker](https://firecracker-microvm.github.io/) | MicroVM boundary + full memory/state snapshots (`jailer` + `firecracker`) | Unmodified binaries launched by `boxe-runner` in host systemd transient services |
| [Agent Substrate](https://github.com/agent-substrate/substrate) | External identity, shared gateway with credential injection | Reimplemented without scale machinery |
| [ate-gress](https://github.com/ate-tooling/ate-gress) | Method/path matcher and offline policy testing | Copied into `internal/pathmatch`, `internal/policy`, `internal/ctl` |
| [cert-manager](https://cert-manager.io) | Issuing and renewing boxe's CA roots and component certs | Unmodified prerequisite |

Core constraints:
- **The Guest is hostile.** Nothing inside the VM is an enforcement point.
- **One organisation, namespaces as boundaries.** Namespace users are trusted; hard multi-tenancy is not a goal.
- **Scale:** tens to low hundreds of concurrent Sandboxes, shared gateways rather than per-Sandbox proxies.
- **Kubernetes 1.37+**, where `ClusterTrustBundle` (with projection), `ValidatingAdmissionPolicy`, and `MutatingAdmissionPolicy` are GA.
- **Sandbox nodes:** dedicated `x86_64` Linux nodes (`boxe.ai/sandbox-node=true`) with `/dev/kvm`, XFS `reflink=1` for CoW drives and snapshots, and host cgroup v2 (`MemoryMax`).
- **Not supported:** raw TCP/UDP egress, IPv6, protocol-aware rules (MCP/GraphQL), per-program rules, cross-node snapshots, GPU passthrough.

## 2. Components

```
┌─────────────── control plane nodes ───────────────┐
│ boxe-controller · boxe-identity                   │
│ credential providers (k8s, aws)                   │
└───────────────────────────────────────────────────┘
                                           Internet
                                              ▲
                                              │
                                      ┌──────────────┐
                                      │ boxe-egress  │  ext_proc (:8443 front-end + DNS)
                                      └──────▲───────┘  + loopback Envoy (127.0.0.1:8444)
                                             │ component mTLS (boxe-runner-id)
                                             │ + node-bound SA token + channel headers
┌────────────── sandbox node (dedicated) ────┴───────────────────────────────┐
│ boxe-runner DaemonSet (per-VM netns + tap0 + default-deny nftables)        │
│  ├─ Terminator (10.200.0.1:8443 / :53 in VM netns) ───────────────────────┘│
│  ├─ Anchor Pod (UID 65532, deny-all netpol, emptyDir guest.sock)           │
│  └─ Jailed Firecracker microVM (systemd transient scope, MemoryMax)        │
│      ├─ guest-agent (PID 1, vsock exec/logs/fixup, runc container)         │
│      ├─ Guest workload (root, dockerd, kind, agent harness)                │
│      └─ boxe-forwarder --plain (h2c -> 10.200.0.1:8443, zero secrets)      │
└────────────────────────────────────────────────────────────────────────────┘
```

| Component | Runs as | Role |
|---|---|---|
| `boxe-runner` | Privileged DaemonSet on `boxe.ai/sandbox-node=true` nodes (`runAsUser: 0`, `/dev/kvm`, `CAP_NET_ADMIN`, host systemd D-Bus, XFS `/var/lib/boxe`) | Watches Anchor Pods and `SandboxSnapshot` CRs on its node; launches/re-adopts jailed Firecracker microVMs in host systemd transient services (`MemoryMax` cgroup v2); builds OCI-to-ext4 drives inside a confined builder microVM (`umoci` + `mkfs.ext4`); manages XFS `FICLONE` drives and full snapshots; enforces per-VM `netns` + `tap0` + default-deny `nftables`; hosts the per-VM Terminator; bridges `guest.sock` to the Guest over vsock. |
| `boxe-forwarder` | Process inside the Guest (`--plain`) | Installs VM-local nftables (`inet boxe_guest`) to transparently redirect Guest TCP and DNS (including nested Docker and `kind` bridges) over cleartext HTTP/2 (`h2c`) to `10.200.0.1:8443`. Holds zero tokens or credentials; untrusted convenience layer only. |
| `boxe-egress` | Deployment (2+ replicas) | `boxe-extproc` (`:8443` component mTLS + H2 front-end, node-bound `TokenReview` + live node-authorizer + Anchor Pod/Sandbox auth, in-process DNS relay, immediate narrowing cancellation, policy engine, LDS matcher server, connection-log reader) + stock Envoy on `127.0.0.1:8444` (mTLS loopback, TLS MITM, HTTP routing) + `boxe-certminter` (MITM leaf certs over SDS). |
| `boxe-identity` | Optional Deployment (`addons.identity.enabled=true` or with `aws.boxe.ai`) | Mints RS256 Sandbox Tokens and serves the OIDC discovery document and JWKS (`api/proto/boxe/identity/v1/`). |
| `boxe-controller` | Deployment | Reconciles `Sandbox` and `SandboxClass` into zero-privilege Anchor Pods (`boxe.ai/vm-spec` annotation); reconciles `SandboxSnapshot` lifecycle (`boxe.ai/node`, `boxe.ai/runner-snapshot` finalizer, `ClassChanged` refusal); syncs `spec.paused`; writes policy/Sandbox status. |
| `boxe ca-publish` | Deployment `boxe-ca-publish` (1 replica) | Watches each CA's intermediate Secret and `ClusterTrustBundle`s; publishes each CA root into its `ClusterTrustBundle` and merges public + MITM roots into the Guest trust bundle. |
| Credential Providers | `boxe-credprovider-k8s` (+ optional `boxe-credprovider-aws`) | Resolve Credential URIs over mTLS gRPC (`api/proto/boxe/credprovider/v1/`). Only providers touch secret stores. |
| `boxectl` | CLI | Offline policy `test`/`explain`/`lint`, Sandbox lifecycle (`create`, `--from-snapshot`, `snapshot`, `pause`, `resume`, `exec`, `shell`, `logs`, `delete`), and read-only install checks (`doctor`) on the user's kubeconfig. |

All cluster components, the Anchor Pod (`anchor` / `guest-exec`), `boxe-runner`, `guest-agent`, and `boxe-forwarder` share one multi-command Go binary and container image (`cmd/boxe`, image `<registry>/boxe:<tag>`), dispatched by subcommand while keeping each workload's Deployment/DaemonSet, ServiceAccount, RBAC, and volume mounts strictly isolated. Control plane and gateway run on separate nodes from dedicated, tainted sandbox nodes.

## 3. Identity and CAs

Two tiers, both SPIFFE-shaped without SPIRE:

- **Component identity:** The mTLS workloads (`boxe-egress`, `boxe-runner`, `boxe-credprovider-k8s`, plus optional `boxe-identity` and `boxe-credprovider-aws` when enabled) each get an X.509 certificate (`spiffe://<trust-domain>/ns/boxe-system/sa/<sa>`, 24 h duration, 8 h `renewBefore`) via a cert-manager `Certificate` issued from `Issuer boxe-component-ca-intermediate`, projected alongside `ClusterTrustBundle boxe.ai:component-identity:primary` (`ca.pem`). All component-to-component RPCs (including `boxe-runner` → `boxe-egress:8443` and `boxe-extproc` → loopback Envoy `127.0.0.1:8444`) use mTLS. Sandbox Anchor Pods are forbidden from mounting `podCertificate` volumes or ServiceAccount tokens (`automountServiceAccountToken: false`).
- **Sandbox identity:** `spiffe://<trust-domain>/ns/<namespace>/sandbox/<name>`. Stable across recreation by name; UIDs (`sandbox`, `pod`, `instance_uid`) distinguish instances and forks. Identity is bound to the host channel, never to anything inside Guest RAM:
  - Inside the VM, `boxe-forwarder --plain` sends HTTP/2 `CONNECT` and `POST /dns-query` to `10.200.0.1:8443` with zero tokens or credentials.
  - `boxe-runner`'s per-VM Terminator listens on `10.200.0.1:8443` inside that VM's private `netns`, strips any Guest-supplied `X-Boxe-*` headers, and forwards over component mTLS (`boxe-runner-id`) to `boxe-egress:8443` with `boxe-runner`'s node-bound projected ServiceAccount token (`audience: boxe-egress`) and channel metadata (`X-Boxe-Sandbox-Namespace`, `X-Boxe-Sandbox-Name`, `X-Boxe-Sandbox-UID`, `X-Boxe-Instance-UID`, where `instance_uid` is a fresh UUID minted on every boot or snapshot restore).
  - `boxe-egress` verifies the mTLS client SPIFFE ID (`spiffe://<trust-domain>/ns/boxe-system/sa/boxe-runner`), validates the node-bound ServiceAccount token via Kubernetes `TokenReview` (positive-cached by token SHA-256 for `min(exp, 5m)`), extracts `runnerNode` from the token's `nodeName` extra/claim, and checks live against its trimmed Pod informer + Sandbox watches that `freshness` is green, `anchorPod.Spec.NodeName == runnerNode` (**node-authorizer check**, returning `403 node_mismatch` on cross-node impersonation), `DeletionTimestamp == nil`, `Status.Phase` is active, `!InSystemNamespace`, and `sandboxbinding.Compute(...) == Bound`.
- **Sandbox Tokens:** Short-lived RS256 JWTs (5–60 min) minted by `boxe-identity` (`sub` = Sandbox SPIFFE ID, UIDs claim, single `aud`), requested only by `boxe-egress` and `boxe-credprovider-aws`. `boxe-identity` checks `!InSystemNamespace` and live Sandbox state before minting. Served at `https://boxe-identity-issuer.boxe-system.svc` with a DNS-only TLS cert (`boxe-identity-issuer-tls`) signed by the component CA (publish externally for AWS IAM OIDC).
- **CA hierarchy:** cert-manager manages two CAs (component identity and egress MITM): each is a 10-year self-signed root (`rotationPolicy: Never`, key stable across renewal) and a 30-day intermediate renewed with a new key 10 days before expiry. Signers read only their intermediate Secret (never roots), cap leaf lifetimes at the intermediate's expiry, and serve leaf + intermediate; verifiers trust only the root, so intermediate renewals need no trust-bundle changes. `boxe-ca-publish` publishes the root `ClusterTrustBundle`s (`component-identity`, `egress-mitm`) and joins `boxe.ai/public-roots` + the MITM root into `boxe.ai:guest-trust:primary`.

## 4. Confinement

Every Firecracker microVM runs inside a per-VM Linux network namespace (`netns`) created by `boxe-runner` (`internal/runner/fence/`) with a single `tap0` device (`10.200.0.1/30` host, `10.200.0.2/30` Guest, static neighbour entry, owned by jailer UID/GID `10001:10001`) and no veth, no `ip_forward`, and no NAT out of the `netns`.

Host-side `nftables` rules inside the VM's `netns` enforce default-deny:
- Source MAC and IP (`10.200.0.2`) anti-spoofing on `tap0`.
- All IPv6 dropped (including RA/ND).
- ARP permitted only for the `10.200.0.1` ↔ `10.200.0.2` gateway pair.
- Only TCP to `10.200.0.1:8443` and UDP/TCP to `10.200.0.1:53` (the per-VM Terminator) allowed; everything else (including ICMP and lateral traffic to other VMs or host interfaces) dropped.
- Kernel `nftables` and `netns` state persist if `boxe-runner` crashes or restarts, so a runner outage fails closed.

Inside the VM, `boxe-forwarder --plain` installs VM-local nftables (`inet boxe_guest`) redirecting Guest TCP (including nested Docker `docker0` and `kind` bridges via `prerouting`) to a local listener and UDP/TCP `:53` to a local DNS listener, marking its own egress sockets with `SO_MARK 0x0b0e` to avoid loops. Because `boxe-forwarder` runs inside the VM, it is never a security boundary: a Guest that kills or bypasses it can still only reach `10.200.0.1:8443` and `:53`, where the host Terminator enforces channel-bound identity.

Every VM runs as a jailed Firecracker process inside a host systemd transient service with cgroup v2 `MemoryMax` enforcement, chrooted to its per-VM directory. Guest containers run inside the VM under `runc` managed by `guest-agent` (PID 1). OCI image unpacking (`umoci` + `mkfs.ext4`) runs inside a separate confined builder microVM so untrusted image tarballs never unpack on the host.

## 5. Egress path and policy engine

1. **Forward (`boxe-forwarder --plain`):** Reads `SO_ORIGINAL_DST` on redirected TCP connections and opens an HTTP/2 (`h2c`) `CONNECT <origIP>:<origPort>` stream to `10.200.0.1:8443`. Redirected UDP/TCP `:53` queries are sent via `POST /dns-query` (`Content-Type: application/dns-message`, `X-Boxe-DNS-Transport: udp|tcp`).
2. **Terminate (`boxe-runner` Terminator):** Listens on `10.200.0.1:8443` (and `:53`) inside the VM's `netns`, strips any Guest-supplied `X-Boxe-*` headers, attaches the channel's `(namespace, sandbox, sandboxUID, instanceUID)` headers and `boxe-runner`'s node-bound ServiceAccount token, and forwards over a pooled component mTLS HTTP/2 connection to `boxe-egress:8443`.
3. **Authenticate, DNS, & rate limits (`boxe-extproc` `:8443`):** Verifies the runner's mTLS SPIFFE ID, runs node-bound `TokenReview` and the live node-authorizer check (`anchorPod.Spec.NodeName == runnerNode`), enforces per-`podUID` connection/stream/rate limits, and handles each stream fail-closed:
   - `POST /dns-query`: handled in-process by `internal/dnsrelay` (`DecideName` + forwarding to `boxe-egress`'s `/etc/resolv.conf`; `NXDOMAIN` for uncovered names, `SERVFAIL` when stale).
   - `CONNECT`: forwards over loopback mTLS (`127.0.0.1:8444`, verifying `boxe-egress`'s component cert) to Envoy with verified `x-boxe-{identity,sandbox,instance-uid,policy,dialed-port,tunnel-id}` headers, tracking the active stream by `podUID`.
4. **Classify (`boxe-egress` Envoy on `127.0.0.1:8444`):** Copies verified headers into `TRANSITIVE` filter state and routes via `mitm_internal` to `mitm_listener`, inspecting the stream's initial bytes:
   - `https` rule: terminate TLS with a 15-minute leaf minted by `boxe-certminter` over SDS (new hostnames bounded to 100/s and 50,000 live leaves; past either, the handshake fails), then evaluate each HTTP request via `ext_proc`.
   - `tlsPassthrough` rule: tunnel opaque bytes (no inspection, no credentials).
   - `http` rule: evaluate cleartext HTTP requests via `ext_proc`.
   - Everything else: close.
5. **Decide & connect:** Match host, port, method, and path (`internal/policy`, `internal/pathmatch` — malformed/ambiguous paths are denied, never normalised), inject credentials if the rule specifies an effect, and dial the policed hostname directly (never the IP the Guest dialled).

Key Envoy and consistency invariants:
- **Fixed filter chains:** Policy updates push only the internal listener's `filter_chain_matcher` over LDS (keeping open streams alive). Every identity/routing filter-state key is included in the connection-pool key, and upstream TLS session resumption is disabled (`max_session_keys: 0`) so SNI sessions never cross hosts.
- **Policy compilation:** Effective policy is the union of selecting `EgressPolicy` objects in the Sandbox's namespace. Rules compile to `(hostPattern, leg, port)` slots; most-specific pattern wins; conflicts (`https` vs `tlsPassthrough`, or conflicting credential effects on one slot) reject every involved policy and deny their hosts. `Audit` rules only apply where no `Enforce` or rejected rule matches and never inject on would-deny.
- **Immediate narrowing cancellation & freshness:** `boxe-extproc` tracks active `CONNECT` streams per `podUID`; when a Sandbox's compiled slots narrow (non-additive policy change), it cancels all open streams for that Sandbox immediately. `boxe-egress` tracks positive API freshness (`internal/freshness`: active watches + 10 s heartbeat GET, stale after 30 s) and fails closed while stale.
- **Strict policy decoding:** Policy CRDs keep `x-kubernetes-preserve-unknown-fields: true`, and every reader decodes with `policy.Decode` so unknown or misspelled fields fail closed as `Invalid`. Fields whose absence widens access are only added in a new API version.

## 6. Credentials and Guest trust

- **Credential Providers:** Rules reference credentials as `boxe-secret://<provider>/<path>`. `boxe-egress` maps `<provider>` using `boxe-install`'s `credentialProviders` setting (pinning each provider's `boxe-system` service account SPIFFE ID) and calls it over mTLS gRPC. `UNAVAILABLE`/`DEADLINE_EXCEEDED` maps to 503; other errors map to 403.
  - **`k8s.boxe.ai` (`boxe-credprovider-k8s`):** Reads Secrets live (no cache), permitted only by admin-owned ConfigMap `boxe-system/boxe-credprovider-k8s-namespace-policy` (watched live, default-deny, fails closed on parse errors).
  - **`aws.boxe.ai` (`boxe-credprovider-aws`):** Mints a Sandbox Token (`aud: sts.amazonaws.com`), calls `AssumeRoleWithWebIdentity` with the Sandbox name as session name, and caches per `(Sandbox UID, role)`. No Kubernetes RBAC.
- **Effects:** `replaceHeaders` overwrites named headers (never on `TRACE`/`CONNECT`), `resignAwsSigV4` (`internal/sigv4`) re-signs AWS requests (streaming when `x-amz-content-sha256` is present, buffered up to `--sigv4-body-limit` otherwise), and `sandboxJwt` injects a Sandbox Token for external audiences.
- **Guest trust bundle:** `boxe-ca-publish` merges `boxe.ai/public-roots` bundles with the MITM root into `ClusterTrustBundle` `boxe.ai:guest-trust:primary`. The Anchor Pod mounts `boxe.ai:guest-trust:primary` read-only, and `boxe-runner` injects it into the Guest rootfs at `/etc/boxe/trust/ca-bundle.pem` alongside `boxe-mitm.pem`. Standard trust env vars (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, etc.) point to it, and nested containers (Docker/`kind`) receive the trust bundle in `/run/boxe/trust`.

## 7. Sandboxes, classes, snapshots, and pause

- **`Sandbox` & `SandboxClass`:** A cluster-scoped, admin-only `SandboxClass` fixes typed VM settings (allowed images, resource bounds, security level `NonRoot`/`Root`/`Privileged`, class labels, env, disk, readiness, placement) — never a raw pod template. Using a class requires RBAC `use` in the target namespace (`boxe-sandbox-class-use`). A `Sandbox` spec is immutable except for `spec.paused`, and chooses image/command/args/env/resources or `spec.fromSnapshot` within class bounds.
- **Anchor Pod rendering (`internal/sandboxrender`, `internal/sandboxreconcile`):** `boxe-controller` reads the class once and renders a same-named zero-privilege Anchor Pod (`UID 65532`, all capabilities dropped, `automountServiceAccountToken: false`, `boxe.ai/vm-spec` JSON annotation) controlled by the `Sandbox`. The Anchor Pod's `/app anchor` process bridges `kubectl logs` and `boxectl sandbox exec`/`shell` (`/app guest-exec`) over a per-Pod `emptyDir` Unix socket (`guest.sock`) served by `boxe-runner`. `boxe-controller` never adopts pre-existing Pods.
- **Snapshots and forks (`SandboxSnapshot`, `spec.fromSnapshot`):**
  - Creating a `SandboxSnapshot` (`boxsnap`) pauses the source Sandbox's vCPUs on its node, atomically captures Firecracker `vmstate` + full `mem_file` (`PUT /snapshot/create`) and XFS-reflinked (`FICLONE`) rootfs/data drives, resumes the source VM, and marks the snapshot `Ready` with immutable `boxe.ai/node` and `boxe.ai/runner-snapshot` finalizer for GC.
  - Creating a `Sandbox` with `spec.fromSnapshot` pins the Anchor Pod to the snapshot's node (`boxe.ai/node`) and requires the same `SandboxClass` (`ClassChanged` refusal otherwise). `boxe-runner` reflinks the snapshot drives, restores Firecracker (`PUT /snapshot/load` with `MAP_PRIVATE` file backend), mints a fresh `instance_uid` and fresh `netns`/`nftables` fence, and calls `guest-agent`'s `POST /fixup` over vsock (reseeds kernel CRNG via `RNDADDENTROPY`/`RNDRESEEDCRNG`, steps `CLOCK_REALTIME`, bind-mounts a fresh `/proc/sys/kernel/random/boot_id` inside the `runc` container mount namespace, rotates `/etc/machine-id`, and flushes `eth0` ARP) before marking the Anchor Pod ready.
- **Pause and resume (`spec.paused`):** `boxe-controller` mirrors `spec.paused` to an annotation on the Anchor Pod. When `paused: true`, `boxe-runner` immediately closes the VM's Terminator listener (cutting egress), pauses Firecracker vCPUs (`PATCH /vm`), and transitions the Sandbox to `Phase: Paused` while keeping Guest RAM resident; setting `paused: false` re-opens the Terminator and resumes vCPUs.
- **Policy selection:** Policies select on `boxe.ai/class`, class `labels`, and derived `boxe.ai/sandbox` (never set on pods). A `Sandbox` made from a `SandboxClass` is the only way to create a Sandbox; `boxe-sandbox-owner` and `boxe-class-label` block anyone other than `boxe-controller` from creating Sandbox-owned Pods or setting class labels.

## 8. Admission policies, install settings, and observability

- **Admission policies (`deploy/charts/boxe/templates/`):** All run in-process via CEL `ValidatingAdmissionPolicy` / `MutatingAdmissionPolicy` (no webhooks):
  - Anchor Pod & snapshots: `boxe-sandbox-pod` (enforces zero-privilege Anchor Pods: `UID 65532`, no privilege escalation, `automountServiceAccountToken: false`, no `serviceAccountToken` or `podCertificate` volumes), `boxe-runner-snapshot-status` (restricts `SandboxSnapshot` status/node updates to `boxe-runner` and `boxe-controller`).
  - Classes & labels: `boxe-sandbox-class-use`, `boxe-sandbox-owner` (only `boxe-controller` gives a pod a `boxe.ai/` ownerReference), `boxe-class-label` (`boxe.ai/class` on any pod, a class's own `boxe.ai/` labels on Sandbox pods), `boxe-sandbox-label` (pods).
  - CA issuers: `boxe-ca-issuer-guard` (scoped to `boxe-system`; restricts `Certificate`s referencing boxe's CA `Issuer`s to boxe's eight expected certificates — including `boxe-runner-id` — with exact issuer, `secretName`, and subject/CA constraints, and restricts `CertificateRequest`s to `system:serviceaccount:cert-manager:cert-manager`).
- **Install settings:** ConfigMap `boxe-system/boxe-install` supplies `trustDomain` and `credentialProviders` to every component as required env vars. The trust domain is fixed at install (`boxe-install-settings` admission); an upgrade may change `credentialProviders`, and the components that read it restart. Authenticated users may `get` it for `boxectl`. See [install settings](../reference/install-settings.md).
- **Observability:** Every enforcement point emits one structured decision event per decision (rate-limited per Sandbox at 100/s burst 1000 with suppression summaries; see [decision events](../reference/decision-events.md)). Prometheus metrics cover decisions, log health, freshness, policy state, and reconciles; optional alert rules live in [`deploy/monitoring/prometheus-rules.yaml`](../../deploy/monitoring/prometheus-rules.yaml).
