---
title: Design decisions
weight: 3
description: The lasting architectural choices behind boxe, why they were made, and what they trade off.
---

# Design decisions

Lasting architectural choices that shape boxe and would look surprising without their reason. Tactical implementation details belong in commit messages, not here.

## One Helm chart with CRDs in `crds/`

- **Decision:** boxe installs from one Helm chart (`deploy/charts/boxe`), released as `boxe` in `boxe-system` only, with CRDs in `crds/` and plain Envoy configs in `envoy/`.
- **Why:** Helm is standard for Kubernetes and GitOps (Flux, Argo CD), derives shared values like the trust domain into Envoy configs, establishes CRDs before templates, and refuses to delete CRDs on uninstall.
- **Tradeoffs:** Plain `helm upgrade` does not upgrade `crds/` (GitOps tools do; Helm users apply `crds/` first). Fixed `boxe-system` namespace because SPIFFE IDs and admission policies reference it. Init Jobs are hash-named because Job pod templates are immutable.
- **Rejected:** Separate CRD chart (two releases to order), CRDs in `templates/` (uninstall wipes user objects), Helm hooks for init Jobs (deadlock with `--wait`), kustomize alongside Helm (drift).

## One multi-command server binary (`boxe`) and image, isolated per workload

- **Decision:** Every cluster component (`ca-publish`, `certminter`, `controller`, `credprovider-aws`, `credprovider-k8s`, `extproc`, `identity`) and the in-Guest `forwarder` sidecar ship as subcommands of one Go binary (`cmd/boxe`) and one distroless container image (`<registry>/boxe:<tag>`), while `boxectl` remains a separate user CLI binary. Each workload keeps its own Deployment, ServiceAccount, RBAC, NetworkPolicy, and secret mounts.
- **Why:** Keeps release and dev builds to one server image, shares image layers across every node (including sandbox nodes pulling the forwarder), and avoids duplicate entrypoint wrappers without weakening any runtime privilege boundary.
- **Tradeoffs:** Every component image carries code for the other subcommands; security isolation relies on Kubernetes RBAC, SPIFFE mTLS, and per-container mounts rather than binary omission.
- **Rejected:** Separate container images per subcommand (8× build/push/sign/pull overhead), folding `boxectl` into the server binary (couples workstation CLI dependencies and UX to server releases).

## Privileged `boxe-runner` DaemonSet and host `netns` + `nftables` fence

- **Decision:** Dedicated, tainted sandbox nodes (`boxe.ai/sandbox-node=true:NoSchedule`) run one privileged DaemonSet (`boxe-runner`, subcommand `cmd/boxe runner`) with `/dev/kvm`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, host `netns`, host systemd D-Bus access, XFS `reflink=1` storage (`/var/lib/boxe-runner`), and `/var/lib/kubelet/pods` access for Anchor Pod sockets. Each jailed Firecracker microVM runs in a host systemd transient service (`boxe-vm-<sandboxUID>.service`, cgroup v2 `CPUQuota`/`MemoryMax`/`MemorySwapMax=0`) inside its own host `netns` (`tap0`, `10.200.0.2/30` Guest, `10.200.0.1/30` Terminator, static neighbour, source MAC+IPv4 anti-spoofing, all IPv6/RA/ND/ICMP dropped, zero `ip_forward`/NAT, allowing only TCP `10.200.0.1:8443` and UDP/TCP `10.200.0.1:53`). Inside the Guest, `boxe-forwarder` redirects TCP and `:53` DNS to `10.200.0.1` without holding any bearer token.
- **Why:** Kata 4.x and Kubernetes CRI have no verb to snapshot, restore, or fork live microVM memory. Driving Firecracker directly enables sub-second template resume, in-place pause/resume, and N-way forking of running `dockerd` + `kind` Sandboxes while keeping `nftables` confinement in the kernel (fail closed even if `boxe-runner` crashes) and decoupling VMM lifetimes from DaemonSet rollouts via host systemd transient services.
- **Tradeoffs:** Supersedes the earlier zero-DaemonSet Cilium NetworkPolicy fence. `boxe-runner` is the highest-privilege component in the cluster, and `boxe` owns the pinned `(Firecracker, Guest Linux 6.1, host x86_64 KVM)` runtime tuple and its CVE/upgrade lifecycle. Runner restarts preserve VMs and fences but reset active egress streams and exec sessions on that node. Untrusted OCI image extraction runs inside a throwaway network-less jailed builder microVM (`umoci unpack` + `mkfs.ext4 -d`).
- **Rejected:** Staying on Kata + warm pools (cannot pause with processes intact or fork live state; cold `kind create` takes ~26 s), dual Kata + Firecracker runtime (doubles permanent security-proof burden), Cilium-only pod fence (Cilium cannot see host-managed VMM taps), transient systemd scopes (forked child stays in runner PID namespace unless `hostPID: true`), userspace TCP/IP stacks (`gvproxy`/`passt`).

## Egress Gateway is `boxe-extproc` `:8443` front-end + stock loopback Envoy

- **Decision:** `boxe-extproc` listens directly on `:8443` (component mTLS + HTTP/2), authenticates Sandboxes via `boxe-runner` mTLS + node-bound `TokenReview` + live node-authorizer/Anchor-Pod/binding checks, serves `POST /dns-query` in-process, tracks active `CONNECT` streams per `podUID`, and proxies verified `CONNECT` streams over loopback mTLS (`127.0.0.1:8444`) to stock Envoy (`mitm_listener` + `ext_proc` + `boxe-certminter` SDS + matcher-only LDS).
- **Why:** HTTP parsing discrepancies are the highest-risk bug class in an intercepting proxy; Envoy's codec is battle-tested while Go handles `TokenReview`, source-IP/UID checks, DNS relay, immediate narrowing cancellation, and SigV4 cleanly. Matcher-only LDS updates preserve open streams.
- **Tradeoffs:** Adds one local loopback hop between `boxe-extproc` and Envoy and requires strict Envoy invariants (fixed filter chains, filter-state values in the connection-pool key, `max_session_keys: 0` on upstream clusters, buffered bodies for unsigned SigV4).
- **Rejected:** Pure-Go MITM proxy (HTTP parser risk), separate DNS gateway service/port, Substrate's Rust dynamic module, full xDS bootstrap (loses fail-closed listeners when sidecars are down).

## SPIFFE-shaped identity without SPIRE or a Sandbox CA

- **Decision:** Component certs for the mTLS workloads (`boxe-egress`, `boxe-credprovider-k8s`, `boxe-runner`, plus optional `boxe-identity` and `boxe-credprovider-aws` when enabled) are issued by cert-manager `Certificate`s from `Issuer boxe-component-ca-intermediate` (24 h lifetime, 8 h `renewBefore`, SPIFFE URI SAN only) and projected alongside `ClusterTrustBundle boxe.ai/component-identity`. Zero bearer tokens or secrets enter the Guest. Instead, each VM's host-side Terminator inside `boxe-runner` connects to `boxe-egress:8443` over component mTLS (`boxe-runner-id`), presents `boxe-runner`'s kubelet-projected node-bound ServiceAccount token (`audience: boxe-egress`, `expirationSeconds: 3600`), and asserts `(namespace, sandbox, sandboxUID, instanceUID)` while stripping Guest-supplied identity headers. `boxe-egress` verifies outer mTLS == `boxe-runner`, validates the cached `TokenReview` to extract `authentication.kubernetes.io/node-name`, and confirms via live watches that the Sandbox owns a `Running`, non-deleting Anchor Pod with `pod.Spec.NodeName == runnerNode`. `boxe-identity` mints only RS256 Sandbox Tokens (`sub` = `spiffe://<trust-domain>/ns/<ns>/sandbox/<name>`) for external audiences (AWS STS, `sandboxJwt`).
- **Why:** Memory snapshots duplicate every byte of Guest RAM across clones, so any in-Guest token would be shared across forks. Combining shared `boxe-runner-id` mTLS with Kubernetes's GA `ServiceAccountTokenPodNodeInfo` + kubelet `NodeRestriction` closes the compromised-node cross-node impersonation gap without operating SPIRE or a third per-node X.509 CA. `instanceUID` is attribution-only in decision events (keeping sub-second resumes off the API watch path), while stream tracking and narrowing cancellation stay keyed by Anchor Pod UID.
- **Tradeoffs:** DaemonSet replicas share one `boxe-runner-id` TLS Secret in `boxe-system` (node binding relies on the kubelet-projected SA token). A compromised sandbox node can impersonate Sandboxes scheduled on that node, and `boxe-runner`'s standard Pod informer (`fieldSelector=spec.nodeName`) can read Anchor Pod annotations (never real credentials) cluster-wide; it cannot impersonate Sandboxes on other nodes or write `Sandbox` status. No SPIFFE federation or Workload API.
- **Rejected:** In-Guest projected ServiceAccount tokens (leaked/duplicated across memory-snapshot forks), SPIRE (extra stateful system), per-node or per-Sandbox X.509 CA + node-held certs, custom `PodCertificateRequest` signer (`boxe-podcert`), scanning kubelet's internal downward-API directories instead of a versioned Pod informer, UID-only identities (unreadable in IAM).

## Stable CA roots with cert-manager-renewed intermediates, joined into one Guest bundle

- **Decision:** cert-manager (1.17+) manages two CAs (component identity and egress MITM; the token issuer's DNS-only TLS cert comes from the component CA). Each CA has a 10-year self-signed root (`rotationPolicy: Never`) and a 30-day intermediate renewed with a new key 10 days before expiry. Signers read only intermediate Secrets and serve leaf + intermediate; verifiers trust only the root. Deployment `boxe-ca-publish` watches the intermediate Secrets and `ClusterTrustBundle`s, publishing the root bundles and merging `boxe.ai/public-roots` + the MITM root into one `boxe.ai/guest-trust` bundle mounted directly into `main` (no init container).
- **Why:** Stable root keys mean routine intermediate renewals never change trust bundles or break long-lived Guest processes, eliminating custom pool age-in/age-out rotation. No CA signer, publisher, gateway, or controller service account can read a root Secret (`boxe-credprovider-k8s` holds cluster-wide `get` on Secrets for namespace Secrets and refuses `boxe-system` via its default-deny namespace policy). Joining the Guest bundle cluster-side avoids a ~2 s init-container startup penalty per cold Sandbox.
- **Tradeoffs:** Root compromise requires an unoverlapped maintenance re-key (see [Operations](../guides/operations.md#runbook-a-compromised-ca-root)). `boxe-guest-init` still mirrors the `0600` projected files to `0644` in `/run/boxe/trust` for non-root nested containers.
- **Rejected:** Rotating roots with a custom age-in/age-out pool job (broke long-lived Guest processes after age-in), giving signers root-Secret access, `trust-manager` (does not write `ClusterTrustBundle`s), per-pod init container or sidecar.

## One `EgressPolicy` for hosts, routes, and credentials

- **Decision:** A single namespaced `EgressPolicy` holds host verdicts, method/path routes, and credential effects, selected by label and combined as a union of allows. Conflicting rules on the same slot reject all involved policies and deny the host.
- **Why:** Splitting verdicts from routes (Substrate + ate-gress) allows a passthrough rule in one object to silently bypass routes in another. Keeping them together makes every decision for a host visible in one place.
- **Tradeoffs:** `internal/pathmatch` and route compilation are copied from ate-gress and synced by hand. Label selection trusts admin class labels.
- **Rejected:** Separate host-verdict, route, and credential-binding CRDs.

## Pluggable Credential Providers via URIs and static admin config

- **Decision:** Policies reference `boxe-secret://<provider>/<path>`. Providers are registered in `boxe-install`'s `credentialProviders` setting (with pinned `boxe-system` service accounts); `k8s.boxe.ai` grants live in ConfigMap `boxe-system/boxe-credprovider-k8s-namespace-policy` (watched live via a single-ConfigMap read-only Role, default-deny, fails closed on parse errors). Error semantics match Agent Substrate (plain gRPC codes → 403/503).
- **Why:** Decouples the policy API from secret backends, makes secret access an explicit cluster-admin grant, and keeps one model shared with Agent Substrate without extra CRDs or status controllers for admin config changes.
- **Tradeoffs:** Provider selection changes roll `boxe-egress` automatically on `helm upgrade`; grant edits apply live without restarts. No per-failure status object.
- **Rejected:** Direct Secret references in policies, `CredentialProvider`/`CredentialGrant` CRDs, namespaced grants.

## CRD-only API, typed `SandboxClass`es, Anchor Pods, and single-node `SandboxSnapshot`s

- **Decision:** boxe exposes only CRDs (`Sandbox`, `SandboxClass`, `SandboxSnapshot`, `EgressPolicy`) with no custom API server. Sandboxes are created from cluster-scoped, typed `SandboxClass`es (never raw pod templates) gated by RBAC `use`. `boxe-controller` renders each Sandbox into a same-named zero-privilege Anchor Pod (`UID 65532`, all capabilities dropped, deny-all NetworkPolicy, `emptyDir` `guest.sock`) owned by the `Sandbox`, without adopting existing Pods. `SandboxSnapshot` + `Sandbox.spec.fromSnapshot` unify pre-baked template resume and live N-way fork on single-node XFS `FICLONE` storage; `boxe-controller` owns the `boxe.ai/runner-snapshot` finalizer while `boxe-runner` writes only `sandboxsnapshots/status` under a node-scoped CEL guard (`boxe-runner-snapshot-status`).
- **Why:** Keeping a tiny zero-privilege Anchor Pod preserves native `kube-scheduler`, `ResourceQuota`, immutable `pod.Spec.NodeName`, `kubectl logs`, and client-side `boxectl sandbox exec`/`shell` (`pods/exec`) without building a custom node scheduler or an aggregated exec API server. Single-node XFS reflinks + `File`-backed (`MAP_PRIVATE`) memory restore keep storage simple (no custom NBD/FUSE block server or UFFD memory server).
- **Tradeoffs:** Snapshots are bound to one node (fan-out is bounded by that node's capacity, and replacing the node loses its snapshots) and require a matching `SandboxClass` UID/generation and pinned runtime tuple. Pause (`spec.paused`) is CPU-only in v1 (keeping RAM and scheduler reservation). `boxe-sandbox-owner` and `boxe-class-label` ensure only `boxe-controller` creates Sandbox-owned Anchor Pods and sets class labels.
- **Rejected:** Aggregated API server, podless CR-only runner (requires custom scheduler + aggregated `exec`/`log` API), raw pod templates on classes, `agent-sandbox`, `SandboxPool` warm-pool CRD, custom userspace block servers (NBD/FUSE/ublk), cross-node live migration in v1, adopting pre-existing objects by name.

## Client-side `boxectl`

- **Decision:** `boxectl` talks directly to Kubernetes using the user's kubeconfig (`test`, `lint`, and offline `explain -f` stay offline and never read it).
- **Why:** No in-cluster server impersonating users or holding extra state; RBAC and audit logs remain native.
- **Tradeoffs:** Read summaries reflect Kubernetes object freshness.
- **Rejected:** In-cluster control API or web UI (impersonation threat model).

## Widening fields ship in a new API version; strict decoding everywhere

- **Decision:** Any policy field whose absence allows more (`routes`, `paths`, selectors) is never added to a released API version — it ships in a new version. `Sandbox` and `SandboxClass` schemas are shaped so absence allows less (enforced by unit tests). Policy CRDs keep `x-kubernetes-preserve-unknown-fields: true` and all readers decode strictly (`policy.Decode`).
- **Why:** Prevents silent policy widening across API upgrades without maintaining runtime schema sentinels, revision guards, or unpaged LIST gates.
- **Tradeoffs:** Misspelled policy fields are accepted by the API server and rejected as `Invalid` by controllers/gateways (`boxectl lint` catches them offline). Nothing detects a deliberate downgrade to an older, pruning CRD (see [security](../security.md#residual-risks)).
- **Rejected:** Runtime schema sentinels and CRD revision guards (high complexity before any API version is released).

## Immediate narrowing cancellation; positive API freshness fails closed

- **Decision:** `boxe-extproc` tracks active `CONNECT` streams per `podUID` and cancels all open streams for a Sandbox immediately when its compiled policy slots narrow. `boxe-egress` tracks positive API freshness (active watches + 10 s heartbeat GET, stale after 30 s) and fails closed while stale.
- **Why:** Open passthrough/WebSocket streams otherwise outlive policy removals, and client-go watches can die silently. Tracking streams directly in `boxe-extproc` eliminates any narrowing reset delay.
- **Tradeoffs:** Narrowing cuts all streams of that Sandbox, not just affected hosts. API outages >30 s halt DNS and gateway decisions.
- **Rejected:** Max connection duration, per-policy Envoy filter chains, delayed narrowing-window retries, watch error handlers/bookmarks.
