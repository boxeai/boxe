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

## Cilium NetworkPolicy fence with zero sandbox-node DaemonSets

- **Decision:** `boxe-controller` maintains a `boxe-fence` NetworkPolicy in each sandbox namespace (`boxe.ai/enabled: "true"`) limiting `boxe.ai/fenced: "true"` pods to TCP `:8443` to `boxe-egress` and denying all ingress (conntrack permits replies), guarded by four admission policies (`boxe-fence-*`). Inside each VM, an unprivileged (`NET_ADMIN` only) native sidecar `boxe-forwarder` transparently redirects Guest TCP and DNS to `boxe-egress:8443`. Sandbox nodes run zero boxe DaemonSets; Kata's `privileged_without_host_devices = true` is a node-configuration prerequisite.
- **Why:** Eliminates privileged host-node nftables/BPF DaemonSets, kernel-version coupling, and per-CNI refusal lists in favour of standard Kubernetes primitives. Stamping `boxe.ai/fenced` at pod creation and locking it immutable closes the relabelling race; matching the NetworkPolicy writer guard on `boxe.ai/fenced` stops removing the `boxe.ai/enabled` label from opening the fence.
- **Tradeoffs:** Sandbox namespaces must be labelled `boxe.ai/enabled: "true"` before Sandbox pods are admitted; Cilium requires `socketLB.hostNamespaceOnly=true`; `privileged_without_host_devices = true` is enforced as a cluster-setup prerequisite rather than probed via CRI at runtime.
- **Rejected:** Privileged per-node DaemonSet with host-veth nftables/TCX, reusing `boxe.ai/sandbox` (reserved for policy selection), fencing every non-system namespace on a shared cluster, kindnet (fails open when down).

## Egress Gateway is `boxe-extproc` `:8443` front-end + stock loopback Envoy

- **Decision:** `boxe-extproc` listens directly on `:8443` (TLS 1.3 + HTTP/2), authenticates Sandboxes via `TokenReview` + live pod source IP/UID/RuntimeClass/binding checks, serves `POST /dns-query` in-process, tracks active `CONNECT` streams per `podUID`, and proxies verified `CONNECT` streams over loopback mTLS (`127.0.0.1:8444`) to stock Envoy (`mitm_listener` + `ext_proc` + `boxe-certminter` SDS + matcher-only LDS).
- **Why:** HTTP parsing discrepancies are the highest-risk bug class in an intercepting proxy; Envoy's codec is battle-tested while Go handles `TokenReview`, source-IP/UID checks, DNS relay, immediate narrowing cancellation, and SigV4 cleanly. Matcher-only LDS updates preserve open streams.
- **Tradeoffs:** Adds one local loopback hop between `boxe-extproc` and Envoy and requires strict Envoy invariants (fixed filter chains, filter-state values in the connection-pool key, `max_session_keys: 0` on upstream clusters, buffered bodies for unsigned SigV4).
- **Rejected:** Pure-Go MITM proxy (HTTP parser risk), separate DNS gateway service/port, Substrate's Rust dynamic module, full xDS bootstrap (loses fail-closed listeners when sidecars are down).

## SPIFFE-shaped identity without SPIRE or a Sandbox CA

- **Decision:** Component certs for the mTLS Deployments (`boxe-egress` and `boxe-credprovider-k8s`, plus optional `boxe-identity` and `boxe-credprovider-aws` when enabled) are issued by cert-manager `Certificate`s from `Issuer boxe-component-ca-intermediate` (24 h lifetime, 8 h `renewBefore`, SPIFFE URI SAN only) and projected alongside `ClusterTrustBundle boxe.ai/component-identity`. Sandboxes authenticate to `boxe-egress` with a projected ServiceAccount token (`audience: boxe-egress`, `expirationSeconds: 3600`, validated via `TokenReview` and bound to live `pod.Status.PodIP`, `pod.UID`, allowed `RuntimeClass`, and `Bound` Sandbox). `boxe-identity` mints only RS256 Sandbox Tokens (`sub` = `spiffe://<trust-domain>/ns/<ns>/sandbox/<name>`) for external audiences (AWS STS, `sandboxJwt`).
- **Why:** Avoids operating SPIRE and keeps the CA set and component count minimal (no third per-Sandbox CA, no node-side cert minting, no custom `PodCertificateRequest` signer Deployment). Name-based SPIFFE IDs keep IAM trust policies and audit logs human-readable; live pod IP and UID checks prevent token replay across pods or Sandboxes.
- **Tradeoffs:** Deployment replicas share one TLS Secret in `boxe-system` instead of per-pod kubelet-tmpfs keys (in exchange for dropping the `PodCertificateRequest` API dependency and the `boxe-podcert` Deployment). A root Guest can read its own `boxe-egress`-audience token (useless against the Kubernetes API and rejected from any other pod IP). No SPIFFE federation or Workload API.
- **Rejected:** SPIRE (extra stateful system), per-Sandbox X.509 CA + node-held certs (required privileged node agent), custom `PodCertificateRequest` signer (`boxe-podcert` added a Deployment and API requirement for 4 static Deployments), `podCertificate` volumes in Sandboxes (defense-in-depth admission ban kept), UID-only identities (unreadable in IAM).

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

## CRD-only API, typed `SandboxClass`es, and direct `Sandbox` → `Pod` rendering

- **Decision:** boxe exposes only CRDs (`Sandbox`, `SandboxClass`, `EgressPolicy`) with no custom API server. Sandboxes are created from cluster-scoped, typed `SandboxClass`es (never raw pod templates) gated by RBAC `use`. `boxe-controller` renders each Sandbox directly into a same-named Kata `Pod` owned by the `Sandbox`, without adopting existing Pods.
- **Why:** Removes an external controller, 3 intermediate CRDs, and substantial sync/adoption complexity while keeping the `Sandbox` CRD as the identity anchor. Typed classes ensure boxe owns every node-protecting pod field. Cold-only starts avoid warm-pool template-tracking and relabelling complexity in v1.
- **Tradeoffs:** Every Sandbox starts cold. Admins cannot run a pod shape `SandboxClass` cannot express; `boxe-sandbox-owner` and `boxe-class-label` enforce one front door so only `boxe-controller` creates Sandbox-owned Pods and sets class labels.
- **Rejected:** Aggregated API server, raw pod templates on classes, `agent-sandbox` (`SandboxTemplate`/`SandboxWarmPool`/`SandboxClaim` backend), hand-written `SandboxTemplate`/direct-claim escape hatch, `SandboxPool` warm-pool CRD in v1, adopting pre-existing objects by name.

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
