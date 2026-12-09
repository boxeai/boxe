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

## Cilium NetworkPolicy fence guarded by admission

- **Decision:** `boxe-controller` maintains a `boxe-fence` NetworkPolicy in each Team namespace (`boxe.dev/team: "true"`) limiting `boxe.dev/fenced: "true"` pods to `boxe-egress:8443` and ingress from the gateways, guarded by four admission policies (`boxe-fence-*`). Cilium is the supported CNI (`socketLB.hostNamespaceOnly=true`, `endpointRoutes.enabled=true`).
- **Why:** Replaces `boxe-node`'s privileged nftables/BPF machinery and per-CNI refusal list with a standard Kubernetes primitive. Stamping `boxe.dev/fenced` at pod creation and locking it immutable closes the relabelling race; matching the NetworkPolicy writer guard on `boxe.dev/fenced` stops removing the Team label from opening the fence.
- **Tradeoffs:** Team namespaces must be labelled `boxe.dev/team: "true"` before Sandbox pods are admitted. Until the Guest forwarder and direct ingress land (see [roadmap](roadmap.md)), `boxe-node` continues running beside the fence.
- **Rejected:** Reusing `boxe.dev/sandbox` (reserved for policy selection), fencing every non-system namespace on a shared cluster, kindnet (fails open when down).

## Host-veth confinement in `boxe-node` (being replaced by the Cilium fence)

- **Decision:** `boxe-node` confines Kata pods in the node's root network namespace via an owned nftables table (`inet boxe`, `owner`+`persist` on kernels 6.9+), TCX head/egress BPF programs (6.6+, checking `skb->priority` `0x0b0e0001`), exact table checks, and veth quarantine on bypass hooks — leaving Kata unmodified.
- **Why:** Kata mirrors pod `eth0` ↔ VM TAP via `tc`, bypassing pod-namespace netfilter, and runs all containers inside the VM. The host end of the veth is the only point the Guest cannot reach. TCX head programs keep AWS VPC CNI's per-veth `tc` programs from triggering quarantine; the egress priority stamp catches cross-device BPF/tc redirects into a Guest.
- **Tradeoffs:** High kernel/CNI coupling (incompatible with bridge CNIs, XDP, or `bpf_redirect_peer` without the Cilium fence); kubelet cannot probe Sandboxes over TCP (exec probes only); skips CNI `NetworkPolicy` on Sandbox pods.
- **Rejected:** Kata `l3forwarding` (experimental, IPv4-only, Rust-only), custom VM launcher, allowlisting third-party BPF programs by name.

## Gateways are stock Envoy with Go `ext_proc` sidecars

- **Decision:** Both gateways pair stock Envoy with Go sidecars: `ext_proc` for policy/credential decisions, SDS cert minters, and an LDS server pushing only the egress SNI matcher table.
- **Why:** HTTP parsing discrepancies are the highest-risk bug class in an intercepting proxy; Envoy's codec is battle-tested while Go handles policy, identity, and SigV4 cleanly. Matcher-only LDS updates preserve open tunnels.
- **Tradeoffs:** Requires careful Envoy invariants (fixed filter chains, filter-state values in the connection-pool key, `max_session_keys: 0` on upstream clusters, buffered bodies for unsigned SigV4).
- **Rejected:** Pure-Go proxy (parser risk), Substrate's Rust dynamic module (nested `filter_chain_matcher` suffices on stock Envoy), full xDS bootstrap (loses fail-closed listeners when sidecars are down).

## SPIFFE-shaped identity without SPIRE

- **Decision:** Component certs come from Kubernetes `PodCertificateRequest` via `boxe-podcert`; `boxe-identity` mints Sandbox Certificates and RS256 Sandbox Tokens. Sandbox SPIFFE IDs follow the Sandbox name; certificate extensions carry Sandbox, claim, and pod UIDs, checked live by `boxe-egress` on every connection.
- **Why:** Avoids operating SPIRE while keeping issuance checks in boxe. Name-based SPIFFE IDs keep IAM trust policies and audit logs human-readable; live UID checks revoke stale certs immediately on pod/Sandbox replacement.
- **Tradeoffs:** Requires Kubernetes 1.37+. No SPIFFE federation or Workload API.
- **Rejected:** SPIRE (extra stateful system), `podCertificate` volumes in Sandboxes (exposes private keys to the Guest), UID-only identities (unreadable in IAM).

## Stable CA roots with cert-manager-renewed intermediates, joined into one Guest bundle

- **Decision:** cert-manager (1.17+) manages four CAs (component, Sandbox, ingress serving, egress MITM; the token issuer's DNS-only TLS cert comes from the component CA). Each CA has a 10-year self-signed root (`rotationPolicy: Never`) and a 30-day intermediate renewed with a new key 10 days before expiry. Signers read only intermediate Secrets and serve leaf + intermediate; verifiers trust only the root. CronJob `boxe-ca-publish` publishes the root `ClusterTrustBundle`s and merges `boxe.dev/public-roots` + the MITM root into one `boxe.dev/guest-trust` bundle mounted directly into `main` (no init container).
- **Why:** Stable root keys mean routine intermediate renewals never change trust bundles or break long-lived Guest processes, eliminating custom pool age-in/age-out rotation. No CA signer, publisher, gateway, or controller service account can read a root Secret (`boxe-credprovider-k8s` holds cluster-wide `get` on Secrets for Team credentials and refuses `boxe-system` via its default-deny namespace policy). Joining the Guest bundle cluster-side avoids a ~2 s init-container startup penalty per cold Sandbox.
- **Tradeoffs:** Root compromise requires an unoverlapped maintenance re-key (see [Operations](../guides/operations.md#runbook-a-compromised-ca-root)). `boxe-guest-init` still mirrors the `0600` projected files to `0644` in `/run/boxe/trust` for non-root nested containers.
- **Rejected:** Rotating roots with a custom age-in/age-out pool job (broke long-lived Guest processes after age-in), giving signers root-Secret access, `trust-manager` (does not write `ClusterTrustBundle`s), per-pod init container or sidecar.

## One `EgressPolicy` for hosts, routes, and credentials

- **Decision:** A single namespaced `EgressPolicy` holds host verdicts, method/path routes, and credential effects, selected by label and combined as a union of allows. Conflicting rules on the same slot reject all involved policies and deny the host.
- **Why:** Splitting verdicts from routes (Substrate + ate-gress) allows a passthrough rule in one object to silently bypass routes in another. Keeping them together makes every decision for a host visible in one place.
- **Tradeoffs:** `internal/pathmatch` and route compilation are copied from ate-gress and synced by hand. Label selection trusts Team/admin class labels.
- **Rejected:** Separate host-verdict, route, and credential-binding CRDs.

## Pluggable Credential Providers via URIs and static admin config

- **Decision:** Policies reference `boxe-secret://<provider>/<path>`. Providers are registered in `boxe-install`'s `credentialProviders` setting (with pinned `boxe-system` service accounts); `k8s.boxe.dev` grants live in ConfigMap `boxe-system/boxe-credprovider-k8s-namespace-policy` (read at start, default-deny). Error semantics match Agent Substrate (plain gRPC codes → 403/503).
- **Why:** Decouples the policy API from secret backends, makes secret access an explicit cluster-admin grant, and keeps one model shared with Agent Substrate without extra CRDs or status controllers for rare admin config changes.
- **Tradeoffs:** Provider selection and grant changes require restarting `boxe-egress` or `boxe-credprovider-k8s`. No per-failure status object.
- **Rejected:** Direct Secret references in policies, `CredentialProvider`/`CredentialGrant` CRDs, namespaced grants.

## CRD-only API, typed `SandboxClass`es, and `agent-sandbox` behind a single seam

- **Decision:** boxe exposes only CRDs (`Sandbox`, `SandboxClass`, `SandboxPool`, `EgressPolicy`, `IngressPolicy`) with no custom API server. Sandboxes are created from cluster-scoped, typed `SandboxClass`es (never raw pod templates) gated by RBAC `use`. `boxe-controller` renders each Sandbox into a `SandboxTemplate`, empty `SandboxWarmPool`, and same-named `SandboxClaim` without adopting existing objects; `SandboxPool` serves warm starts only for Sandboxes whose spec is strictly `{className}`.
- **Why:** Decouples users from agent-sandbox while keeping claims as the identity anchor. Typed classes ensure boxe owns every node-protecting pod field. Exact-match pooling prevents relabelling or mutating a pre-booted VM.
- **Tradeoffs:** Sandboxes with custom fields or declared `spec.ports` start cold. Admins cannot run a pod shape `SandboxClass` cannot express; `boxe-backend-writer` enforces one front door so only `boxe-controller` and `agent-sandbox` write backend objects.
- **Rejected:** Aggregated API server, raw pod templates on classes, hand-written `SandboxTemplate`/direct-claim escape hatch (needed 7 extra admission policies and a second identity shape), adopting pre-existing objects by name, matching pools via status fields.

## Client-side `boxectl` and local web console

- **Decision:** `boxectl` talks directly to Kubernetes using the user's kubeconfig, and `boxectl console` serves a local React UI on `127.0.0.1` (embedded dist, per-run token cookie + custom write header, no CORS).
- **Why:** No in-cluster server impersonating users or holding extra state; RBAC, creator stamps, and audit logs remain native.
- **Tradeoffs:** Read summaries reflect Kubernetes object freshness. Console `dist/` is committed to keep Go builds Node-free.
- **Rejected:** In-cluster console behind `boxe-ingress` (impersonation threat model), terminal UI for policy editors/live request inspection.

## Creator stamping via in-process admission, without impersonation

- **Decision:** `MutatingAdmissionPolicy` + `ValidatingAdmissionPolicy` stamp and lock `boxe.dev/creator` on boxe `Sandbox`es (and verify it on pods); `boxe-controller` copies the stamp onto claims it creates rather than impersonating users, and `boxe-backend-writer` prevents anyone else from creating claims or agent-sandbox Sandboxes.
- **Why:** Gives `IngressPolicy`'s `creator` rule an unforgeable API-server record with no webhook in the write path and no unscoped impersonation power on `boxe-controller`.
- **Tradeoffs:** External controllers acting for users must impersonate them.
- **Rejected:** Mutating webhook, controller-wide user impersonation.

## Widening fields ship in a new API version; strict decoding everywhere

- **Decision:** Any policy field whose absence allows more (`routes`, `paths`, selectors) is never added to a released API version — it ships in a new version. `Sandbox` and `SandboxClass` schemas are shaped so absence allows less (enforced by unit tests). Policy CRDs keep `x-kubernetes-preserve-unknown-fields: true` and all readers decode strictly (`policy.Decode` / `ingresspolicy.Decode`).
- **Why:** Prevents silent policy widening across API upgrades without maintaining runtime schema sentinels, revision guards, or unpaged LIST gates.
- **Tradeoffs:** Misspelled policy fields are accepted by the API server and rejected as `Invalid` by controllers/gateways (`boxectl lint` catches them offline). Nothing detects a deliberate downgrade to an older, pruning CRD (see [security](../security.md#residual-risks)).
- **Rejected:** Runtime schema sentinels and CRD revision guards (high complexity before any API version is released).

## Narrowing resets tunnels; positive API freshness fails closed

- **Decision:** On a policy narrowing, `boxe-node` resets all of that Sandbox's tunnels immediately and again after `-narrowing-window` (90 s default). `boxe-node` and both gateways track positive API freshness (active watches + 10 s heartbeat GET, stale after 30 s) and fail closed while stale.
- **Why:** Open passthrough/WebSocket tunnels otherwise outlive policy removals, and client-go watches can die silently.
- **Tradeoffs:** Narrowing cuts all streams of that Sandbox, not just affected hosts. API outages >30 s halt DNS and gateway decisions.
- **Rejected:** Max connection duration, per-policy Envoy filter chains, in-memory `ext_proc` connection tracking, watch error handlers/bookmarks.

## Per-hostname ingress certs and uniform refusals

- **Decision:** `boxe-ingress` mints short-lived (15 min) leaves per exact hostname from a name-constrained CA (bounded by live-leaf cap and new-name rate limit) and returns uniform `403 not_allowed` between authentication and admission.
- **Why:** Scopes host-only cookies and certs to one Sandbox port, limits blast radius, prevents minting exhaustion, and avoids leaking Sandbox existence.
- **Tradeoffs:** Public CA trust for external callers remains open (see [roadmap](roadmap.md)).
- **Rejected:** Per-namespace wildcard certificates.
