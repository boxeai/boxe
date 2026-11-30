---
status: accepted
supersedes: 0005
---

# boxe owns its resource API as CRDs: Sandbox, policies, Credential Providers and grants

boxe is meant to be what platforms build on, the way an agent platform that starts agents on GitHub events is built today on Agent Substrate's `ateapi`. Substrate keeps that API in its own gRPC server and store. boxe keeps everything in the Kubernetes API server and so far has had no object of its own for a Sandbox. A platform therefore writes agent-sandbox's `SandboxClaim` directly, which ties it to agent-sandbox. Its policies can select Sandboxes only by template labels, so it cannot give one Sandbox one policy. And the credential provider registry and grant table are ConfigMaps (D90, D91), which have no schema, status or RBAC of their own.

ADR 0005 rejected a boxe `Sandbox` CRD for two reasons: a second name for identity and audit to follow, and fields that could choose a Sandbox's policy. It also said one could be added later. A consumer now needs a stable API, and both objections can be met by design, so boxe adds one. Decided by the user on 2026-11-29 (D99–D104).

## Decision

- **D99: CRDs, no API server.** All of boxe's resources are CRDs in `boxe.samueltorres.github.io` (group name still provisional). There is no aggregated API server and no store of boxe's own: Kubernetes provides storage, watches, RBAC and audit. Platforms build on these kinds and never on agent-sandbox's.

- **D100: A namespaced boxe `Sandbox`.**
  - **Spec:** the template it is made from and optional lifetime fields. Nothing in it sets labels, annotations or policy, so the template alone still chooses which policies can select a Sandbox. *Amended by D112–D123 ([`docs/decisions/Q188-sandbox-api-ruling.md`](../decisions/Q188-sandbox-api-ruling.md), built in P8.4): the spec names a `SandboxClass` (`className`) and may set image, command, args, env and resources inside the class's bounds. It still sets no labels, annotations, ports, security or policy, so the class alone chooses which policies can select a Sandbox. There are no lifetime fields (D107, D118).*
  - **Name:** at most 63 characters, a DNS label. It is the identity name. `boxe-controller` reconciles each Sandbox into a `SandboxClaim` of the same name, owned by it. Identity, the SPIFFE ID, audit and every policy therefore see one name, which meets ADR 0005's first objection. Deleting the Sandbox deletes the claim.
  - **Status:** reports what `boxectl sandbox get` prints today: phase, SPIFFE ID, the policies that select it with their `Accepted` condition, ingress hostnames, warnings and conditions. Status reports; it never decides. The gateways and `boxe-node` enforce from their own reads, as now.
  - **Front door:** `boxectl sandbox create` writes a boxe Sandbox instead of a claim. A directly written `SandboxClaim` keeps working.
  - **Swappable backend:** agent-sandbox becomes a backend behind this object, reached only through the reconciler and `internal/sandboxbinding`. Replacing it later means a new reconciler and binding adapter, not a new API. `SandboxTemplate` remains agent-sandbox's for now; a boxe template kind comes when a second backend does. *Amended by D112 and D120 (P8.4): boxe's own kind is the cluster-scoped, admin-only `SandboxClass`, not a template. `boxe-controller` renders each Sandbox's class into an agent-sandbox `SandboxTemplate` and an empty `SandboxWarmPool` it owns, and the claim stays the backend and the identity anchor. A hand-written template stays as the admins' escape hatch.*

- **D101: The creator is the person who wrote the boxe Sandbox.** *Amended by D105 ([`docs/decisions/P8.1.md`](../decisions/P8.1.md)): no impersonation. `boxe-controller` creates the claim as itself, copying the stamp from the boxe Sandbox, and only it may write another creator, on a claim owned by a same-named boxe Sandbox. The text below is the original decision.*
  - **Stamping:** the creator-stamp admission policies (`docs/contracts/creator-stamp.md`) stamp and protect `boxe.dev/creator` on the boxe Sandbox exactly as on a claim.
  - **Impersonation:** `boxe-controller` creates the claim by impersonating that creator, as the architecture already requires of controllers that create claims for a user. The claim's stamp is therefore the user's, admission is unchanged, and the audit log shows both identities.
  - **Privilege cost:** `boxe-controller` gains `impersonate` on users. The architecture today scopes impersonation by name; no name list fits here, so a compromised `boxe-controller` could create claims as any user. This is a new privilege, accepted for the user's review.
  - **Groups:** RBAC granted to a user through groups must carry through. How the creator's groups reach the impersonated request is settled in P8.1.

- **D102: Per-Sandbox selection label.**
  - **The label:** `internal/sandboxbinding` adds the selection label `boxe.dev/sandbox: <identity name>` to every Sandbox with an identity. It is derived from the binding, never read from the pod, and both policy kinds can select on it. A platform can then create a Sandbox and an `EgressPolicy` or `IngressPolicy` for exactly that Sandbox.
  - **Safety:** the label comes from identity, which its creator already names, and writing a policy stays gated by RBAC in the namespace. No schema field changes, so the CRD skew guard is untouched.
  - **Forgery:** a template or pod that sets `boxe.dev/sandbox` itself is refused at admission. The binding ignores any such value and treats the pod as `Ambiguous`.
  - **Long names:** an identity name longer than 63 characters (possible only for a directly written claim) gets no label, so it cannot be selected by name.

- **D103: `CredentialProvider`, cluster-scoped, admin-only.** It replaces the provider registry in `boxe-system/boxe-install` (D90). Each object is one provider:
  - its name, which is the URI host;
  - its address;
  - its SPIFFE ID, which the gateway pins;
  - the RPCs it serves.

  The gateway watches the kind. A URI whose provider is missing, invalid or not yet listed fails closed, as now. Status reports whether the gateway has accepted the provider.

- **D104: `CredentialGrant`, cluster-scoped, admin-only.** It replaces the k8s provider's grant table ConfigMap (D91). Each object grants the Sandboxes in one namespace read access to the labelled Secrets in a list of namespaces. Grants only add; there is no grant by default. The opt-in label `boxe.dev/credential: "true"` is still required (D11).

## Rule for the new kinds: no field whose absence allows more

The CRD skew guard and schema sentinel exist because an older CRD prunes fields whose absence widens a policy (D25, D80–D82). Every field of `Sandbox`, `CredentialProvider` and `CredentialGrant` is shaped so that its absence allows less:
- a required SPIFFE ID;
- an RPC list that serves nothing when empty;
- a grant list that grants nothing when empty;
- no selector whose absence matches everything.

A unit test holds each new kind to this rule over its whole schema, so these kinds need no sentinel. `SandboxClass` and the Sandbox's new optional fields meet it too (P8.4): an absent `image.allowed` is the default image only, an absent `resources.max` is the default, an absent `security` is `NonRoot`, and each Sandbox field left out is the class's default. The tests list every optional field with its absent meaning. A field that cannot meet the rule needs a decision first.

## Considered options

- **A custom API server like `ateapi`.** It would give custom verbs and a store of boxe's own, at the cost of a new stateful component and a second source of truth. Nothing boxe needs is beyond CRDs.
- **Platforms write `SandboxClaim` directly (ADR 0005 unchanged).** Cheapest, but it ties every platform to agent-sandbox and gives no per-Sandbox policy.
- **A `sandboxNames` selector field on the policies.** Rejected: the absence of a selector field widens the selection, which puts it under the skew guard, and it adds a second way to select Sandboxes. A derived label needs no schema change.
- **Keep the ConfigMaps for providers and grants.** They work (P5.9), but with no schema, no status and no RBAC per object, an admin cannot see why a provider or grant is ignored.

## Consequences

- Platforms on boxe use six kinds: `Sandbox`, `SandboxClass` (written by admins, D112), `EgressPolicy`, `IngressPolicy`, `CredentialProvider` and `CredentialGrant`. A later package adds `SandboxPool` for warm starts (D121). Admins also own any hand-written agent-sandbox templates and warm pools.
- `boxe-controller` becomes the Sandbox reconciler and a trusted propagator of the creator stamp, with no `impersonate` (D105).
- P5.9 builds the ConfigMap registry and grant table first. P8.3 moves both to CRDs in place, since v1alpha1 is unreleased; this needs no migration.
- The architecture document, glossary, contracts and `docs/boxectl.md` change with each package, not ahead of it.
- Kind name (D106): `Sandbox`, shortName `box`, category `boxe`; docs and scripts use the full resource name `sandboxes.boxe.samueltorres.github.io`, never a bare `sandboxes`.
