# Phase 8: boxe's resource API

Outcome: platforms build on boxe's own CRDs (`Sandbox`, `EgressPolicy`, `IngressPolicy`, `CredentialProvider`, `CredentialGrant`) and never on agent-sandbox's objects ([ADR 0008](../adr/0008-boxe-owns-its-resource-api.md), D99–D104).

Numbered 8 because phase 7 (the console) is being planned on another branch.

## P8.1 The boxe `Sandbox` and its reconciler

Deliver (D100, D101 as amended by D105, D106): the namespaced `Sandbox` CRD (kind `Sandbox`, shortName `box`, category `boxe`) in `api/v1alpha1`. Its spec names a template and optional lifetime fields; its name is a DNS label of at most 63 characters. `boxe-controller` reconciles it into a same-named, owned `SandboxClaim`, created as itself with the creator stamp copied from the Sandbox (no impersonation, D105), never adopting an existing claim, and writes its status from the claim, the agent-sandbox Sandbox, the pod, the selecting policies and the certificate Events. The creator-stamp admission policies cover the new kind. `boxectl sandbox create` writes a boxe Sandbox, and `get`/`list` read its status. The agent-sandbox kinds and keys are reached only from the reconciler and `internal/sandboxbinding`: the Sandbox GVRs in `internal/egress`, `internal/ingress`, `internal/identity` and `internal/podcert` move behind it.

Settled in [`docs/decisions/P8.1.md`](../decisions/P8.1.md): the claim's creator (D105) and the kind name (D106). Still to settle there first: which lifetime fields, if any, v1alpha1 has.

Done when:
- An e2e test creates a boxe Sandbox as an ordinary user, reaches its Guest, sees an allowed host answer from it, reads its SPIFFE ID and selecting policies from its status, and deleting it removes the claim, the agent-sandbox Sandbox and the pod.
- The claim's and the pod's creator stamp equal the boxe Sandbox's stamp; the audit log shows the user creating the Sandbox and `boxe-controller` creating the claim.
- A user with only boxe `Sandbox` create rights (no `SandboxClaim` rights) gets a working Sandbox; a user without boxe `Sandbox` create gets nothing.
- Negative cases, each with a test: a boxe Sandbox naming another creator is refused; changing or removing its stamp is refused; an ordinary user's claim naming another creator is refused, even with a forged ownerReference to a boxe Sandbox; `boxe-controller` is refused when the claim lacks that ownerReference, the names differ, a stamp is missing or the two stamps differ; any other service account using the controller branch is refused; a pre-existing same-named claim is not adopted and survives deletion of the boxe Sandbox; a boxe Sandbox with a missing or empty stamp gets no claim; `boxe-controller`'s ClusterRole has no `impersonate` rule; a spec that tries to set labels, annotations or policy has no field to do it.
- A name of more than 63 characters is refused at admission.
- `boxe-controller` writes no claim while it cannot read the boxe Sandbox's stamp, and a refused claim create leaves the Sandbox with a failed condition and no claim (fail closed).
- The no-widening-field rule (ADR 0008) has a unit test over the kind's whole schema.
- `boxectl sandbox create` writes a boxe Sandbox; TestSandboxCLI passes against it.
- With both CRDs installed, `kubectl get box` and `kubectl get sandboxes.boxe.samueltorres.github.io` return boxe Sandboxes; the test records what bare `sandboxes` resolves to without relying on it. A unit test holds the CRD's shortNames and categories clear of agent-sandbox's (`sandbox`, `sandboxclaim`, `sandboxtemplate`, `swp`). No doc, script or test uses bare `kubectl get sandbox` or `sandboxes`; `boxectl` addresses the kind by explicit group, version and resource.
- The architecture document (section on Sandboxes and lifecycle, including D105's exception to the impersonation rule), glossary (Sandbox means the boxe Sandbox; the backend object is the "agent-sandbox Sandbox"), `docs/contracts/creator-stamp.md` and `docs/boxectl.md` describe the kind; ADR 0005 is marked superseded.

## P8.2 Per-Sandbox selection label

Deliver (D102): `internal/sandboxbinding` adds `boxe.dev/sandbox: <identity name>` to `SelectionLabels` of every `Claimed` or `Direct` binding whose identity name is at most 63 characters. Both gateways and `boxe-controller` select on it through the binding. The sandbox pod admission policy (P5.10) and the template admission policy refuse a pod or template that sets `boxe.dev/sandbox`; a pod that carries it anyway binds as `Ambiguous`.

Done when:
- An e2e test runs two Sandboxes from one template with one `EgressPolicy` selecting `boxe.dev/sandbox: a`: Sandbox `a` reaches the host, and Sandbox `b` is denied (the negative case).
- The same for an `IngressPolicy`: a caller is admitted to `a` and refused at `b`.
- A template or pod that sets `boxe.dev/sandbox` is refused at admission, with a test for each; `sandboxbinding` unit tests show a pod carrying the label binds as `Ambiguous`.
- A directly written claim with a name longer than 63 characters gets no `boxe.dev/sandbox` label, and a policy cannot select it by name (unit test).
- `boxectl lint` and the status summary know the label; the policy cookbook has a per-Sandbox recipe.

## P8.3 `CredentialProvider` and `CredentialGrant`

Depends on P5.9, which builds the registry and grant table as ConfigMaps.

Deliver (D103, D104): the cluster-scoped `CredentialProvider` and `CredentialGrant` CRDs. The Egress Gateway watches `CredentialProvider` instead of the registry in `boxe-system/boxe-install`; `boxe-credprovider-k8s` watches `CredentialGrant` instead of its grant ConfigMap. Each kind's status says whether its consumer accepted it and why not. RBAC lets only platform admins write either kind. The ConfigMaps are removed in place (v1alpha1 is unreleased).

Done when:
- An e2e test from a Guest: a credential URI is injected only while its `CredentialProvider` exists and a `CredentialGrant` covers the Sandbox's namespace. Removing either refuses the request and nothing is forwarded; re-creating it restores injection without a restart.
- A provider object whose SPIFFE ID does not match the provider's certificate fails closed, with a test.
- Until the first LIST of either kind has completed, every credential is refused (fail closed), with a test.
- The no-widening-field rule (ADR 0008) has a unit test over both kinds' schemas.
- Ordinary users and team members cannot write either kind (RBAC test).
- The credential e2e suites, examples, install docs, contracts and architecture section 6 use the CRDs; no ConfigMap registry or grant table remains.
