# Creator stamp

Who created a Sandbox, recorded at admission from the request's user and never changed afterwards (architecture section 8). IngressPolicy's `creator: {}` Caller matches it. Built in P4.2 against agent-sandbox v1.0.12 on Kubernetes 1.37; the boxe `Sandbox` and `boxe-controller`'s copy added in P8.1 (D105, D108).

| Side | Who | What it does with this contract |
|---|---|---|
| Producer | kube-apiserver, by the admission policies in [`deploy/boxe/boxe-creator.yaml`](../../deploy/boxe/boxe-creator.yaml) | Writes the stamp on create and refuses every change |
| Propagator | `boxe-controller` (P8.1, D105) | Copies a boxe Sandbox's stamp onto the claim it creates for it, as itself, in both of the claim's places. The template and warm pool it renders for the Sandbox carry no stamp (P8.4) |
| Propagator | agent-sandbox controller | Copies a claim's stamp onto the adopted agent-sandbox Sandbox's pod template and pod, and a direct agent-sandbox Sandbox's onto its pod. boxe does not write these |
| Consumer | `internal/ingresspolicy` (P4.1) | Matches `creator` against the stamp |
| Consumer | `boxe-ingress` (P4.4, P4.5) | Reads the stamp of the target Sandbox's pod |

## The stamp

Annotation `boxe.dev/creator`. Its value is `request.userInfo.username` of the request that created the object, exactly as the API server authenticated it: an OIDC user as the API server's `--oidc-username-claim` and prefix produce it, a service account as `system:serviceaccount:<namespace>:<name>`. Groups, UID and extra are not recorded (see [Decisions](#decisions)).

| Object | Where | Written by | When |
|---|---|---|---|
| boxe `Sandbox` | `metadata.annotations` | admission | CREATE |
| `SandboxClaim` written directly | `metadata.annotations` | admission | CREATE |
| `SandboxClaim` written directly | `spec.additionalPodMetadata.annotations` | admission | CREATE |
| `SandboxClaim` of a boxe Sandbox | both places above | `boxe-controller`, copied from the boxe Sandbox | CREATE |
| `Sandbox` created directly | `metadata.annotations` | admission | CREATE |
| `Sandbox` created directly | `spec.podTemplate.metadata.annotations` | admission | CREATE |
| `Sandbox` adopted by a claim | `spec.podTemplate.metadata.annotations` | agent-sandbox controller, from the claim's `additionalPodMetadata` | adoption |
| Pod of a `Claimed` or `Direct` Sandbox | `metadata.annotations` | agent-sandbox controller | pod creation (direct, resume) or adoption |

A Sandbox adopted by a claim has no stamp in its own `metadata.annotations`: the controller, which is the only writer at adoption, may not set it there, and admission cannot read the claim. An unclaimed warm-pool Sandbox and its pod have no stamp anywhere. The controller also writes `agents.x-k8s.io/propagated-annotations: boxe.dev/creator` on the pod; nothing in boxe relies on it.

## Rules admission enforces

`R` is the request's username, `C` is `system:serviceaccount:agent-sandbox-system:agent-sandbox-controller`, `B` is `system:serviceaccount:boxe-system:boxe-controller`. In this table a bare `Sandbox` is agent-sandbox's.

| Object, operation | Rule | Policy |
|---|---|---|
| boxe `Sandbox` CREATE | `metadata` stamp equals `R`; filled in when left out, refused when it names anyone else | `boxe-creator-stamp-boxe-sandbox` (mutating), `boxe-creator-boxe-sandbox` |
| boxe `Sandbox` UPDATE | Stamp unchanged (presence and value), for every user | `boxe-creator-boxe-sandbox` |
| `SandboxClaim` CREATE by anyone but `B` | Both stamps equal `R`. If the request leaves them out they are filled in with `R`; if it names anyone else it is refused, not overwritten. No ownerReference to a boxe Sandbox (D108) | `boxe-creator-stamp-claim` (mutating), `boxe-creator-claim` |
| `SandboxClaim` CREATE by `B` | Not filled in. Both stamps present, non-empty and equal; exactly one controller ownerReference, to a boxe Sandbox (`boxe.samueltorres.github.io`, kind `Sandbox`) named as the claim, with a UID. Admission cannot read that Sandbox, so `B` is trusted to copy its stamp (D105) | `boxe-creator-claim` |
| `SandboxClaim` UPDATE | Both stamps unchanged (presence and value), for every user. No ownerReference to a boxe Sandbox may be added (removing one is allowed) | `boxe-creator-claim` |
| `Sandbox` CREATE by anyone but `C` | Both stamps equal `R`, filled in or refused as for a claim | `boxe-creator-stamp-sandbox` (mutating), `boxe-creator-sandbox` |
| `Sandbox` CREATE by `C` | No `metadata` stamp. A pod-template stamp is allowed (copied from a claim) | `boxe-creator-sandbox` |
| `Sandbox` UPDATE | `metadata` stamp unchanged, for every user. Pod-template stamp unchanged once set; while absent, only `C` may add it | `boxe-creator-sandbox` |
| `SandboxTemplate` CREATE, UPDATE | No stamp in `spec.podTemplate.metadata.annotations`. This holds for the templates `boxe-controller` renders from a `SandboxClass` too: they carry no stamp, and the stamp still travels on the claim (P8.4, D120) | `boxe-creator-template` |
| Pod CREATE with a stamp | Only by `C` | `boxe-creator-pod` |
| Pod UPDATE | Stamp unchanged once set; while absent, only `C` may add it | `boxe-creator-pod` |

All policies are `failurePolicy: Fail`. The validating policies refuse a missing stamp, so if the mutating policies are removed or fail, claims and direct Sandboxes cannot be created at all rather than being created unstamped. Status subresources are not matched; they cannot carry annotations.

Re-applying a manifest without the annotation, with `kubectl apply` or server-side apply, keeps the stamp: admission-added fields are not owned by the applier's field manager.

## Acting on someone's behalf

A platform creates boxe Sandboxes. As itself, the stamp names the platform; for the stamp to name a user, it impersonates that user as below, on the boxe Sandbox. `boxe-controller` never impersonates: it creates the claim as itself and copies the boxe Sandbox's stamp, the one writer admission lets name someone else (D105). Its ClusterRole has no `impersonate` rule.

A controller that creates claims or Sandboxes for a user (a portal, a CI system) uses Kubernetes user impersonation: it sends `Impersonate-User: <user>` (`kubectl --as`, client-go `rest.ImpersonationConfig`). The API server authorizes the impersonation, then authorizes and admits the request as that user, so the stamp names the user and the request can do only what the user's own RBAC allows. Without impersonation the stamp names the controller's own service account, and it cannot name anyone else.

Securing it: grant `impersonate` on `users` only to the controller's service account, scoped with `resourceNames` where the set of users is known. Do not grant `impersonate` on `groups` or `userextras` unless the user's authorization needs them; the stamp does not. The audit log records both the controller (`user`) and the user (`impersonatedUser`) for every such request.

## How consumers read it

For a pod in state `Claimed` or `Direct` per [Sandbox binding](sandbox-binding.md), the creator is the pod's `boxe.dev/creator` annotation. That is the one place present for both kinds of Sandbox, and kept across suspend and resume (the new pod is created from the stamped pod template). Rules for consumers:

- Read the stamp only from a pod the binding resolves to `Claimed` or `Direct`. A pod in any other state has no creator.
- An absent or empty stamp means no creator: `creator` matches no Caller. Sandboxes created before the policies were installed have none.
- Compare the stamp byte for byte with the Caller's identity mapped the same way the API server maps a user (see decisions). Never with a value the Caller supplies.

## Decisions

- **Username only.** Groups at creation time would go stale and are not what `creator` means; IngressPolicy's `groups` Caller already checks the Caller's live groups. UID is not set by every authenticator, and the username is what IngressPolicy and people name.
- **Mapping a Person to the stamp (decision D2).** `boxe-ingress` derives, from the Person's token, the string the API server would compute: the same issuer, username claim and an explicitly configured username prefix (no defaulting, so a prefix like `<issuer>#` must be written out), and compares it byte for byte with the stamp. A missing or non-string claim, an unverified email when the claim is `email` (`email_verified` not JSON `true`; absent counts as unverified unless the install declares the issuer's emails verified, stricter than the API server, which accepts it absent), or a mapped name starting with `system:` matches nothing. Built in P4.5 (`internal/personauth`, [ingress gateway](ingress-gateway.md#username-and-claims-d2-d6)). No OIDC subject is stored in the stamp and there is no mapping table. Revisit if people authenticate to the API server by something other than the organisation's OIDC (EKS IAM in phase 6), or with a CEL username expression a claim-plus-prefix pair cannot reproduce.
- **The agent-sandbox controller is trusted to propagate (decision D3)**, and is the only exemption. It may add a stamp where absent on a Sandbox's pod template and on a pod; it can never change one. Consumers read the stamp only from a pod the binding resolves to `Claimed` or `Direct`, and do not cross-check the claim: the controller is already the trusted source of every object Sandbox identity rests on. Revisit if agent-sandbox ever serves one Sandbox or pod to a second claim (the immutable stamp would keep the previous creator), or if the propagation test fails after an agent-sandbox upgrade. Being able to create pods or service-account tokens in `agent-sandbox-system` is equivalent to being the controller and is platform-admin only.
- **A request that names someone else is refused**, not silently overwritten, so a forging client learns it failed.
- **`boxe-controller` is trusted to propagate (D105).** It may write a creator other than its own only on a claim of the shape above; a compromised `boxe-controller` can create a claim naming anyone, which is no wider than constrained impersonation and gains nothing outside claims. Its own checks: it copies the stamp read live from the boxe Sandbox, makes no claim while it cannot read it or it is missing or empty, never adopts a claim it did not create for that Sandbox's UID, and reports `CreatorMismatch` for one whose stamps differ. A claim it forgets to stamp is refused, never stamped with its own name (`boxe-creator-stamp-claim` skips it).
