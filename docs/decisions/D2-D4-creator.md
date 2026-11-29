# D2–D4: creator stamp (raised by P4.2)

Ruled by the Fable decider on 2026-11-29 while the user was away. Applied in `docs/contracts/creator-stamp.md`, `deploy/boxe/boxe-creator.yaml` and `docs/plan/phase-4-ingress.md`.

## D2

**Question.** How does a Person authenticated at the ingress gateway map to the `boxe.dev/creator` stamp?

**Ruling.** `boxe-ingress` computes the string the API server would compute for the Person and compares it byte for byte with the pod's stamp. It uses the same issuer, the same username claim and an explicitly configured username prefix. Rejected: also storing the OIDC subject in the stamp; a mapping table.

**Reason.**
- The adversary is the Guest, which holds neither a Person's token nor Kubernetes credentials, so this is about correctness between trusted parties. What matters is that every error fails closed, and a wrong claim or prefix produces a string that matches no stamp.
- Storing the subject would make boxe depend on API server configuration that maps OIDC claims into `uid` or `extra`, which not every install controls. It would also force impersonating controllers to forge extras.
- A mapping table is one more writable object whose integrity decides who gets in.

**Requires.**
- P4.5's configuration names one issuer, a `usernameClaim` and an explicit `usernamePrefix`, with no defaulting.
- With claim `email`, `email_verified` must be true when present. Confirm this against the Kubernetes documentation.
- A mapped name starting with `system:` never matches.
- A missing claim means no match.
- The decision event records the mapped name.
- P4.5 done-when: a claim made through the API server by OIDC user A is reachable by A under `creator: {}` and not by B.
- `internal/ingresspolicy` does equality only, and an empty stamp matches nobody.
- Service and Sandbox Callers never match `creator` in v1.

**Revisit if** people authenticate to the API server by something other than the organisation's OIDC (EKS IAM in phase 6 is the likely case), the API server uses a CEL username expression that a claim-plus-prefix pair cannot reproduce, or more than one issuer is needed.

## D3

**Question.** Is the agent-sandbox controller's propagation of the stamp to the pod trusted?

**Ruling.** Yes. The stamp on a pod that the binding resolves to `Claimed` or `Direct` is the creator. There is no webhook, no boxe cross-checking controller, and no claim lookup in the gateway.

**Reason.**
- The binding contract already makes the agent-sandbox controller the source of every object that Sandbox identity, and so credential injection, is computed from. A controller that lied about a stamp could equally rewrite owner references, so checking the stamp alone defends nothing.
- The Guest has no Kubernetes credentials, and admission lets no one else write or change a stamp on a pod.
- A webhook adds the availability and trust cost P4.2 avoided.
- Reading claims in the gateway would catch only a stale stamp if agent-sandbox ever re-bound a Sandbox to a second claim, which v1.0.12 does not do.

**Requires.**
- P4.4/P4.5 read the stamp only from `Claimed`/`Direct` pods. Absent or empty means no creator.
- P4.G asserts on the pinned agent-sandbox version, and again on every upgrade:
  - a claimed pod's stamp equals its claim's;
  - the stamp survives suspend and resume;
  - an unclaimed warm pod has none;
  - deleting a claim deletes its Sandbox.
- Phase 5 docs: the ability to create pods or service-account tokens in `agent-sandbox-system` is equivalent to being the controller, and is platform-admin only.

**Revisit if** agent-sandbox gains Sandbox recycling or re-claiming (then switch to the claim cross-check), the propagation test fails on an upgrade, the threat model stops trusting the controller or team members, or `creator` starts gating something stronger than reaching a port.

## D4

**Question.** May a Sandbox created by the agent-sandbox controller carry a pod-template stamp at creation?

**Ruling.** Yes, on the pod template only. The Sandbox's own metadata stamp stays refused.

**Reason.**
- The update rule already lets the controller add the pod-template stamp where it is absent, so refusing it at creation only forces a second write of the same value.
- Refusing it could break claims that are served by creating a Sandbox when no warm one is free.
- Only the controller's identity gets the exemption.

**Requires.** A P4.2 follow-up e2e case: a claim against an empty or exhausted pool gets a Sandbox, its pod carries the claimer's stamp, and the Sandbox's own metadata has none. Record whether v1.0.12 creates or adopts in that case.

**Revisit if** that test shows v1.0.12 never creates a stamped template (tightening is then free), D3 is revisited (the two change together), or the controller is seen creating stamped Sandboxes that no claim owns.
