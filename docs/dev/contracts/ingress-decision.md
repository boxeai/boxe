---
title: Ingress decision
weight: 12
description: How the Ingress Gateway decides whether a verified Caller may reach a port of a Sandbox, the inputs of ingresspolicy.Decide, the Caller and the reasons.
---

# Ingress decision

How the Ingress Gateway decides whether a verified Caller may reach a port of a target Sandbox: the inputs, how a Caller is represented, the semantics of `IngressPolicy`, and the fixed set of reasons. The decision is a pure function, `ingresspolicy.Decide` in `internal/ingresspolicy`. The API is `IngressPolicy` in `api/v1alpha1/ingresspolicy_types.go` ([reference](../../reference/ingresspolicy.md)), CRD in `deploy/charts/boxe/crds/`.

| Side | Who | What it does with this contract |
|---|---|---|
| Source | Team (writes `IngressPolicy`), creator stamping (writes `Target.Creator`) | Says who may reach what |
| Engine | `internal/ingresspolicy` | Decides; no I/O |
| Consumer | `boxe-ingress-extproc run` (`internal/ingress`, `internal/personauth`) | Authenticates the Caller, resolves the target, builds the `Input`, forwards only on `Allowed` ([ingress gateway](ingress-gateway.md)) |
| Consumer | `boxe-controller` | Calls `Validate` per policy and writes the `Accepted` condition |
| Consumer | `boxectl` (`internal/ctl`, `internal/lint`) | `test` calls `Decide`; `explain` calls `Considered`, which decides as `Decide` does and also lists every from entry weighed, in order, with whether it matched; `lint` calls `Validate` |

## Inputs

`Decide(Input) Decision`. Every field comes from what the gateway verified, never from request headers or anything the Guest sends.

| Field | Source | Notes |
|---|---|---|
| `Policies` | Watch cache of `IngressPolicy` | Policies outside the target's namespace and those whose `sandboxSelector` does not match it are ignored, so passing every policy in the namespace is correct. Order does not matter |
| `Target.Namespace`, `Target.Name` | The request's hostname `<port>-<sandbox>.<namespace>.<ingress-domain>`, resolved to a live Sandbox | Both required. The gateway denies an unknown Sandbox before calling the engine |
| `Target.UID` | The live Sandbox | Recorded, not decided on |
| `Target.Labels` | The Sandbox binding's `selectionLabels` ([sandbox binding](sandbox-binding.md)) | Keys without the prefix `boxe.dev/` are dropped by the engine anyway |
| `Target.Creator` | The [creator stamp](creator-stamp.md) | The Kubernetes username the API server saw on the creating request. Empty when none is stamped: `creator` then matches nobody |
| `Port` | The hostname's `<port>` | `0` is `InvalidInput`. The gateway denies a port that does not parse before calling the engine |
| `Caller` | The gateway's authentication | Exactly one kind, below |

## Caller

`Caller` has three pointer fields; exactly one is set. None or more than one is `InvalidInput`.

| Kind | Field | Authenticated by | Fields | Required |
|---|---|---|---|---|
| Person | `Caller.Person` | OIDC: browser session or bearer token, verified against the configured issuer | `Issuer` (`iss`), `Subject` (`sub`), `Username`, `Email` (`email`), `EmailVerified` (`email_verified`), `Groups` (the groups claim) | `Issuer`, `Subject` |
| Service | `Caller.Service` | mTLS with a component certificate | `SPIFFEID`: the certificate's single URI SAN, verified against the component trust bundle | A valid SPIFFE ID |
| Sandbox | `Caller.Sandbox` | Sandbox Token attached by the Egress Gateway: signature, audience and expiry checked, then `sub` resolved to the live Sandbox | `SPIFFEID` (`sub`), `Namespace`, `SandboxName`, `SandboxUID`, `PodUID`, `Labels` (the live Sandbox's `selectionLabels`) | `SPIFFEID` of the form `spiffe://<td>/ns/<Namespace>/sandbox/<name>` or `.../direct/<name>`, `Namespace` equal to the namespace in it, `SandboxUID` |

`Person.Username` is the Kubernetes username the install's API server authentication would give this Person (its username claim and prefix), derived from the verified token. It is what `creator` compares with the stamp, so the creator stamp and the gateway derive it the same way. When it cannot be derived it is empty and `creator` never matches.

`SandboxUID` is required so that a Sandbox Caller can only be built from a Sandbox the gateway found alive; a token for a deleted Sandbox is refused by the gateway before this point.

## Semantics

- **Default deny.** A target no valid policy selects is reachable by nobody. A selected one is reachable on a port only by a Caller that a `from` entry of a rule naming that port matches.
- **Selection.** A policy selects a target when it is in the target's namespace and its `sandboxSelector` (a label selector over `boxe.dev/` keys only) matches the target's `boxe.dev/` labels. An empty selector selects every Sandbox in the namespace.
- **Union.** The target's Ingress Rules are the union of the rules of every valid selecting policy. Rules only allow, so they never conflict and order never changes the verdict.
- **From entries.** Each names exactly one kind, and each kind matches exactly one Caller kind:

| Entry | Matches | Comparison |
|---|---|---|
| `creator: {}` | A Person whose `Username` equals `Target.Creator` | Exact; nothing matches when either is empty |
| `groups: [...]` | A Person with any listed group | Exact, case-sensitive |
| `emails: [...]` | A Person whose `Email` is listed and `EmailVerified` is true | Exact, case-sensitive |
| `spiffeIDs: [...]` | A Service whose `SPIFFEID` is listed. Entries must be component IDs `spiffe://<td>/ns/<ns>/sa/<sa>` | Exact |
| `sandboxes: {selector}` | A Sandbox Caller in the policy's namespace (which is the target's) whose `boxe.dev/` labels the selector matches. An empty selector matches every Sandbox in the namespace | Label selector |

  A Sandbox is never matched by SPIFFE ID, group, email or creator, and a Sandbox in another namespace is never matched at all. A Service is never the creator.
- **Invalid policies.** A policy that fails `Validate` (everything the CRD schema checks, for policies that bypassed it) allows nothing. `boxe-controller` reports it as `Accepted=False`, reason `Invalid`; a valid one as `Accepted=True`, reason `Accepted` (the condition and reason constants are shared with `EgressPolicy`). There is no `Conflict` for ingress.
- **Deciding rule.** On allow, `Decision.Rule` names the first allowing entry in (policy name, rule index, from index) order: `<ns>/<policy> rules[i].from[j].<kind> port <p>`. On deny it is nil.

## Reasons

`Decision.Reason` is one of these. A consumer that sees any other value denies.

| Reason | Allowed | When |
|---|---|---|
| `Allowed` | yes | A rule allowed the Caller on the port |
| `NoPolicy` | no | No policy selects the target |
| `NoMatchingRule` | no | Valid policies select the target, but none has a rule naming the port with an entry matching the Caller |
| `PolicyInvalid` | no | As `NoMatchingRule`, and a policy that may select the target (its selector matches, or cannot be parsed) failed validation |
| `InvalidInput` | no | Port 0, a target without namespace or name, or a Caller that is not exactly one well-formed kind |

The gateway adds its own denials (Caller not authenticated, unknown Sandbox, a target without an identity, policy cache not synced or not trusted, all before the engine runs; and a port the pod does not declare, after it, so the port check tells nothing to a Caller the rules do not admit). Those are gateway reasons, not engine reasons ([ingress gateway](ingress-gateway.md#what-the-gateway-checks-on-every-request)), and none contacts a node.

## Example

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: IngressPolicy
metadata:
  name: coding-agent
  namespace: research
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/class: coding}
  rules:
  - ports: [8080]
    from:
    - creator: {}
    - groups: [research-team]
    - sandboxes: {matchLabels: {boxe.dev/class: coding}}
  - ports: [9000]
    from:
    - spiffeIDs: ["spiffe://boxe.local/ns/ci/sa/runner"]
```

For a target `research/b` labelled `boxe.dev/class: coding` and created by `oidc:alice`: Alice, anyone in `research-team`, and any `coding` Sandbox in `research` reach port 8080; the CI runner's service account reaches 9000; everything else is denied, including a `coding` Sandbox in another namespace (`NoMatchingRule`) and any Caller on port 8081 (`NoMatchingRule`).
