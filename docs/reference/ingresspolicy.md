---
title: IngressPolicy
weight: 4
description: Every field of the IngressPolicy API, its limits, and how the Ingress Gateway decides which Callers reach which Sandbox ports.
---

# IngressPolicy

An `IngressPolicy` says which Callers may reach which ports of the Sandboxes it selects. It is namespaced and selects Sandboxes in its own namespace only. Ingress is default deny: a Sandbox no policy selects is reachable by nobody, and a selected one only on the ports and by the Callers some rule names. When several policies select one Sandbox, its Ingress Rules are the union of their rules. Rules only allow, so they never conflict.

A Caller is a Person (the organisation's OIDC login), a Service (mTLS with a component certificate) or another Sandbox (a Sandbox Token attached by the Egress Gateway). Every Caller comes through the Ingress Gateway, at the hostname `<port>-<sandbox>.<namespace>.<ingress-domain>`.

API group and version: `boxe.samueltorres.github.io/v1alpha1`. Kind `IngressPolicy`, resource `ingresspolicies`, category `boxe`.

## Example

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: IngressPolicy
metadata:
  name: coding-agent
  namespace: research
spec:
  sandboxSelector:
    matchLabels:
      boxe.dev/class: coding-agent
  rules:
  # The web UI on 8080: the Sandbox's creator, the research team,
  # and other coding-agent Sandboxes in this namespace.
  - ports: [8080]
    from:
    - creator: {}
    - groups: [research-team]
    - sandboxes:
        matchLabels:
          boxe.dev/class: coding-agent
  # The API on 9000: the CI runner's service account and one reviewer.
  - ports: [9000]
    from:
    - spiffeIDs: ["spiffe://boxe.local/ns/ci/sa/runner"]
    - emails: [reviewer@example.com]
```

For a Sandbox `research/b` of class `coding-agent`, created by `oidc:alice`: Alice, anyone in `research-team`, and any `coding-agent` Sandbox in `research` reach `https://8080-b.research.<ingress-domain>/`. The CI runner and the reviewer reach port 9000. Everyone else is refused, including a `coding-agent` Sandbox in another namespace, and every Caller on a port no rule names.

A port is reachable only if the Sandbox also declares it in [`spec.ports`](./sandbox.md#spec). The [ingress guide](../guides/ingress.md) shows each kind of Caller end to end.

## Fields

Paths below use `[]` for "every item of a list".

### IngressPolicy

| Field | Type | Required | Description |
|---|---|---|---|
| `spec` | object | yes | Which Callers may reach which ports, and of which Sandboxes. |
| `status` | object | no | Written by `boxe-controller`. See [Status](#status). |

### spec

| Field | Type | Required | Description | Validation |
|---|---|---|---|---|
| `spec.sandboxSelector` | [Sandbox label selector](#sandbox-label-selector) | yes | Selects the target Sandboxes in the policy's namespace. `{}` selects every Sandbox in the namespace. | Keys must start with `boxe.dev/`. |
| `spec.sandboxSelector.matchLabels` | map of string to string | no | Each key must have exactly this value. | At most 16 entries; keys `boxe.dev/<name>`. |
| `spec.sandboxSelector.matchExpressions` | list | no | Set-based requirements, ANDed. | At most 16 items. |
| `spec.sandboxSelector.matchExpressions[].key` | string | yes | Label key. | `boxe.dev/<name>`, at most 72 characters. |
| `spec.sandboxSelector.matchExpressions[].operator` | string | yes | `In`, `NotIn`, `Exists` or `DoesNotExist`. | |
| `spec.sandboxSelector.matchExpressions[].values` | list of string | for `In`, `NotIn` | Values to compare with. | At most 16. Non-empty for `In` and `NotIn`, empty for `Exists` and `DoesNotExist`. |
| `spec.rules` | list of rule | yes | The Ingress Rules. A Caller may reach a port when any rule names the port and has a `from` entry that matches the Caller. | 1 to 32 items. |

### spec.rules[]

| Field | Type | Required | Description | Validation |
|---|---|---|---|---|
| `spec.rules[].ports` | list of int | yes | The Sandbox ports the rule opens. | 1 to 16 items, unique, each 1 to 65535. |
| `spec.rules[].from` | list of from-entry | yes | Who may call. A Caller matches the rule when it matches any entry. | 1 to 16 items. |

### spec.rules[].from[]

Each entry sets exactly one field, and each field matches exactly one kind of Caller.

| Field | Type | Matches | Validation |
|---|---|---|---|
| `spec.rules[].from[].creator` | empty object, written `creator: {}` | The Person who created the target Sandbox: their Kubernetes username equals the Sandbox's creator stamp (`boxe.dev/creator`). Never a Service or a Sandbox. Matches nobody when the target carries no stamp, or the Person's username cannot be derived. | |
| `spec.rules[].from[].groups` | list of string | A Person in any of these groups of the OIDC login. Exact, case-sensitive. | 1 to 32 items, unique, each 1 to 256 characters. |
| `spec.rules[].from[].emails` | list of string | A Person whose verified email is one of these. Exact, case-sensitive; an unverified email matches nothing. | 1 to 32 items, unique, each 3 to 254 characters of the form `local@domain`. |
| `spec.rules[].from[].spiffeIDs` | list of string | A Service whose verified component certificate names one of these SPIFFE IDs. Exact. | 1 to 32 items, unique, each `spiffe://<trust-domain>/ns/<namespace>/sa/<service-account>`, at most 512 characters. Sandbox SPIFFE IDs are refused. |
| `spec.rules[].from[].sandboxes` | [Sandbox label selector](#sandbox-label-selector) | A calling Sandbox in the policy's own namespace whose `boxe.dev/` labels the selector matches. `{}` matches every Sandbox in the namespace. Sandboxes in other namespaces never match. | As `spec.sandboxSelector`. |
| `spec.rules[].from[].sandboxes.matchLabels` | map of string to string | | At most 16 entries; keys `boxe.dev/<name>`. |
| `spec.rules[].from[].sandboxes.matchExpressions` | list | | At most 16 items. |
| `spec.rules[].from[].sandboxes.matchExpressions[].key` | string | | `boxe.dev/<name>`, at most 72 characters. |
| `spec.rules[].from[].sandboxes.matchExpressions[].operator` | string | | `In`, `NotIn`, `Exists` or `DoesNotExist`. |
| `spec.rules[].from[].sandboxes.matchExpressions[].values` | list of string | | At most 16. Non-empty for `In` and `NotIn`, empty otherwise. |

A Sandbox is never matched by SPIFFE ID, group, email or creator, and a Service is never the creator.

### Sandbox label selector

The same fields and meaning as a Kubernetes label selector, restricted to keys that start with `boxe.dev/`: the labels boxe sets (`boxe.dev/class`, and `boxe.dev/sandbox`, the Sandbox's name, which boxe derives from its identity; a directly written claim or Sandbox whose name is over 63 characters lacks it) and the labels a SandboxClass adds. A Sandbox cannot choose them, so it cannot choose who reaches it, or which rules it matches as a Caller. Requirements are ANDed.

### Status

| Field | Type | Description |
|---|---|---|
| `status.observedGeneration` | int | The generation the conditions describe. |
| `status.conditions` | list of condition | Holds the `Accepted` condition. |

| Status | Reason | Meaning |
|---|---|---|
| `True` | `Accepted` | The policy is in force. |
| `False` | `Invalid` | The Ingress Gateway refuses the policy, for example because it holds a field this build of boxe does not know. A refused policy allows nothing. |

There is no `Conflict` reason: Ingress Rules only allow. The status reports; the Ingress Gateway validates each policy itself before using it.

`kubectl get ingresspolicies` shows the columns `Accepted` and `Age`.

## How a request is decided

1. The Ingress Gateway authenticates the Caller by exactly one credential: a client certificate (Service), a `boxe-sandbox-token` header (Sandbox), its session cookie or an `Authorization: Bearer` token from the OIDC issuer (Person).
2. It resolves the hostname to a live Sandbox and port.
3. It collects every valid `IngressPolicy` in the Sandbox's namespace whose `sandboxSelector` matches the Sandbox's `boxe.dev/` labels, and allows the request if any rule names the port and has a `from` entry matching the Caller.
4. It checks that the Sandbox's pod declares the port, then `boxe-node` on the Sandbox's node checks the port and the Sandbox's identity again and delivers the connection.

Every refusal after authentication is the same `403 not_allowed` on the wire, so a Caller learns nothing about Sandboxes it is not admitted to. The exact reason is in the [decision event](./decision-events.md).

The Guest's server receives the request with one header set by the gateway, `boxe-caller`, naming the verified Caller (for example `kind=person, issuer="https://idp.example.com", subject="alice-id", username="oidc:alice@example.com", ...`). The gateway removes every other `boxe-` header and the common identity headers a Caller could forge, and never forwards a Person's bearer token or session cookie.

## Hostnames

| Sandbox | Hostname |
|---|---|
| A boxe `Sandbox` (or a `SandboxClaim`) named `<name>` | `<port>-<name>.<namespace>.<ingress-domain>` |
| An agent-sandbox Sandbox created directly | `<port>-<name>.direct.<namespace>.<ingress-domain>` |

The `<port>-<name>` label must fit in 63 characters. The ingress domain is an install setting, `sandboxes.internal` unless the install changed it ([install settings](./install-settings.md)). A Sandbox's status lists its hostnames under [`status.hostnames`](./sandbox.md#status).

## More examples

Open a port to the Sandbox's creator only:

```yaml
spec:
  sandboxSelector: {}
  rules:
  - ports: [3000]
    from:
    - creator: {}
```

Let one class of Sandboxes call another (the callers also need an `EgressPolicy` rule with the [`sandboxToken`](./egresspolicy.md#the-ingress-domain) effect):

```yaml
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/class: reviewer}
  rules:
  - ports: [8080]
    from:
    - sandboxes:
        matchExpressions:
        - {key: boxe.dev/class, operator: In, values: [coding-agent, planner]}
```

Let an in-cluster service call a Sandbox's API:

```yaml
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/class: coding-agent}
  rules:
  - ports: [9000]
    from:
    - spiffeIDs: ["spiffe://boxe.local/ns/ci/sa/runner"]
```

Complete files are in [`examples/ingress-policies/`](../../examples/ingress-policies/).
