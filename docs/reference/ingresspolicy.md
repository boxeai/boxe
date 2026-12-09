---
title: IngressPolicy
weight: 5
description: IngressPolicy CRD schema, Caller matching rules, status, and ingress hostname format.
---

# IngressPolicy

Namespaced CRD (`boxe.boxeai.github.io/v1alpha1`, kind `IngressPolicy`, resource `ingresspolicies`, category `boxe`). Declares which Callers (People, Services, or same-namespace Sandboxes) may reach which declared [`spec.ports`](./sandbox.md#spec) of selected Sandboxes via `boxe-ingress`. Default-deny; rules are allow-only, union across selecting policies, and never conflict. Walkthrough: [Expose a Sandbox port](../guides/ingress.md); examples: [`examples/ingress-policies/`](../../examples/ingress-policies/).

## Example

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: coding-agent, namespace: research}
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/class: coding-agent}
  rules:
  - ports: [8080]
    from:
    - creator: {}
    - groups: [research-team]
    - sandboxes: {matchLabels: {boxe.dev/class: coding-agent}}
  - ports: [9000]
    from:
    - spiffeIDs: ["spiffe://boxe.local/ns/ci/sa/runner"]
    - emails: [reviewer@example.com]
```

## Fields

| Field | Type | Required | Description & validation |
|---|---|---|---|
| `spec` | object | yes | Target selector and allow rules. |
| `status` | object | no | Written by `boxe-controller`. |
| `spec.sandboxSelector` | selector | yes | Matches `boxe.dev/` labels only (`{}` matches all Sandboxes in the namespace). |
| `spec.sandboxSelector.matchLabels` | map[string]string | no | ≤16 entries; keys `boxe.dev/<name>`. |
| `spec.sandboxSelector.matchExpressions` | list | no | ≤16 items. |
| `spec.sandboxSelector.matchExpressions[].key` | string | yes | `boxe.dev/<name>`, ≤72 chars. |
| `spec.sandboxSelector.matchExpressions[].operator` | string | yes | `In`, `NotIn`, `Exists`, or `DoesNotExist`. |
| `spec.sandboxSelector.matchExpressions[].values` | []string | for `In`/`NotIn` | ≤16 values (non-empty for `In`/`NotIn`, empty otherwise). |
| `spec.rules` | list | yes | 1–32 rules. |
| `spec.rules[].ports` | []int | yes | 1–16 unique TCP ports (1–65535). |
| `spec.rules[].from` | list | yes | 1–16 Caller entries; each sets exactly one field below. |
| `spec.rules[].from[].creator` | `{}` | one of 5 | Person whose derived username equals the target's `boxe.dev/creator` stamp. |
| `spec.rules[].from[].groups` | []string | one of 5 | 1–32 unique exact, case-sensitive OIDC group names (1–256 chars). |
| `spec.rules[].from[].emails` | []string | one of 5 | 1–32 unique exact, case-sensitive verified emails (`local@domain`, 3–254 chars). |
| `spec.rules[].from[].spiffeIDs` | []string | one of 5 | 1–32 unique Service component SPIFFE IDs (`spiffe://<td >/ns/<ns>/sa/<sa>`, ≤512 chars; Sandbox SPIFFE IDs refused). |
| `spec.rules[].from[].sandboxes` | selector | one of 5 | Calling Sandbox in the **same namespace** (`{}` matches all; cross-namespace Sandboxes never match). |
| `spec.rules[].from[].sandboxes.matchLabels` | map[string]string | no | Same constraints as `spec.sandboxSelector.matchLabels`. |
| `spec.rules[].from[].sandboxes.matchExpressions` | list | no | Same constraints as `spec.sandboxSelector.matchExpressions`. |
| `spec.rules[].from[].sandboxes.matchExpressions[].key` | string | yes | `boxe.dev/<name>`, ≤72 chars. |
| `spec.rules[].from[].sandboxes.matchExpressions[].operator` | string | yes | `In`, `NotIn`, `Exists`, or `DoesNotExist`. |
| `spec.rules[].from[].sandboxes.matchExpressions[].values` | []string | for `In`/`NotIn` | ≤16 values. |
| `status.observedGeneration` | int | — | Generation evaluated. |
| `status.conditions` | []condition | — | `Accepted`: `True` (`Accepted`) or `False` (`Invalid` — allows nothing). |

## Decision flow and hostnames

1. `boxe-ingress` authenticates exactly one credential (component mTLS cert, `boxe-sandbox-token`, or OIDC cookie/bearer token), resolves the hostname to a live Sandbox + port, evaluates selecting valid `IngressPolicy` rules, and verifies the port is declared in `spec.ports`.
2. Pre-admission refusals return masked `403 not_allowed` (exact reason in [decision events](./decision-events.md); creators see exact reasons). Forwarded requests carry `boxe-caller` with all caller-supplied identity headers stripped.
3. **Hostnames:** `<port>-<name>.<namespace>.<ingress-domain>` (or `<port>-<name>.direct.<namespace>.<ingress-domain>` for directly created agent-sandbox Sandboxes; `<port>-<name>` ≤63 chars; also listed in [`status.hostnames`](./sandbox.md#status)). Calling from another Sandbox also requires an `EgressPolicy` with [`sandboxToken`](./egresspolicy.md#the-ingress-domain).
