---
title: EgressPolicy
weight: 4
description: EgressPolicy CRD schema, validation rules, host/route matching, conflicts, effects, and Audit mode.
---

# EgressPolicy

Namespaced CRD (`boxe.boxeai.github.io/v1alpha1`, kind `EgressPolicy`, resource `egresspolicies`, category `boxe`). Defines allow-only outbound rules for selected Sandboxes in its namespace. Default-deny; multiple selecting policies union. Walkthrough: [Write an EgressPolicy](../guides/egress.md); full examples: [`examples/egress-policies/`](../../examples/egress-policies/).

## Example

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: coding-agent, namespace: research}
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/class: coding-agent}
  enforcementMode: Enforce
  rules:
  - https:
      hosts: [api.anthropic.com]
      routes:
      - {methods: [POST], paths: [/v1/messages, /v1/messages/count_tokens]}
      effects:
        replaceHeaders:
        - {header: x-api-key, credentialUri: boxe-secret://k8s.boxe.dev/research/anthropic/api-key}
  - tlsPassthrough:
      hosts: [pinned.example.com]
      ports: [443]
```

## Fields

### Top-level & `spec`

| Field | Type | Required / default | Description & validation |
|---|---|---|---|
| `spec` | object | yes | Policy specification. |
| `status` | object | no | Written by `boxe-controller`. |
| `spec.sandboxSelector` | label selector | yes | Matches `boxe.dev/` labels only (`boxe.dev/class`, class `labels`, derived `boxe.dev/sandbox`); `{}` matches all Sandboxes in the namespace. |
| `spec.sandboxSelector.matchLabels` | map[string]string | no | Exact label matches. |
| `spec.sandboxSelector.matchExpressions` | list | no | Set-based requirements (`key`, `operator`: `In`/`NotIn`/`Exists`/`DoesNotExist`, `values`). |
| `spec.sandboxSelector.matchExpressions[].key` | string | yes | Label key. |
| `spec.sandboxSelector.matchExpressions[].operator` | string | yes | `In`, `NotIn`, `Exists`, or `DoesNotExist`. |
| `spec.sandboxSelector.matchExpressions[].values` | []string | for `In`/`NotIn` | Values to match. |
| `spec.enforcementMode` | string | `Enforce` | `Enforce` or `Audit`. |
| `spec.rules` | list | yes | 1–128 allow rules; each sets exactly one of `https`, `http`, or `tlsPassthrough`. |

### Rules (`spec.rules[]`)

| Field | Type | Required / default | Description & validation |
|---|---|---|---|
| `spec.rules[].https` | object | one of 3 | TLS terminated and inspected (`Inspect`). |
| `spec.rules[].https.hosts` | []string | yes | 1–64 unique host patterns (exact, `*.domain`, or `*`). |
| `spec.rules[].https.ports` | []int | `[443]` | 1–16 unique ports (1–65535). |
| `spec.rules[].https.routes` | []route | omitted: any | ≤32 routes (`[]` denies all requests). |
| `spec.rules[].https.effects` | object | no | Exactly one of `replaceHeaders`, `resignAwsSigV4`, `sandboxToken`. |
| `spec.rules[].http` | object | one of 3 | Cleartext HTTP inspected (`Inspect`). |
| `spec.rules[].http.hosts` | []string | yes | 1–64 unique host patterns. |
| `spec.rules[].http.ports` | []int | `[80]` | 1–16 unique ports (1–65535). |
| `spec.rules[].http.routes` | []route | omitted: any | ≤32 routes. |
| `spec.rules[].http.effects` | object | no | Only `replaceHeaders`, requiring `allowCleartextCredential: true`. |
| `spec.rules[].http.allowCleartextCredential` | bool | `false` | Explicitly permits sending injected credentials over cleartext HTTP. |
| `spec.rules[].tlsPassthrough` | object | one of 3 | Opaque TLS by SNI (`Passthrough`; no routes or effects). |
| `spec.rules[].tlsPassthrough.hosts` | []string | yes | 1–64 unique host patterns. |
| `spec.rules[].tlsPassthrough.ports` | []int | yes (no default) | 1–16 unique ports (1–65535). |

### Route fields

| Field | Type | Required / default | Description & validation |
|---|---|---|---|
| `spec.rules[].https.routes[].methods`<br>`spec.rules[].http.routes[].methods` | []string | yes | 1–7 unique from `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`. |
| `spec.rules[].https.routes[].paths`<br>`spec.rules[].http.routes[].paths` | []string | omitted: any | 1–32 unique path templates (`*` one segment, trailing `**` one or more, literal segments without `%`/`*`/`.`/`..`, ≤1024 B). |
| `spec.rules[].https.routes[].caseInsensitive`<br>`spec.rules[].http.routes[].caseInsensitive` | bool | `false` | ASCII case-insensitive matching on literal path segments. |

### Effect fields

| Field | Type | Required | Description & validation |
|---|---|---|---|
| `spec.rules[].https.effects.replaceHeaders`<br>`spec.rules[].http.effects.replaceHeaders` | list | no | 1–8 entries (unique case-insensitive `header`), applied only when the Guest sends the header. |
| `spec.rules[].https.effects.replaceHeaders[].header`<br>`spec.rules[].http.effects.replaceHeaders[].header` | string | yes | HTTP token (1–256 B); `Host`, `boxe-*`, and `x-envoy-*` refused. |
| `spec.rules[].https.effects.replaceHeaders[].prefix`<br>`spec.rules[].http.effects.replaceHeaders[].prefix` | string | no | Prepended verbatim (e.g. `"Bearer "`); printable ASCII + tab only. |
| `spec.rules[].https.effects.replaceHeaders[].credentialUri`<br>`spec.rules[].http.effects.replaceHeaders[].credentialUri` | string | one of 2 | `boxe-secret://<provider>/<path>` (≤4096 B, ≥2 segments). |
| `spec.rules[].https.effects.replaceHeaders[].sandboxJwt`<br>`spec.rules[].http.effects.replaceHeaders[].sandboxJwt` | object | one of 2 | Mints a Sandbox Token for external OIDC relying parties. |
| `spec.rules[].https.effects.replaceHeaders[].sandboxJwt.audiences`<br>`spec.rules[].http.effects.replaceHeaders[].sandboxJwt.audiences` | []string | yes | Exactly 1 audience (1–256 printable ASCII, no spaces; `ingressAudience` and `sts.amazonaws.com` refused). |
| `spec.rules[].https.effects.replaceHeaders[].sandboxJwt.expirationSeconds`<br>`spec.rules[].http.effects.replaceHeaders[].sandboxJwt.expirationSeconds` | int | yes | 300–3600 s (cached until 1/3 lifetime remains). |
| `spec.rules[].https.effects.resignAwsSigV4` | object | no | Re-signs AWS SigV4 requests (`https` only). |
| `spec.rules[].https.effects.resignAwsSigV4.credentialUri` | string | yes | `boxe-secret://aws.boxe.dev/role/<ARN>` or `boxe-secret://k8s.boxe.dev/<ns>/<secret>`. |
| `spec.rules[].https.effects.resignAwsSigV4.endpoint` | object | no | Fixed `(region, service)` scope for non-AWS endpoints. |
| `spec.rules[].https.effects.resignAwsSigV4.endpoint.region` | string | yes | 1–64 `[a-z0-9-]`. |
| `spec.rules[].https.effects.resignAwsSigV4.endpoint.service` | string | yes | 1–64 `[a-z0-9-]`. |
| `spec.rules[].https.effects.sandboxToken` | object | no | Attaches `boxe-sandbox-token` for [ingress-domain](#the-ingress-domain) targets (`https` only). |
| `spec.rules[].https.effects.sandboxToken.audience` | string | yes | Must equal install's `ingressAudience`. |
| `spec.rules[].http.effects.resignAwsSigV4`<br>`spec.rules[].http.effects.resignAwsSigV4.credentialUri`<br>`spec.rules[].http.effects.resignAwsSigV4.endpoint`<br>`spec.rules[].http.effects.resignAwsSigV4.endpoint.region`<br>`spec.rules[].http.effects.resignAwsSigV4.endpoint.service`<br>`spec.rules[].http.effects.sandboxToken`<br>`spec.rules[].http.effects.sandboxToken.audience` | — | — | Shared schema type; refused on `http` by CEL validation. |

### Status

| Field | Type | Description |
|---|---|---|
| `status.observedGeneration` | int | Generation evaluated. |
| `status.conditions` | []condition | `Accepted`: `True` (`Accepted`), or `False` (`Invalid` or `Conflict`). Status reports only; gateways decide independently. |

## Semantics summary

- **Precedence & union:** Filter by `(leg, port)` → pick most-specific matching host pattern (exact > `*.domain` > `*`; less-specific patterns add nothing) → union `routes` across rules naming that exact slot.
- **Conflicts:** Disagreement on verdict (`https` vs `tlsPassthrough`) or `effects` for the same `(pattern, leg, port)` across selecting policies rejects **every** involved policy for that Sandbox and denies its hosts.
- **Routes & canonical paths:** Routes never match query strings; ambiguous paths (`..`, `//`, encoded `/`/`\`/`.`/`;`/`%`, non-ASCII) are denied, never normalised. `TRACE`/`CONNECT` never receive credentials.
- **Audit mode:** Relaxes unmatched requests on covered hosts (forwarding without credentials as `would_deny`), never unlisted hosts. `Enforce` and rejected policies always take precedence over `Audit` rules on matching slots.

## Effects

Effects run only on route-allowed requests; failures fail closed (never sent uncredentialed). `replaceHeaders` skips missing headers and rejects duplicate headers; `resignAwsSigV4` validates AWS scope against the hostname (or `endpoint`) and re-signs last; see [Credential Providers](./credential-providers.md#selecting-providers-credentialproviders) and [namespace policy](./credential-providers.md#the-namespace-policy).

## The ingress domain

`settings.ingressDomain` (default `sandboxes.internal`) is reserved for `sandboxToken` rules: `*` never matches it, and non-`sandboxToken` rules naming it are `Invalid`. `boxe-egress` strips any Guest `boxe-sandbox-token` header on all traffic, attaches a minted token, and forwards directly to `boxe-ingress`.
