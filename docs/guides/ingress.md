---
title: Expose a Sandbox port
weight: 4
description: Expose Sandbox ports through the Ingress Gateway to people, services, and other Sandboxes using IngressPolicy.
---

# Expose a Sandbox port

All inbound traffic to a Sandbox enters through `boxe-ingress` (shell/exec stay on the Kubernetes API under RBAC). Exposing a port requires two things:

1. **The Sandbox declares the TCP port** in `spec.ports` (Guest server must speak HTTP/1.1; h2c is unsupported).
2. **An `IngressPolicy` admits the Caller** on that port (default-deny; rules union and never conflict).

| Caller | Authenticated by | Matched in `IngressPolicy` by |
|---|---|---|
| Person | OIDC browser session (`__Host-boxe-session`) or CLI bearer token | `creator`, `groups`, `emails` |
| Service | mTLS component certificate (`boxe.dev/component-identity`) | `spiffeIDs` |
| Sandbox | Sandbox Token attached by `boxe-egress` | `sandboxes` (same namespace only) |

Full schema: [IngressPolicy reference](../reference/ingresspolicy.md).

## 1. Declare the port and hostname

```shell
boxectl sandbox create b --class reviewer -n research --port 8080
```

Each declared port gets hostname `https://<port>-<sandbox>.<namespace>.<ingress-domain>/` (visible in `boxectl sandbox get` and `status.hostnames`; directly created agent-sandbox Sandboxes use `.direct.<namespace>.`). Callers trust `ClusterTrustBundle` signer `boxe.dev/ingress-serving`. DNS setup: [DNS for the ingress domain](../install.md#dns-for-the-ingress-domain).

## 2. Write and test an `IngressPolicy`

Example ([`examples/ingress-policies/people-and-services.yaml`](../../examples/ingress-policies/people-and-services.yaml)):

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: coding-agent, namespace: research}
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/profile: coding}
  rules:
  - ports: [8080]
    from:
    - creator: {}                                        # matches immutable boxe.dev/creator stamp
    - groups: [research-team]                            # exact, case-sensitive OIDC group
    - sandboxes: {matchLabels: {boxe.dev/profile: coding}}
  - ports: [9000]
    from:
    - spiffeIDs: ["spiffe://boxe.local/ns/ci/sa/runner"]
```

Test, lint, and explain offline before applying:

```shell
boxectl test examples/ingress-policies/people-and-services.tests.yaml
boxectl lint --fail-on warning -f examples/ingress-policies/people-and-services.yaml
boxectl explain -f examples/ingress-policies/people-and-services.yaml -n research \
  -l boxe.dev/profile=web-app --creator alice --person bob --groups research-team INGRESS 9090
kubectl apply -f ingress-policy.yaml
```

## Callers

### People

Requires [OIDC for people](../install.md#oidc-for-people) configured on the install (matching the API server's username claim/prefix so `creator: {}` works).
- **Browser:** Open the hostname; unauthenticated requests redirect through `login.<ingress-domain>` and set a host-only `__Host-boxe-session` cookie (default 30 min, bound to that single hostname).
- **CLI:** Pass `Authorization: Bearer $TOKEN` with `--cacert ingress-ca.pem` (`boxe.dev:ingress-serving:primary`).

Person credentials are stripped before forwarding.

### Services

Mount a projected `podCertificate` (`boxe.dev/component-identity`) and `clusterTrustBundle` (`boxe.dev/ingress-serving`), and dial the hostname with mTLS (`spiffe://<trust-domain>/ns/<ns>/sa/<sa>` matched by `spiffeIDs`).

### Other Sandboxes

Sandbox-to-Sandbox calls traverse `boxe-egress` → `boxe-ingress` → `boxe-node` (never pod-to-pod). Both halves are required (full example: [`examples/egress-policies/sandbox-to-sandbox.yaml`](../../examples/egress-policies/sandbox-to-sandbox.yaml) and [`examples/ingress-policies/sandbox-to-sandbox.yaml`](../../examples/ingress-policies/sandbox-to-sandbox.yaml)):

1. **Target `IngressPolicy`** admits the caller via `sandboxes:` (same namespace only).
2. **Caller `EgressPolicy`** uses `sandboxToken` on an `https` rule naming hosts in `<ingress-domain>` (e.g. `*.research.sandboxes.internal`) with `audience` equal to `settings.ingressAudience` (`boxe-ingress`):

   ```yaml
   - https:
       hosts: ["*.research.sandboxes.internal"]
       routes:
       - {methods: [POST], paths: [/v1/review]}
       effects:
         sandboxToken: {audience: boxe-ingress}
   ```

The ingress domain is reserved: `*` never matches it, and any non-`sandboxToken` rule naming it is `Invalid`. New ingress hostnames are rate-limited per Sandbox (`429 ingress_rate_limited`). A2A over HTTP + SSE works on this path ([`examples/egress-policies/a2a-caller.yaml`](../../examples/egress-policies/a2a-caller.yaml)).

## What the Guest receives and refusal behaviour

- **Identity header:** `boxe-ingress` strips all caller-supplied `boxe-*`, `x-boxe-*`, and common proxy identity headers (`x-forwarded-user`, `x-forwarded-client-cert`, etc.) and injects a single RFC 8941 `boxe-caller` header naming the verified Caller (`kind=person|service|sandbox`, plus identity fields).
- **Uniform refusals:** Every refusal between authentication and admission returns `403 not_allowed` on the wire so Callers cannot probe Sandbox existence; the exact reason is in the decision event (join on `x-request-id`; creators see exact reasons). Other statuses: `401` unauthenticated, `404 host_unknown`, `421 host_sni_mismatch`, `403 port_not_exposed`, `502 delivery_failed`, `503` fail-closed.
- **Streams:** HTTP/1.1 WebSockets and SSE stream unbuffered with a 3600 s idle timeout (no HTTP/2 extended CONNECT).
- **Key risks:** All Sandboxes share one `<ingress-domain>` browser site (`SameSite=Lax` cross-Sandbox CSRF — check CSRF tokens/`Origin` in apps); namespace-wide policies open declared ports on all selected Sandboxes. See [Security](../security.md#residual-risks).
