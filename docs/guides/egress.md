---
title: Write an EgressPolicy
weight: 2
description: Allow hosts, methods, paths, and credentials for Sandboxes, test offline with boxectl, and roll out safely in Audit mode.
---

# Write an EgressPolicy

An `EgressPolicy` defines what selected Sandboxes in its namespace may reach. Complete worked example: [`examples/egress-policies/coding-agent.yaml`](../../examples/egress-policies/coding-agent.yaml) and [`coding-agent.tests.yaml`](../../examples/egress-policies/coding-agent.tests.yaml). Full schema: [EgressPolicy reference](../reference/egresspolicy.md).

Core rules: **default deny** (no matching policy = no egress, DNS included), **allow-only union** across selecting policies, **fail closed** on invalid or conflicting policies, and **namespaced** ownership.

## 1. Select Sandboxes

Policies match only `boxe.dev/` labels (set by admin `SandboxClass`es or derived from identity — never writable by Sandbox creators):

- `boxe.dev/class: <class>` — every Sandbox of one class.
- Class `labels` (e.g. `boxe.dev/profile: coding`) — group multiple classes.
- `boxe.dev/sandbox: <name>` — one Sandbox (derived from identity, never on the pod).

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: coding-agent, namespace: research}
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/profile: coding}
  rules: []
```

## 2. Allow hosts, methods, paths, and credentials

Each rule picks one leg/verdict:

| Rule | Verdict | Default port | Notes |
|---|---|---|---|
| `https` | Inspect | `443` | Terminates TLS, matches `routes`, applies `effects`. |
| `tlsPassthrough` | Passthrough | required | Opaque TLS by SNI (for cert-pinning clients). No routes or credentials. |
| `http` | Inspect (cleartext) | `80` | Matches `routes`; credentials require `allowCleartextCredential: true`. |

Host patterns are exact (`api.anthropic.com`), single-label wildcard (`*.github.com`), or `*` (never matches the ingress domain). The gateway dials the policed hostname directly, never the Guest's dialled IP.

```yaml
  rules:
  - https:
      hosts: [api.anthropic.com]
      routes:
      - methods: [POST]
        paths: [/v1/messages, /v1/messages/count_tokens]
      effects:
        replaceHeaders:
        - header: x-api-key
          credentialUri: boxe-secret://k8s.boxe.dev/research/anthropic/api-key
  - tlsPassthrough:
      hosts: [pinned.example.com]
      ports: [443]
```

Key route rules:
- Omit `routes` to allow any method/path; `routes: []` denies all requests; omit `paths` on a route to allow any path for those `methods`.
- `*` matches one path segment; `**` matches one or more segments at the end only; `caseInsensitive: true` folds ASCII case on literal segments.
- **Ambiguous paths are denied (`path_not_canonical`), never normalised** (`..`, `//`, encoded `/`/`\`/`.`/`;`/`%`, non-ASCII).
- **Routes ignore query strings:** operations differing only by query (`?action=`, S3 `?acl`, Git `info/refs?service=...`) cannot be distinguished by route; enforce those limits in the credential/IAM policy (see [`git-readonly.yaml`](../../examples/egress-policies/git-readonly.yaml)).
- **Give credential rules narrow routes:** responses are not rewritten, so header-echoing endpoints would leak injected secrets (`boxectl lint` warns `BX306`). See [Credentials](credentials.md) and [Ingress (Sandbox-to-Sandbox)](ingress.md#other-sandboxes).

## 3. Combining policies, conflicts, and rejected policies

### Conflicts and rejected policies

When multiple policies select one Sandbox:
1. **Most-specific host pattern wins** on the same leg and port (exact > `*.domain` > `*`); less-specific patterns add nothing to a matched host.
2. **Routes union** only across rules naming the **same** `(pattern, leg, port)`.
3. **Verdicts and effects must agree** on the same `(pattern, leg, port)`. Mixing `https` with `tlsPassthrough`, or a credential in one policy with none in another, **rejects every conflicting policy** for that Sandbox (`Accepted=False`, reason `Conflict`) and denies all hosts they name.

Fix credential conflicts between a team-wide policy and an agent-specific policy either by putting the credential on both or excluding the agent from the team-wide selector with `NotIn`:

```yaml
sandboxSelector:
  matchExpressions:
  - {key: boxe.dev/class, operator: Exists}
  - {key: boxe.dev/profile, operator: NotIn, values: [coding]}
```

## 4. Test and lint offline

`boxectl` runs the gateway's own engine offline (ideal for CI; see [boxectl reference](../reference/boxectl.md)):

```shell
boxectl explain -f examples/egress-policies/coding-agent.yaml -n research \
  -l boxe.dev/profile=coding POST https://api.anthropic.com/v1/messages
boxectl test examples/egress-policies/coding-agent.tests.yaml
boxectl lint --fail-on warning -f examples/egress-policies/
```

Example `.tests.yaml`:

```yaml
policies: [coding-agent.yaml]
namespace: research
tests:
- name: model API with injected key
  labels: {boxe.dev/profile: coding}
  allow:
  - request: POST https://api.anthropic.com/v1/messages
    template: /v1/messages
    credential: x-api-key=boxe-secret://k8s.boxe.dev/research/anthropic/api-key
  deny:
  - {request: GET https://api.anthropic.com/v1/models, reason: NoMatchingRoute}
  - {request: POST https://api.anthropic.com/v1/messages/../models, reason: PathNotCanonical}
```

## 5. Roll out in Audit mode

`enforcementMode: Audit` relaxes **requests** on covered hosts (forwarding unmatched requests **without credentials** and logging `"mode":"Audit","would_deny":true`), never unlisted hosts.

1. **Discover hosts** with a short-lived Audit policy (`hosts: ["*"]`, `routes: []` — note this opens all uncovered HTTPS hosts while active; lint warns `BX103`) and inspect `would_deny` events across all `boxe-egress` replicas:

   ```shell
   for p in $(kubectl -n boxe-system get pods -l app.kubernetes.io/name=boxe-egress -o name); do
     kubectl -n boxe-system logs "$p" -c extproc --since=1h
   done | grep '"boxe.decision"' | grep '"would_deny":true'
   ```

2. **Tighten** into explicit host + route rules in Audit mode (e.g. [`npm-audit.yaml`](../../examples/egress-policies/npm-audit.yaml)) and delete the wildcard discovery policy.
3. **Preview enforcement** with `--as-enforce`, then flip `enforcementMode: Enforce`:

   ```shell
   boxectl test --as-enforce examples/egress-policies/npm-audit.tests.yaml
   ```

Note: `Enforce` and rejected policies always take precedence over `Audit` rules on matching patterns (`BX101`/`BX102`), and an `Audit` rule that conflicts with an `Enforce` rule rejects both.

## 6. Apply and check status

```shell
kubectl apply -f coding-agent.yaml
kubectl -n research get egresspolicy
```

`Accepted` reports `True`, `False` (`Invalid` — uncompilable or unknown field), or `False` (`Conflict` — clashes with another policy on a running Sandbox). Policy narrowings reset affected Sandboxes' open tunnels.

## Recipes

Every policy under [`examples/egress-policies/`](../../examples/egress-policies/) has a passing `.tests.yaml` beside it: `coding-agent.yaml`, `model-api.yaml`, `github-readonly.yaml`, `git-readonly.yaml`, `package-registries.yaml`, `npm-audit.yaml`, `s3-single-bucket.yaml`, `aws-role.yaml`, `a2a-caller.yaml`, and `sandbox-to-sandbox.yaml`.
