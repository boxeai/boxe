---
title: Write an EgressPolicy
weight: 2
description: Allow a Sandbox the hosts, methods and paths it needs, check it offline with boxectl, roll it out in Audit mode, and read why a policy was rejected.
---

# Write an EgressPolicy

An `EgressPolicy` says what the Sandboxes it selects may send out. This guide builds one for a coding agent: a model API with an injected key, read-only GitHub for one organisation, package downloads and one host passed through uninspected. The finished policy is [`examples/egress-policies/coding-agent.yaml`](../../examples/egress-policies/coding-agent.yaml), with its tests in [`coding-agent.tests.yaml`](../../examples/egress-policies/coding-agent.tests.yaml).

Four rules hold throughout:

- **Default deny.** A Sandbox that no Egress Policy selects has no egress at all, DNS included.
- **Rules only allow.** A Sandbox's effective policy is the union of every policy that selects it.
- **Fail closed.** An invalid policy, a conflict, or a gateway that cannot read policy denies.
- **Namespaced.** A policy selects Sandboxes only in its own namespace. Who may write one is Kubernetes RBAC on that namespace.

## 1. Select the Sandboxes

A policy selects Sandboxes by their labels. Those labels come from the Sandbox's SandboxClass, which a platform admin writes, and from the Sandbox's name; nobody creating a Sandbox can add or change them:

| Label | Set by | Use it to select |
|---|---|---|
| `boxe.dev/class: <class name>` | boxe, on every pod of the class | every Sandbox of one class |
| the class's own `labels` (keys under `boxe.dev/`) | the class's admin | several classes at once, grouped by a label they share |
| `boxe.dev/sandbox: <Sandbox name>` | boxe, from the Sandbox's identity; never on the pod itself | exactly one Sandbox. Every boxe Sandbox has it; a directly written claim or Sandbox whose name is over 63 characters does not |

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata:
  name: coding-agent
  namespace: research
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/profile: coding}
  rules: []
```

`boxe.dev/profile: coding` is a label the class sets. To select every Sandbox of class `agent` instead, write `matchLabels: {boxe.dev/class: agent}`. `matchExpressions` works too, for example `{key: boxe.dev/class, operator: In, values: [agent, docker]}`.

`boxectl sandbox classes` prints the labels each class's Sandboxes get and the policies that would select them. Only `boxe-controller` may set `boxe.dev/class`; admission refuses it from anyone else. Nobody sets `boxe.dev/sandbox`: boxe derives it from the identity a Sandbox's certificate names, so even a pod made from another Sandbox's template is selected under its own name. `boxectl sandbox get` prints a Sandbox's labels, `boxe.dev/sandbox` included. See [Sandboxes and classes](sandboxes.md) for how classes are written and granted.

## 2. Allow a host

Each rule is one of three kinds. The kind is the Verdict the host gets:

| Rule | Verdict | What the Egress Gateway does | Default port |
|---|---|---|---|
| `https` | Inspect | Terminates TLS with a leaf it mints for the name, then decides each request against `routes` and applies the rule's `effects` | 443 |
| `tlsPassthrough` | Passthrough | Copies the TLS bytes through by server name. No routes, no credentials | none: `ports` is required |
| `http` | Inspect (cleartext) | Decides each cleartext request against `routes` | 80 |

```yaml
  rules:
  - https:
      hosts: [api.anthropic.com]
```

`hosts` entries are an exact name, `*.name` (exactly one label: `*.example.com` matches `a.example.com`, not `a.b.example.com` or `example.com`), or `*`. `ports` overrides the default port. Cleartext and TLS to the same host are separate legs: an `https` rule does not allow `http://` to the host.

Anything else is denied: a host no rule names, TLS with no server name, a protocol that is neither TLS nor HTTP. The Guest's DNS relay answers only names some rule covers and returns NXDOMAIN for the rest. The gateway dials the policed hostname itself; it never connects to the IP address the Guest supplied.

## 3. Allow methods and paths

An `https` or `http` rule's `routes` list the requests it allows:

```yaml
  - https:
      hosts: [api.anthropic.com]
      routes:
      - methods: [POST]
        paths: [/v1/messages, /v1/messages/count_tokens]
```

| You write | It means |
|---|---|
| no `routes` | any method and path |
| `routes: []` | no request at all: the host is still Inspected and each request gets 403 |
| a route without `paths` | any path, for the route's methods |
| `methods` | required, from `GET HEAD POST PUT PATCH DELETE OPTIONS` (case-sensitive). Any other method, such as `TRACE`, matches no route |
| `*` in a path | exactly one segment |
| `**` in a path | one or more segments, last segment only |
| a path ending in `/` | that one trailing slash: `/v2/` matches `/v2/` only |
| `caseInsensitive: true` | literal segments match without regard to ASCII case (GitHub's owner and repository names are case-insensitive) |

A denied request gets `403` with a `boxe-deny-reason` header (`route_not_matched`).

### Routes never see the query string

Routes match the method and the path, never the query. Two operations that differ only in their query cannot be told apart: `?action=` style APIs, S3 subresources such as `?acl` or `?delete`, GraphQL over `GET`.

Git shows what that means. A clone is `GET /<repo>/info/refs?service=git-upload-pack` and then `POST /<repo>/git-upload-pack`. A push is `GET /<repo>/info/refs?service=git-receive-pack` and then `POST /<repo>/git-receive-pack`. A read-only rule, as in [`git-readonly.yaml`](../../examples/egress-policies/git-readonly.yaml):

```yaml
      routes:
      - methods: [GET]
        paths: [/acme/*/info/refs]
      - methods: [POST]
        paths: [/acme/*/git-upload-pack]
```

denies the push, because no route allows `POST /<repo>/git-receive-pack`. It does allow the receive-pack advertisement, `GET /<repo>/info/refs?service=git-receive-pack`, with the token: that is a read of ref names and object IDs, which may be more than a clone lists (`receive.hideRefs` differs from `uploadpack.hideRefs`, and the advertisement carries `.have` lines). Where the difference is only in the query, put the limit in the credential instead: a read-only token, an IAM policy.

### Ambiguous paths are denied, not normalised

On a host whose rules have routes, a path an upstream could read differently from the matcher is denied (`path_not_canonical`), never rewritten:

- an encoded `/`, `\`, `.`, `;`, `%` or control byte, or a malformed escape (`/repos/acme%2F..%2Fother`);
- a dot segment (`/v1/messages/../models`);
- an empty segment other than one trailing slash (`/v1//messages`);
- a byte outside RFC 3986 `pchar`, such as non-ASCII or a space;
- a path that does not start with `/`.

Clients that build normal URLs never meet this.

## 4. Inject a credential

A rule's `effects` act on the requests it allows. The Guest sends a Placeholder; the Egress Gateway puts the real value in:

```yaml
  - https:
      hosts: [api.anthropic.com]
      routes:
      - methods: [POST]
        paths: [/v1/messages, /v1/messages/count_tokens]
      effects:
        replaceHeaders:
        - header: x-api-key
          credentialUri: boxe-secret://k8s.boxe.dev/research/anthropic/api-key
```

A rule has one kind of effect: `replaceHeaders` (API keys, bearer tokens, Basic auth, or a Sandbox Token for an upstream that trusts boxe), `resignAwsSigV4` (AWS) or `sandboxToken` (calls to another Sandbox, see [Ingress](ingress.md#other-sandboxes)). A Secret is served only after an admin's Credential Grant, in the Kubernetes provider's namespace policy, lets the Sandbox's namespace read it. [Credentials](credentials.md) covers all of it.

Give every credential rule narrow routes. The gateway does not rewrite responses, so an allowed path whose response echoes request headers shows the secret to the Guest. `boxectl lint` warns (BX306) on a credential whose routes are omitted or reach every path below a `**`.

## 5. Pass a pinned host through

A client that pins its server's certificate fails against the gateway's minted leaf. A `tlsPassthrough` rule lets it through by server name, uninspected and without credentials:

```yaml
  - tlsPassthrough:
      hosts: [pinned.example.com]
      ports: [443]
```

The gateway still checks the server name against the rule and dials that name itself, but it sees nothing inside the connection.

## 6. How several policies combine

Every policy that selects a Sandbox adds its rules. The gateway decides each connection and request in this order:

1. **The most specific host pattern decides.** For a name, an exact pattern beats `*.name`, which beats `*`, on the same leg (`https`, `http` or passthrough) and port. A less specific pattern's rules do not apply to that name at all, even when they would allow more.
2. **Routes add up only at the same pattern, leg and port.** Two policies that both name `api.github.com` on 443 allow the union of their routes. A `*.github.com` rule's routes add nothing for `api.github.com` when another rule names `api.github.com` exactly.
3. **One answer per pattern and port.** Every rule naming the same pattern, leg and port must agree on the Verdict (not `https` in one policy and `tlsPassthrough` in another) and on the effects (the same credential, or all none). Otherwise the policies conflict.

`boxectl lint` flags the surprising cases: a wildcard rule shadowed by a more specific one (BX201), routes that add nothing because another rule allows every request (BX202).

### Conflicts and rejected policies

When two policies that select one Sandbox conflict, both are rejected for that Sandbox. A rejected policy fails closed: it allows nothing, and it keeps denying every host it names, even where another policy's wildcard would allow it. Its `Accepted` condition turns `False` with reason `Conflict` and says which rules clash. Policies that do not conflict keep working.

The usual case is a credential on one rule and none on another. A team-wide policy allows `api.github.com` for every Sandbox; a per-agent policy adds a token for the coding agents:

```yaml
# team-wide: every Sandbox of the namespace may read GitHub anonymously
spec:
  sandboxSelector:
    matchExpressions:
    - {key: boxe.dev/class, operator: Exists}
  rules:
  - https:
      hosts: [api.github.com]
      routes:
      - methods: [GET]
```

For a Sandbox labelled `boxe.dev/profile: coding`, both select it and `api.github.com:443` has a credential in one and none in the other. Both policies are rejected for that Sandbox and GitHub is denied to it:

```text
research/team-wide: Conflict: conflicting rules: api.github.com:443 is named with different credentials:
credential replaceHeaders authorization from boxe-secret://k8s.boxe.dev/research/github-readonly/token on https rule research/coding-agent rules[0],
none on https rule research/team-wide rules[0]; give every rule naming it the same credential, for example by putting the credential
on the team-wide rule too, or by excluding those Sandboxes from the team-wide policy's sandboxSelector with a NotIn expression
```

Fix it one of two ways:

- Put the same credential on the team-wide rule, so every Sandbox gets it.
- Exclude the coding agents from the team-wide policy:

  ```yaml
  spec:
    sandboxSelector:
      matchExpressions:
      - {key: boxe.dev/class, operator: Exists}
      - {key: boxe.dev/profile, operator: NotIn, values: [coding]}
  ```

`boxectl lint` catches this offline (BX305, or BX003 for a Verdict conflict) when both files are in its input.

## 7. Test offline before you apply

`boxectl` decides with the Egress Gateway's own code and never reads a cluster. Run it in CI.

**Explain one request:**

```shell
boxectl explain -f examples/egress-policies/coding-agent.yaml -n research \
  -l boxe.dev/profile=coding POST https://api.anthropic.com/v1/messages
```

```text
request       POST https://api.anthropic.com/v1/messages
sandbox       research {boxe.dev/profile=coding}
destination   tls api.anthropic.com:443
decision      allow
verdict       Inspect
reason        Allowed: a rule allows it
rule          research/coding-agent rules[0].https api.anthropic.com:443
host pattern  api.anthropic.com
mode          Enforce
template      /v1/messages
credential    x-api-key=boxe-secret://k8s.boxe.dev/research/anthropic/api-key (...)
selected      research/coding-agent (Enforce)
```

`GET https://api.anthropic.com/v1/models` gives `deny`, reason `NoMatchingRoute`. Use `TLS <host>[:<port>]` instead of a method and URL to see how a connection is classified (`TLS pinned.example.com` is `Passthrough`). `-l` takes the labels the Sandbox's pod gets: `boxe.dev/class` and the class's labels. With several `-f` files, `explain` also lists every policy rejected for that Sandbox and why.

**Write tests.** A test file lists requests that must be allowed and denied for a Sandbox with given labels, and optionally which rule, route template and credential decided:

```yaml
policies: [coding-agent.yaml]
namespace: research
tests:
- name: the model API, with the key injected
  labels: {boxe.dev/profile: coding}
  allow:
  - request: POST https://api.anthropic.com/v1/messages
    template: /v1/messages
    credential: x-api-key=boxe-secret://k8s.boxe.dev/research/anthropic/api-key
  deny:
  - request: GET https://api.anthropic.com/v1/models
    reason: NoMatchingRoute
  - request: POST https://api.anthropic.com/v1/messages/../models
    reason: PathNotCanonical
- name: a Sandbox the policy does not select has no egress
  labels: {boxe.dev/profile: web}
  deny:
  - request: POST https://api.anthropic.com/v1/messages
    reason: NoPolicy
```

**Run tests and lint:**

```shell
boxectl test examples/egress-policies/coding-agent.tests.yaml
boxectl lint --fail-on warning -f examples/egress-policies/
```

Lint checks the schema, compiles every policy, finds conflicts between the files it is given, and flags risky shapes (credentials on every path, cleartext credentials, Audit wildcards). It cannot see the cluster, so it notes what it cannot check, such as the Credential Grant (BX302). The [boxectl reference](../reference/boxectl.md) lists every command, flag, test field and lint check.

## 8. Roll out in Audit mode

`enforcementMode: Audit` relaxes requests, never hosts. On the hosts an Audit policy names, a request no route allows is still forwarded, without any credential, and recorded as a would-deny decision event. Hosts no rule names stay denied.

A worked rollout for the coding agent:

**Discover the hosts.** Apply the Enforce policy for what you know, plus a temporary Audit policy with a `*` rule:

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata:
  name: discover
  namespace: research
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/profile: coding}
  enforcementMode: Audit
  rules:
  - https:
      hosts: ["*"]
      routes: []
```

Every HTTPS request on port 443 to a name no Enforce rule decides is forwarded and recorded with `mode: Audit` and `would_deny: true`. Read the events of every `boxe-egress` replica (see [Operations](operations.md)) and list the hosts and paths:

```shell
for p in $(kubectl -n boxe-system get pods -l app.kubernetes.io/name=boxe-egress -o name); do
  kubectl -n boxe-system logs "$p" -c extproc --since=1h
done | grep '"boxe.decision"' | grep '"would_deny":true'
```

**Tighten.** Add `https` rules with routes for the hosts you saw, in an Audit policy of their own (as [`npm-audit.yaml`](../../examples/egress-policies/npm-audit.yaml) does for npm). Requests outside the routes keep showing up as would-deny with reason `route_not_matched` or `path_not_canonical`. When the Audit rules name the hosts, delete the `discover` policy.

**Switch to Enforce.** Check first what the switch changes:

```shell
boxectl test --as-enforce examples/egress-policies/npm-audit.tests.yaml
boxectl explain --as-enforce -f npm-audit.yaml -n research -l boxe.dev/profile=web GET https://registry.npmjs.org/left-pad
```

`--as-enforce` decides every test as if every Audit policy were Enforce, so the tests that now fail are exactly the decisions the switch changes. A test group with `asEnforce: true` does the same for one group, so one file can pin both behaviours. Then set `enforcementMode: Enforce` and apply.

Caveats:

- **An Audit `*` rule is an open door** for the Sandboxes it selects while it is applied: every request to any name no Enforce rule decides is forwarded. Lint warns (BX103). Keep it short-lived and keep credentials off it (Audit never injects one on a would-deny request).
- **Audit sees only requests.** A client that pins certificates fails against the minted leaf, and passthrough traffic is never seen as requests. The `*` rule covers only its ports (443 by default); add an `http` rule for cleartext.
- **Enforce rules decide first.** Where an Enforce policy, or any rejected policy, names a pattern that matches the name on the same leg and port, even a less specific one, it decides and the Audit rule is not consulted. Such a shadowed Audit rule is named in its policy's `Accepted` message, and lint reports it (BX101, BX102).
- **Switching can change decisions Audit never showed.** Where an Enforce wildcard decided over an Audit rule, the switched rule, now more specific, decides instead. `--as-enforce` shows it.
- **Audit has side effects.** An Audit rule that conflicts with an Enforce policy's rule rejects that Enforce policy too, and a rejected Audit policy denies its hosts like any rejected policy.

## 9. Apply and read the status

```shell
kubectl apply -f coding-agent.yaml
kubectl -n research get egresspolicy
```

```text
NAME           MODE      ACCEPTED   AGE
coding-agent             True       10s
```

`boxe-controller` writes the `Accepted` condition:

| Status | Reason | Meaning |
|---|---|---|
| `True` | `Accepted` | Valid, and in no conflict for any Sandbox running now |
| `False` | `Invalid` | The policy cannot be compiled, or holds a field this boxe does not know. It allows nothing and keeps denying its hosts |
| `False` | `Conflict` | For at least one running Sandbox it selects, it conflicts with another policy. The message names the rules |

```shell
kubectl -n research get egresspolicy coding-agent -o jsonpath='{.status.conditions}'
```

The condition reports; it does not decide. The Egress Gateway compiles and rejects policies on its own, and a change reaches new requests within seconds. `Accepted=True` covers the Sandboxes running now: a Sandbox that starts later can still bring a conflict. A policy that widens access applies to open connections from their next request; one that narrows it resets the affected Sandboxes' open tunnels.

`boxectl sandbox get <name>` shows every policy that selects a Sandbox, with its condition.

## Recipes

Each example has a `.tests.yaml` beside it that `boxectl test` passes. Copy one, change the namespace, selector and hosts, and keep its tests passing.

| Example | What it allows |
|---|---|
| [`coding-agent.yaml`](../../examples/egress-policies/coding-agent.yaml) | The running example: a model API with an injected key, read-only GitHub for one organisation, PyPI downloads, and one pinned host passed through |
| [`model-api.yaml`](../../examples/egress-policies/model-api.yaml) | `POST` to Anthropic's Messages API only, with the `x-api-key` header replaced |
| [`github-readonly.yaml`](../../examples/egress-policies/github-readonly.yaml) | `GET` and `HEAD` on one organisation's repositories, pull requests, issues, commits and top-level contents on `api.github.com`, with a bearer token |
| [`git-readonly.yaml`](../../examples/egress-policies/git-readonly.yaml) | `git clone` and `git fetch` of one organisation's repositories on `github.com` with HTTP Basic; `git push` denied |
| [`package-registries.yaml`](../../examples/egress-policies/package-registries.yaml) | Downloads from PyPI, npm and the Go module proxy and checksum database; publishing denied |
| [`npm-audit.yaml`](../../examples/egress-policies/npm-audit.yaml) | A few npm packages in Audit mode: other requests to the registry are forwarded and recorded as would-deny |
| [`s3-single-bucket.yaml`](../../examples/egress-policies/s3-single-bucket.yaml) | One S3 bucket, virtual-hosted and path-style, re-signed as a per-Team IAM role |
| [`aws-role.yaml`](../../examples/egress-policies/aws-role.yaml) | An IAM role for S3, STS and DynamoDB in one region, plus static keys for an S3-compatible store. It names no namespace: apply it with `-n research` |
| [`a2a-caller.yaml`](../../examples/egress-policies/a2a-caller.yaml) | A2A calls (agent card and JSON-RPC) to other Sandboxes of the namespace, with a Sandbox Token |
| [`sandbox-to-sandbox.yaml`](../../examples/egress-policies/sandbox-to-sandbox.yaml) | The caller half of one Sandbox calling another's review API; the target half is [`ingress-policies/sandbox-to-sandbox.yaml`](../../examples/ingress-policies/sandbox-to-sandbox.yaml) |

Every allowed destination is also a channel out: a Guest that may `POST` somewhere can send data there.

## Reference

- [EgressPolicy API](../reference/egresspolicy.md): every field and its validation.
- [boxectl](../reference/boxectl.md): commands, flags, the test-file format and every lint check.
- [Decision events](../reference/decision-events.md): every reason a request or connection is allowed or denied.
