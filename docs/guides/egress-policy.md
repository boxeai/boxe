---
weight: 1
description: Allow a Sandbox the hosts, methods and paths it needs, inject a credential, and check it all offline with boxectl before you apply it.
---

# Write an EgressPolicy

An EgressPolicy says what the Sandboxes it selects may send out. This guide builds one for a coding agent: a model API with an injected key, read-only GitHub for one organisation, and package downloads. The finished policy is [`examples/policies/coding-agent.yaml`](../../examples/policies/coding-agent.yaml), with its tests next to it.

## The rules of the game

- A policy is namespaced, and selects Sandboxes by label within its own namespace.
- Rules only allow. A Sandbox's effective policy is the union of every policy that selects it.
- A Sandbox no policy selects has no egress at all, DNS included.
- When anything is wrong or unknown (an invalid policy, a conflict, a gateway that cannot read policy) the answer is deny.

Sandbox labels come from the Sandbox's SandboxClass, which a platform admin writes: `boxe.dev/class: <class name>`, which boxe sets on every pod of the class, and the class's own `boxe.dev/` labels. Nobody picks a policy when creating a Sandbox.

## 1. Select the Sandboxes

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

`boxe.dev/profile: coding` is a label the class sets; to select every Sandbox of one class, use `boxe.dev/class: <class name>` instead. `boxectl sandbox classes` prints the labels each class's Sandboxes get. The [policy cookbook](../policy-cookbook.md#selecting-sandboxes) has more.

## 2. Allow a host, a method and a path

An `https` rule names hosts. The gateway terminates TLS for them and decides each request against the rule's `routes`:

```yaml
  rules:
  - https:
      hosts: [api.anthropic.com]
      routes:
      - methods: [POST]
        paths: [/v1/messages, /v1/messages/count_tokens]
```

- `hosts` entries are an exact name, `*.name` (exactly one label) or `*`. The most specific pattern decides.
- `routes` omitted means any method and path; `paths` omitted means any path. `routes: []` allows no request at all.
- A route's `methods` are from `GET HEAD POST PUT PATCH DELETE OPTIONS`. Any other method never matches.
- In a path, `*` matches one segment and `**`, allowed only as the last segment, matches one or more. `caseInsensitive: true` relaxes case.
- Routes never see the query string.
- A path an upstream could read differently from the matcher, such as an encoded slash, a dot segment or an empty segment, is denied (`PathNotCanonical`), never normalised.

An `https` rule with no `ports` covers port 443 only. Cleartext HTTP is a separate `http` rule.

## 3. Inject a credential

A rule names a credential by URI, `boxe-secret://<provider>/<path>` (D90). The host picks the Credential Provider registered in the install; that provider decides whether the Sandbox may have it. For the bundled Kubernetes provider the URI is `boxe-secret://k8s.boxe.dev/<namespace>/<secret>/<key>`, and two things must hold besides the policy: an admin has granted the Sandbox's namespace the Secret's namespace (nothing is granted by default, not even the Sandbox's own namespace, D91), and the Secret's owner has labelled it (D11). Being allowed to write a policy is not enough:

```shell
kubectl -n research create secret generic anthropic --from-literal=api-key=...
kubectl -n research label secret anthropic boxe.dev/credential=true
# An admin, once per Sandbox namespace (docs/operator-guide.md#granting-a-namespace):
kubectl -n boxe-system patch configmap boxe-credprovider-k8s-grants --type merge -p '{"data":{"research":"[research]"}}'
```

Then name it on the rule:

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

The gateway replaces the `x-api-key` header, if the request carries it, with the Secret's value, only on requests the routes allowed. The Guest can send any placeholder. It never sees the key. A `prefix` such as `"Bearer "` covers `Authorization` headers. `replaceHeaders` takes up to eight entries, each replacing its own header; an entry may set `sandboxJwt: {audiences: [<aud>], expirationSeconds: <300-3600>}` instead of `credentialUri`, to send a Sandbox Token naming the Sandbox to an upstream that trusts the boxe issuer (D94).

> [!WARNING]
> A credential on a rule with no `routes`, no `paths` or a `**` path is sent on every path of that host. Any endpoint that reflects request headers then shows it to the Guest. `boxectl lint` flags this as `credential-every-path`.

For AWS, a rule's `resignAwsSigV4` effect re-signs each request: `credentialUri: boxe-secret://aws.boxe.dev/role/<role ARN>` uses short-lived credentials for a role bound to that Sandbox, `boxe-secret://k8s.boxe.dev/<namespace>/<secret>` fixed keys from a Secret (D93). A rule has one kind of effect: `replaceHeaders`, `resignAwsSigV4` or `sandboxToken`. See [AWS SigV4](../architecture.md#aws-sigv4) and [`examples/sandbox-base/aws-egress-policy.yaml`](../../examples/sandbox-base/aws-egress-policy.yaml).

## 4. Pass a pinned host through

A client that pins its server's certificate fails against the gateway's minted one. A `tlsPassthrough` rule copies the bytes through without inspecting them. There are no routes and no credentials on such a rule:

```yaml
  - tlsPassthrough:
      hosts: [pinned.example.com]
      ports: [443]
```

One host and port cannot be both `https` and `tlsPassthrough`, or carry two different effects, across the policies that select one Sandbox. Both policies are rejected and the host is denied.

## 5. Explain one request

`boxectl explain` decides one request with the gateway's own code, offline:

```shell
boxectl explain -f examples/policies/coding-agent.yaml -n research \
  -l boxe.dev/profile=coding POST https://api.anthropic.com/v1/messages
```

```text
decision      allow
verdict       Inspect
reason        Allowed: a rule allows it
rule          research/coding-agent rules[0].https api.anthropic.com:443
host pattern  api.anthropic.com
mode          Enforce
template      /v1/messages
credential    x-api-key=boxe-secret://k8s.boxe.dev/research/anthropic/api-key (replaces header x-api-key from boxe-secret://k8s.boxe.dev/research/anthropic/api-key (each only when the request carries it))
```

Change the request to `GET https://api.anthropic.com/v1/models` and the decision is `deny`, reason `NoMatchingRoute`. Use `TLS <host>:<port>` instead of a method and URL to see how a connection is classified.

## 6. Write tests

A test file lists the requests a Sandbox must have allowed and denied, and optionally which rule, route and credential decided:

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
```

```shell
boxectl test examples/policies/coding-agent.tests.yaml
boxectl lint --fail-on warning -f examples/policies/
```

Run both in CI. In this repository, `make test` fails if an example policy has no passing test file next to it.

## 7. Roll out in Audit mode

`enforcementMode: Audit` forwards requests on the policy's hosts that no route allows, without any credential, and records each as a would-deny decision event. Use it to learn a workload's real paths, then switch to `Enforce`. Hosts no rule names stay denied either way. `boxectl test --as-enforce` and `boxectl explain --as-enforce` decide as if every Audit policy were enforced.

## 8. Apply it

```shell
kubectl -n research apply -f coding-agent.yaml
kubectl -n research get egresspolicy coding-agent -o jsonpath='{.status.conditions}'
```

`boxe-controller` sets `Accepted` to `True`, or `False` with `Invalid` or `Conflict` and a message. The status only reports. The gateway rejects and denies on its own, and a new policy takes effect within seconds.

## Reference

- [`boxectl`](../boxectl.md): every command, flag and reason.
- [Egress Policy semantics](../architecture.md#egress-policy): the full rules, including Audit precedence and the CRD skew guard.
- [ADR 0004](../adr/0004-one-combined-egress-policy.md): why host verdicts, routes and credentials are one object.
