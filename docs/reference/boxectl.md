---
title: boxectl
weight: 7
description: Every boxectl command and flag, its exit codes, its output, and the format of EgressPolicy and IngressPolicy test files.
---

# boxectl

`boxectl` does two jobs:

- **Check policies offline.** `test`, `explain` and `lint` decide requests from a Sandbox with the same code the Egress Gateway decides with, and calls to a Sandbox with the Ingress Gateway's, so a policy set that passes here behaves the same once applied. They never read a cluster.
- **Work with Sandboxes on your own kubeconfig.** `boxectl sandbox` creates, inspects, enters and deletes Sandboxes, and `boxectl console` serves a local web UI. They act as you, with your own permissions, and never impersonate anyone.

Build it from the repository root:

```shell
go build -o boxectl ./cmd/boxectl
```

## Quick example

A policy and a test file next to it (both shown in full under [Test files](#test-files)):

```shell
boxectl test policies/coding-agent.tests.yaml        # do the requests get the decisions you expect?
boxectl lint --fail-on warning -f policies/          # any mistake that shows without a request?
boxectl explain -f policies/ -n agents -l boxe.dev/class=coding-agent \
  POST https://api.anthropic.com/v1/messages          # why is this one request allowed or denied?
boxectl explain -f policies/ -n agents -l boxe.dev/class=coding-agent \
  --creator alice --person bob INGRESS 8080           # why may bob reach port 8080 of it, or not?
```

```shell
boxectl sandbox classes -n agents                    # which SandboxClasses may I use here?
boxectl sandbox create my-agent --class coding-agent -n agents
boxectl sandbox shell my-agent -n agents
boxectl sandbox delete my-agent -n agents
```

Run `test` and `lint` in CI next to every policy you keep in Git. For how to write the policies themselves, see [the egress guide](../guides/egress.md), [the ingress guide](../guides/ingress.md), and the [EgressPolicy](./egresspolicy.md) and [IngressPolicy](./ingresspolicy.md) references.

## Commands

| Command | Reads a cluster | What it does |
| --- | --- | --- |
| [`test`](#test) | no | Runs the requests in test files through policies and reports any unexpected decision. |
| [`explain`](#explain) | no | Decides one request from a Sandbox, or one call to it, and says why. |
| [`lint`](#lint) | no | Reports policy mistakes that show without a request. |
| [`version`](#version) | no | Prints the version and the EgressPolicy schema it was built against. |
| [`sandbox`](#sandbox) | yes | `create`, `get`, `list`, `classes`, `exec`, `shell`, `delete`. |
| [`console`](#console) | yes | A local web UI on your kubeconfig. |

`boxectl help`, `boxectl -h` and `boxectl --help` print the usage and exit 0. `boxectl` with no command prints the usage to stderr and exits 2, as does an unknown command. Every subcommand accepts `-h` or `--help`, prints its own usage and flags, and exits 0.

## Exit codes

| Code | `test` | `explain` | `lint` | `sandbox` | `console` |
| --- | --- | --- | --- | --- | --- |
| 0 | every case passed | a decision was made, allow or deny | no finding at or above `--fail-on` | done | stopped with Ctrl-C |
| 1 | a case failed, or a test file's policies are invalid | a policy is invalid, so nothing was decided | a finding at or above `--fail-on` | the command failed: not found, refused, timed out | the server failed |
| 2 | bad flags; no test file; an unreadable or malformed test file or policy file | bad flags; a malformed request, call or label list; no policy of the kind decided; an unreadable policy file | bad flags; no `-f`; an unreadable policy file | bad flags or arguments | bad flags; an argument; a non-loopback `--address` |
| other | | | | `exec`: the command's own non-zero exit code | |

"Invalid" means the API server or the gateway would refuse the policy: lint codes BX001 and BX002. `test` and `explain` look only at the policies of the kind they decide with: an invalid IngressPolicy does not stop an EgressPolicy decision, nor the reverse. A conflict between valid EgressPolicies is not invalid: `explain` still decides (the conflicting rules deny) and exits 0, and `lint` reports it as BX003.

## Policy input: `-f`

`test`, `explain` and `lint` read policies with `-f`, which you may repeat:

- **a file**: one or more YAML or JSON documents. Each must be an `EgressPolicy` or `IngressPolicy`, an `EgressPolicyList` or `IngressPolicyList`, or a `v1` `List` of them. Anything else in a named file is an error.
- **a directory**: searched recursively for `.yaml`, `.yml` and `.json` files; directories whose names start with `.` are skipped. Documents that are not policies are skipped: other API groups, test files, and boxe's `Sandbox`, `SandboxClass` and `SandboxPool`. A document in the boxe API group with an unknown kind or version is still an error, so a typo is never skipped silently.
- **`-`**: standard input.

`lint` checks both kinds. `test` and `explain` decide with the kind the test file or request is about, and fail with exit 2 when the input holds none of it. A policy with no `metadata.namespace` gets the namespace from `-n` (default `default`). Two policies of one kind with the same namespace and name are an error. The schema markers (one EgressPolicy, one IngressPolicy) that boxe's install manifests carry are not policies and are skipped, so a directory of install manifests lints clean.

Every policy is first checked as the API server checks it: its CRD's OpenAPI schema and CEL rules, with unknown fields refused. `test` and `explain` refuse to decide over a set that holds a policy failing that check, or one the gateway rejects (the egress compiler, or the Ingress Gateway's validation).

> [!NOTE]
> Decisions cover only the files you give. Policies already in the cluster that select the same Sandboxes can conflict with, shadow or widen these, and an offline run cannot see them. Lint the whole namespace's policy set when you can.

## Common flags

`test`, `explain` and `lint` take these. Flags and positional arguments may be mixed in any order.

| Flag | Default | Meaning |
| --- | --- | --- |
| `-f <file>` | none | Policy file, directory, or `-` for stdin. Repeatable. |
| `-n <namespace>` | `default` | Namespace of manifests that name none. For `explain` it is also the Sandbox's namespace; for `test` it replaces the test file's `namespace`. Must be a DNS-1123 label. |
| `-o <format>` | `text` | `text` or `json`. |
| `--ingress-domain <domain>` | `sandboxes.internal` | The install's ingress domain (`settings.ingressDomain`). `sandboxToken` rules must name hosts in it, and `*` matches none of its names, as at the gateway. |
| `--ingress-audience <audience>` | `boxe-ingress` | The install's ingress audience (`settings.ingressAudience`), the only audience a `sandboxToken` rule may use. |

They concern EgressPolicies only (an IngressPolicy decision does not depend on them). Give an install's own `--ingress-domain` and `--ingress-audience` to test and lint its EgressPolicies as its gateway decides them; `kubectl get configmap -n boxe-system boxe-install -o yaml` shows them.

Flags take one dash or two: `--as-enforce` and `-as-enforce` are the same.

## Requests

`test` and `explain` take a request in one of two forms.

**`<METHOD> <URL>`** is an HTTP request. The scheme picks the leg the Guest connects on:

- `http://` is the cleartext leg, port 80 unless the URL names another.
- `https://` is the TLS leg, port 443 unless the URL names another.

The URL's port is the port the Guest dials. The URL is split into host, port and path and nothing else: no decoding, cleaning or lowercasing, so you can try the odd paths a client might send. A `#fragment` is dropped. A `?query` stays in the request but routes never match on it, so requests that differ only in the query are decided alike.

**`TLS <host>[:<port>]`** is a TLS connection by server name, before any request in it: this is how `tlsPassthrough` rules are decided, and how a connection is classified (`Inspect` or `Passthrough`). The port defaults to 443.

## Outcomes, verdicts and reasons

Each decision has an outcome, a verdict and a reason.

| Outcome | Meaning |
| --- | --- |
| `allow` | The gateway forwards it: verdict `Inspect` (a route allowed the request) or `Passthrough`. |
| `deny` | The gateway refuses it: verdict `Deny`. |
| `audit` | Forwarded only because the rules that decide it are in `Audit` mode; `Enforce` would deny it. The gateway records it as a would-deny and injects no credential. HTTP requests only. |

| Reason | Outcome | Meaning |
| --- | --- | --- |
| `Allowed` | allow | A rule allows it. |
| `NoPolicy` | deny | No EgressPolicy selects the Sandbox, so it has no egress at all. |
| `NoMatchingRule` | deny | No rule covers the host on this leg and port. |
| `PolicyRejected` | deny | The most specific pattern naming the host belongs to a rejected policy (invalid, or in conflict), which keeps denying its hosts. |
| `NoServerName` | deny | No server name or host. |
| `InvalidHost` | deny | The host is neither a valid DNS name nor an IP literal. |
| `InvalidInput` | deny | Unknown leg, or port 0. |
| `NoMatchingRoute` | deny, audit | The host is Inspected and no route of its rules allows the method and path. |
| `PathNotCanonical` | deny, audit | The host's rules have routes and the path is one an upstream could read differently (encoded slash, dot or empty segment, non-ASCII), so it is refused, not normalised. |

The gateway's [decision events](./decision-events.md) use the same reasons.

## test

Runs the cases in each test file through the policies and reports the cases whose decision is not the expected one.

```
boxectl test [-f <policies>]... [-n <namespace>] [--as-enforce] [-o text|json] <test file>...
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-f <file>` | the test file's `policies` | Policy file, directory or `-`; repeatable. When given, it replaces the `policies` of every test file. |
| `-n <namespace>` | the test file's `namespace` | Replaces the test file's default namespace, for its groups and its policies. |
| `--as-enforce` | `false` | Decide every case as if every `Audit` policy were `Enforce`, as after switching them. |
| `-o <format>` | `text` | `text` or `json`. |

Each group in a test file names a Sandbox by namespace and labels. Its requests are decided against the policies that select that Sandbox, as the Egress Gateway would. If any policy of a test file is invalid, none of that file's cases run and the file fails.

### Examples

```shell
boxectl test policies/coding-agent.tests.yaml
boxectl test examples/egress-policies/*.tests.yaml
boxectl test -f staging/ policies/coding-agent.tests.yaml   # same cases, other policies
boxectl test --as-enforce policies/coding-agent.tests.yaml  # what breaks if Audit policies were enforced?
```

### Output

Every case passing (exit 0):

```text
policies/coding-agent.tests.yaml
  the model API, with the key injected
  ok    allow  agents {boxe.dev/class=coding-agent}  POST https://api.anthropic.com/v1/messages
  ok    allow  agents {boxe.dev/class=coding-agent}  POST https://api.anthropic.com/v1/messages/count_tokens
  ok    deny   agents {boxe.dev/class=coding-agent}  GET https://api.anthropic.com/v1/models
  ok    deny   agents {boxe.dev/class=coding-agent}  POST https://api.anthropic.com/v1/messages/../models
  ok    deny   agents {boxe.dev/class=coding-agent}  POST http://api.anthropic.com/v1/messages
  packages and a pinned host
  ok    allow  agents {boxe.dev/class=coding-agent}  GET https://pypi.org/simple/requests/
  ok    allow  agents {boxe.dev/class=coding-agent}  TLS pinned.example.com:443
  ok    deny   agents {boxe.dev/class=coding-agent}  GET https://pinned.example.com/
  ok    deny   agents {boxe.dev/class=coding-agent}  GET https://pypi.org:8443/simple/
  npm in Audit, learning its paths
  ok    allow  agents {boxe.dev/class=coding-agent}  GET https://registry.npmjs.org/@types/node
  ok    audit  agents {boxe.dev/class=coding-agent}  GET https://registry.npmjs.org/left-pad
  the same npm request once the policy is Enforce
  ok    deny   agents {boxe.dev/class=coding-agent} (as Enforce)  GET https://registry.npmjs.org/left-pad
  a Sandbox of another class has no egress
  ok    deny   agents {boxe.dev/class=web}  POST https://api.anthropic.com/v1/messages

13 passed, 0 failed
```

Each line is the status, the expected outcome, the Sandbox (namespace and labels) and the request. A failing case also prints its ID (its place in the file), what the gateway would actually do, and each mismatch (exit 1):

```text
fail.tests.yaml
  a mistaken expectation
  FAIL  allow  agents {boxe.dev/class=coding-agent}  GET https://api.anthropic.com/v1/models
        tests[0].allow[0]: got deny (verdict Deny, reason NoMatchingRoute, rule agents/coding-agent rules[0] api.anthropic.com, mode Enforce)
        want decision allow, got deny

0 passed, 1 failed
```

A file whose policies a cluster would refuse is not run (exit 1):

```text
policies/coding-agent.tests.yaml
  FAIL  not run: a cluster would not apply these policies as written
        policies/coding-agent.yaml: agents/coding-agent: spec.rules[2].tlsPassthrough.ports: error BX001 (schema): Required value

0 passed, 0 failed, 1 test file(s) not run
```

A test file that makes no sense stops the run before anything is decided (exit 2):

```text
boxectl: badreason.tests.yaml: tests[0].deny[0]: reason "Nope" is not one a request under "deny" can have (NoPolicy, NoMatchingRule, PolicyRejected, NoServerName, InvalidHost, InvalidInput, NoMatchingRoute, PathNotCanonical)
```

With `-o json` the report is `{"passed", "failed", "files": [...]}`. Each file has `file`, `policies`, `invalidPolicies` (lint findings) and `cases`; each case has `id`, `group`, `sandbox`, `asEnforce`, `request`, `want`, `got`, `passed` and `mismatches`:

```json
{
  "passed": 0,
  "failed": 1,
  "files": [
    {
      "file": "fail.tests.yaml",
      "policies": ["policies/coding-agent.yaml"],
      "invalidPolicies": [],
      "cases": [
        {
          "id": "tests[0].allow[0]",
          "group": "a mistaken expectation",
          "sandbox": {"namespace": "agents", "labels": {"boxe.dev/class": "coding-agent"}},
          "request": "GET https://api.anthropic.com/v1/models",
          "want": {"decision": "allow", "verdict": "", "reason": "", "credential": "none"},
          "got": {
            "decision": "deny", "verdict": "Deny", "reason": "NoMatchingRoute",
            "policy": "agents/coding-agent", "rule": 0, "hostPattern": "api.anthropic.com", "mode": "Enforce"
          },
          "passed": false,
          "mismatches": ["want decision allow, got deny"]
        }
      ]
    }
  ]
}
```

## Test files

A test file lists the requests a Sandbox must have allowed, denied or audited, and optionally why. Keep it next to the policy as `<name>.tests.yaml`.

### A full example

`policies/coding-agent.yaml`: a model API with an injected key, Python packages, and a pinned host passed through, for every Sandbox of the class `coding-agent`.

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata:
  name: coding-agent
  namespace: agents
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/class: coding-agent}
  rules:
  - https:
      hosts: [api.anthropic.com]
      routes:
      - methods: [POST]
        paths: [/v1/messages, /v1/messages/count_tokens]
      effects:
        replaceHeaders:
        - header: x-api-key
          credentialUri: boxe-secret://k8s.boxe.dev/agents/anthropic/api-key
  - https:
      hosts: [pypi.org, files.pythonhosted.org]
      routes:
      - methods: [GET, HEAD]
  - tlsPassthrough:
      hosts: [pinned.example.com]
      ports: [443]
```

`policies/npm-audit.yaml`: npm in `Audit` mode, to learn which paths the agent really uses before enforcing.

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata:
  name: npm-audit
  namespace: agents
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/class: coding-agent}
  enforcementMode: Audit
  rules:
  - https:
      hosts: [registry.npmjs.org]
      routes:
      - methods: [GET]
        paths: ["/@types/**"]
```

`policies/coding-agent.tests.yaml`:

```yaml
policies: [coding-agent.yaml, npm-audit.yaml]   # relative to this file
namespace: agents                               # for policies and groups that name none
tests:
- name: the model API, with the key injected
  labels: {boxe.dev/class: coding-agent}        # the Sandbox
  allow:
  - request: POST https://api.anthropic.com/v1/messages
    verdict: Inspect
    policy: coding-agent
    rule: 0
    host: api.anthropic.com
    template: /v1/messages
    mode: Enforce
    credential: x-api-key=boxe-secret://k8s.boxe.dev/agents/anthropic/api-key
  - POST https://api.anthropic.com/v1/messages/count_tokens
  deny:
  - request: GET https://api.anthropic.com/v1/models
    reason: NoMatchingRoute
    credential: none
  - request: POST https://api.anthropic.com/v1/messages/../models
    reason: PathNotCanonical
  - request: POST http://api.anthropic.com/v1/messages   # cleartext is another leg
    reason: NoMatchingRule
- name: packages and a pinned host
  labels: {boxe.dev/class: coding-agent}
  allow:
  - GET https://pypi.org/simple/requests/
  - request: TLS pinned.example.com:443
    verdict: Passthrough
  deny:
  - request: GET https://pinned.example.com/              # never inspected, so no request is decided
    reason: NoMatchingRule
  - request: GET https://pypi.org:8443/simple/            # an https rule with no ports is 443 only
    reason: NoMatchingRule
- name: npm in Audit, learning its paths
  labels: {boxe.dev/class: coding-agent}
  allow:
  - request: GET https://registry.npmjs.org/@types/node
    mode: Audit
  audit:
  - request: GET https://registry.npmjs.org/left-pad
    reason: NoMatchingRoute
- name: the same npm request once the policy is Enforce
  labels: {boxe.dev/class: coding-agent}
  asEnforce: true
  deny:
  - request: GET https://registry.npmjs.org/left-pad
    reason: NoMatchingRoute
- name: a Sandbox of another class has no egress
  labels: {boxe.dev/class: web}
  deny:
  - request: POST https://api.anthropic.com/v1/messages
    reason: NoPolicy
```

`boxectl test policies/coding-agent.tests.yaml` prints the passing report shown under [test](#output).

### Top-level fields

| Field | Required | Meaning |
| --- | --- | --- |
| `policies` | unless `-f` is given | Policy files or directories, relative to the test file (absolute paths also work). `-f` replaces them. `-` is not allowed here; use `-f -`. |
| `namespace` | no | Default namespace for policies and groups that name none. Default `default`. `-n` replaces it. |
| `tests` | yes | The groups, at least one. |

### Group fields

| Field | Required | Meaning |
| --- | --- | --- |
| `name` | no | Printed above the group's cases. |
| `namespace` | no | The Sandbox's namespace. Default: the file's `namespace`. |
| `labels` | yes | The Sandbox's labels, as a map. Write `labels: {}` for a Sandbox with none. Sandboxes made from a SandboxClass carry `boxe.dev/class: <class>` and the class's own labels; `boxectl sandbox classes` prints them. |
| `asEnforce` | no | Decide this group as if every `Audit` policy were `Enforce`. `--as-enforce` does this for every group. |
| `allow` | at least one of the three | Requests whose outcome must be `allow`. |
| `deny` | | Requests whose outcome must be `deny`. |
| `audit` | | Requests whose outcome must be `audit`. HTTP requests only: a TLS connection is never a would-deny. |

### Expectation fields

An expectation is either a request string (`GET https://host/path` or `TLS host:port`), which checks only the outcome, or a mapping that also pins down why. Every field you set must equal the decision's; a field you leave out is not checked. Unknown fields are an error.

| Field | Meaning |
| --- | --- |
| `request` | Required. `<METHOD> <URL>` or `TLS <host>[:<port>]`; see [Requests](#requests). |
| `verdict` | `Deny`, `Inspect` or `Passthrough`. |
| `reason` | One of the reasons the list's outcome can have (see [the table](#outcomes-verdicts-and-reasons)); any other is an error, so a typo cannot hide as a test that never passes. |
| `policy` | The deciding rule's policy: `name` (in the group's namespace) or `namespace/name`. |
| `rule` | The deciding rule's index in that policy's `spec.rules`, from 0. |
| `host` | The host pattern that decided, as written in the rule, such as `api.github.com` or `*.github.com`. |
| `template` | The route path that matched, as written, such as `/v1/messages` or `/repos/acme/*`. |
| `mode` | `Enforce` or `Audit`: the mode of the deciding rule's policy. |
| `credential` | The credential effects the gateway applies; see below. Only under `allow`, except `credential: none`, which any list may use. |

### The credential field

`credential` is written as `boxectl explain` prints it on the `credential` line, before the parenthesis:

| Effect on the rule | `credential` value |
| --- | --- |
| `replaceHeaders` | `<header>=<credentialUri>`, or `<header>=sandboxJwt:<audience>` for a Sandbox Token entry; several entries comma-separated in header order. The header is lower-cased: `authorization=boxe-secret://k8s.boxe.dev/agents/github/token`. |
| `resignAwsSigV4` | `resignAwsSigV4 <credentialUri>` |
| `sandboxToken` | `sandboxToken <audience>` |
| none, or the request is not allowed | `none` |

The gateway applies a credential only to a request a route allowed, never to a denied or would-deny one. A passing `credential` check means the policy names that credential for the request. The cluster can still answer 403 if the Credential Provider refuses it, which no offline check can see: for a `k8s.boxe.dev` URI, when the provider's namespace policy does not grant the Sandbox's namespace the Secret's namespace; for any other provider, when the install setting `credentialProviders` does not select it (500). See [the credentials guide](../guides/credentials.md).

### IngressPolicy test files

A test file with an `ingress` list instead of `tests` tests IngressPolicies, decided with the Ingress Gateway's own code. Its `policies` are read as `-f` reads them, and only their IngressPolicies decide; `namespace` and `-n` work as for EgressPolicy test files. A file holds `tests` or `ingress`, not both.

```yaml
policies: [people-and-services.yaml]
namespace: research
ingress:
- name: the web app
  target: {name: app-1, labels: {boxe.dev/profile: web-app}, creator: alice}
  allow:
  - {port: 8080, person: {username: alice}, policy: web-app, rule: 0, from: 0}
  - {port: 8080, person: {username: bob, groups: [research-team]}}
  - {port: 8080, service: "spiffe://boxe.local/ns/tools/sa/dashboard"}
  deny:
  - {port: 9090, person: {username: bob, groups: [research-team]}, reason: NoMatchingRule}
  - {port: 8080, sandbox: {name: peer, labels: {boxe.dev/profile: web-app}}}
```

| Group field | Meaning |
| --- | --- |
| `name` | Optional; printed above the group's cases. |
| `target` | The Sandbox called: `name` (required), `namespace` (default: the file's), `labels` (required; `{}` for none) and `creator`, the username stamped on it at admission. |
| `allow`, `deny` | The calls. At least one between them. |

| Call field | Meaning |
| --- | --- |
| `port` | The Sandbox port the hostname names. Required. |
| `person` | A person: `username` (what `creator: {}` compares), `email`, `emailVerified`, `groups`. |
| `service` | A service, by its SPIFFE ID. |
| `sandbox` | Another Sandbox: `name`, `namespace` (default: the target's) and `labels`. |
| `reason` | Optional: `Allowed`, `NoPolicy`, `NoMatchingRule` or `PolicyInvalid`. |
| `policy`, `rule`, `from` | Optional: the policy (`name` or `namespace/name`), its `spec.rules` index and that rule's `from` index that allowed. |

Each call names exactly one of `person`, `service` and `sandbox`. A policy the API server would refuse (its schema, its CEL rules, or a field the API does not define), or one the controller would mark Invalid, fails the file without running it, as for EgressPolicies. `--ingress-domain`, `--ingress-audience` and `--as-enforce` do not apply.

### What makes a test file invalid (exit 2)

- No `tests` and no `ingress`, both, a group with no request under `allow`, `deny` or `audit`, or an `ingress` group with no call.
- An `ingress` call without a `port`, or without exactly one of `person`, `service` and `sandbox`.
- A group without `labels`.
- A namespace that is not a DNS-1123 label, or labels that are not valid Kubernetes labels.
- A request that is not `<METHOD> <URL>` with an `http://` or `https://` URL, or `TLS <host>[:<port>]`.
- A `reason` the list's outcome cannot have, a `verdict` other than `Deny`, `Inspect` or `Passthrough`, or a `mode` other than `Enforce` or `Audit`.
- A `TLS` request under `audit`.
- A `credential` other than `none` under `deny` or `audit`.
- `-` under `policies`, or no policies at all.
- An unknown field anywhere.

## explain

Decides one request from a Sandbox as the Egress Gateway would, or one call to a Sandbox as the Ingress Gateway would ([Calls to a Sandbox](#calls-to-a-sandbox-ingress)), and says why.

```
boxectl explain -f <policies>... [-n <namespace>] [-l k=v,...] [--as-enforce] [-o text|json] <METHOD> <URL>
boxectl explain -f <policies>... [-n <namespace>] [-l k=v,...] [--as-enforce] [-o text|json] TLS <host>[:<port>]
boxectl explain -f <policies>... [-n <namespace>] [-l k=v,...] [--creator <user>] <caller> [-o text|json] INGRESS <port>
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-f <file>` | required | Policy file, directory or `-`; repeatable. |
| `-n <namespace>` | `default` | The Sandbox's namespace, and the namespace of manifests that name none. |
| `-l <labels>` | none | The Sandbox's labels, as `k=v,k2=v2`. |
| `--as-enforce` | `false` | Decide as if every `Audit` policy were `Enforce`. |
| `-o <format>` | `text` | `text` or `json`. |

It prints the decision, verdict and reason, the deciding rule and host pattern, the mode, the matched route template, the credential the gateway would inject, the policies that select the Sandbox, the policies rejected for it, and notes: a less specific pattern that adds nothing here, an `Audit` rule an `Enforce` rule shadows, a would-deny, a query that routes ignore, a method no route can name, `TRACE` and `CONNECT` never passing a rule with a credential, a host that is `tlsPassthrough` so no request in it is decided, and what the Credential Provider needs beyond the policy.

It exits 0 whatever the decision. It exits 1, decides nothing, and lists the findings on stderr when a policy is invalid.

### Examples

An allowed request with a credential:

```shell
boxectl explain -f policies/ -n agents -l boxe.dev/class=coding-agent POST https://api.anthropic.com/v1/messages
```

```text
request       POST https://api.anthropic.com/v1/messages
sandbox       agents {boxe.dev/class=coding-agent}
destination   tls api.anthropic.com:443
decision      allow
verdict       Inspect
reason        Allowed: a rule allows it
rule          agents/coding-agent rules[0].https api.anthropic.com:443
host pattern  api.anthropic.com
mode          Enforce
template      /v1/messages
credential    x-api-key=boxe-secret://k8s.boxe.dev/agents/anthropic/api-key (replaces header x-api-key from boxe-secret://k8s.boxe.dev/agents/anthropic/api-key (each only when the request carries it))
selected      agents/coding-agent (Enforce), agents/npm-audit (Audit)

Notes:
  - host pattern api.anthropic.com decided: it is the most specific pattern naming api.anthropic.com on tls port 443
  - the k8s provider's namespace policy must grant this Sandbox's namespace the namespace agents, or the provider refuses Secret agents/anthropic; boxectl cannot check that offline
```

A would-deny under `Audit`:

```shell
boxectl explain -f policies/ -n agents -l boxe.dev/class=coding-agent GET 'https://registry.npmjs.org/left-pad?x=1'
```

```text
request       GET https://registry.npmjs.org/left-pad?x=1
sandbox       agents {boxe.dev/class=coding-agent}
destination   tls registry.npmjs.org:443
decision      audit
verdict       Inspect
reason        NoMatchingRoute: the host is Inspected and no route of its rules allows the method and path
rule          agents/npm-audit rules[0].https registry.npmjs.org:443
host pattern  registry.npmjs.org
mode          Audit
credential    none
selected      agents/coding-agent (Enforce), agents/npm-audit (Audit)

Notes:
  - query ignored for matching: routes match the method and path only, so requests that differ only in the query are decided alike
  - host pattern registry.npmjs.org decided: it is the most specific pattern naming registry.npmjs.org on tls port 443
  - allowed only because the deciding rules are in Audit: Enforce would deny it with NoMatchingRoute; no credential is injected on a would-deny request
```

A connection to a host two policies disagree on: both policies are rejected for this Sandbox and the host is denied.

```shell
boxectl explain -f policies/coding-agent.yaml -f bad/conflict.yaml -n agents -l boxe.dev/class=coding-agent TLS pinned.example.com
```

```text
request       TLS pinned.example.com
sandbox       agents {boxe.dev/class=coding-agent}
destination   tls pinned.example.com:443
decision      deny
verdict       Deny
reason        PolicyRejected: the most specific pattern naming the host belongs to a rejected policy, which keeps denying its hosts
rule          agents/coding-agent rules[2].tlsPassthrough pinned.example.com:443
host pattern  pinned.example.com
mode          Enforce
credential    none
selected      agents/coding-agent (Enforce), agents/pinned-inspect (Enforce)

Rejected for this Sandbox (they allow nothing and keep denying their hosts):
  agents/coding-agent: Conflict: conflicting rules: pinned.example.com:443 is named by tlsPassthrough (agents/coding-agent rules[2]), https (agents/pinned-inspect rules[0])
  agents/pinned-inspect: Conflict: conflicting rules: pinned.example.com:443 is named by tlsPassthrough (agents/coding-agent rules[2]), https (agents/pinned-inspect rules[0])
```

An invalid policy (exit 1, on stderr):

```text
a cluster would not apply these policies as written:
bad/invalid.yaml: default/typo: spec.rules[0].https.host: error BX001 (schema): unknown field: the API server keeps it, and boxe refuses the policy as Invalid
bad/invalid.yaml: default/typo: spec.rules[0].https.hosts: error BX001 (schema): Required value
```

With `-o json` the explanation is one object: `request`, `sandbox`, `asEnforce`, `leg`, `host`, `port`, `path`, `decision`, `verdict`, `reason`, `reasonText`, `policy`, `rule`, `hostPattern`, `template`, `mode`, `credential`, `ruleRef`, `wouldDeny`, `pathError`, `credentialEffect`, `selected` (`policy`, `mode`), `rejected` (`policy`, `reason`, `message`) and `notes`. Empty fields are left out.

### Calls to a Sandbox (INGRESS)

`INGRESS <port>` decides a call to that port of the Sandbox (`-n`, `-l`) with the IngressPolicies in `-f`, using the Ingress Gateway's own decision code. The Caller is exactly one of:

| Flag | Meaning |
| --- | --- |
| `--person <username>` | A person, with the Kubernetes username the API server gives them: what `creator: {}` compares. |
| `--email <address>` | The person's email, verified by the login unless `--email-unverified` is given. May stand alone or go with `--person`. |
| `--email-unverified` | The login does not mark the email verified, so no `emails` entry matches it. |
| `--groups <g1,g2>` | The person's groups, with `--person` or `--email`. |
| `--service <SPIFFE ID>` | A service, by the SPIFFE ID of its component certificate. |
| `--sandbox [<namespace>/]<name>` | Another Sandbox; the namespace defaults to the called Sandbox's. |
| `--sandbox-labels <k=v,...>` | The calling Sandbox's labels. Needs `--sandbox`. |

`--creator <username>` is the creator stamped on the called Sandbox; without it no `creator` entry matches. These flags are refused with a `<METHOD> <URL>` or `TLS` request, and `--as-enforce` with `INGRESS`: IngressPolicies have no modes.

It prints the call, the Sandbox, the decision and reason, the deciding from entry, the policies that select the Sandbox, and each from entry on the port, in the gateway's order, with whether it matches and, if not, why. Notes say when another entry also allows the call, when no rule names the port, when a label without the `boxe.dev/` prefix is ignored, and that the Sandbox must also declare the port.

```shell
boxectl explain -f examples/ingress-policies/people-and-services.yaml -n research -l boxe.dev/profile=web-app \
  --creator alice --person bob --groups research-team INGRESS 8080
```

```text
call      person bob on port 8080
sandbox   research {boxe.dev/profile=web-app}, creator alice
decision  allow
reason    Allowed: a rule names the port and one of its from entries matches the Caller
rule      research/web-app rules[0].from[1].groups port 8080
selected  research/web-app

From entries on port 8080:
  research/web-app rules[0].from[0].creator: no match: the person's username "bob" is not the creator "alice"
  research/web-app rules[0].from[1].groups: matches
  research/web-app rules[0].from[2].spiffeIDs: no match: spiffeIDs matches services only; the Caller is a person

Notes:
  - the Sandbox must also declare port 8080 (spec.ports), and the Caller reach it at https://8080-<sandbox>.research.<ingress-domain>/; boxectl cannot check that offline
```

The reasons are those of [IngressPolicy test files](#ingresspolicy-test-files): `Allowed`, `NoPolicy`, `NoMatchingRule`, `PolicyInvalid`, and `InvalidInput` for a Caller that is not well formed, such as a `--service` that is not a SPIFFE ID. With `-o json` the explanation is one object: `call`, `sandbox`, `creator`, `port`, `callerKind` (`Person`, `Service` or `Sandbox`), `decision`, `reason`, `reasonText`, `policy`, `rule`, `from`, `ruleRef`, `selected`, `entries` (`entry`, `matched`, `why`) and `notes`.

## lint

Reports mistakes in a policy set that show without a request, in EgressPolicies and IngressPolicies.

```
boxectl lint -f <policies>... [-n <namespace>] [--fail-on error|warning|info|never] [-o text|json]
boxectl lint --list [-o text|json]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-f <file>` | required | Policy file, directory or `-`; repeatable. Policies are given only with `-f`; a positional argument is an error. |
| `-n <namespace>` | `default` | Namespace of manifests that name none. |
| `--fail-on <severity>` | `error` | Lowest severity that makes the exit code 1: `error`, `warning`, `info` or `never`. |
| `--list` | `false` | Print every check and exit 0. |
| `-o <format>` | `text` | `text` or `json`. |

### --fail-on

`lint` exits 1 when any finding has a severity at or above `--fail-on`, and 0 otherwise. Severities rank `error` > `warning` > `info`.

| `--fail-on` | Exits 1 on |
| --- | --- |
| `error` (default) | errors |
| `warning` | errors and warnings |
| `info` | any finding |
| `never` | nothing: always 0 unless the input is unusable (exit 2), even for an invalid policy |

There is no per-finding suppression. `--fail-on warning` also fails on a deliberate cleartext credential (BX301) or on an `Audit` wildcard used for host discovery (BX103). The info findings BX302 and BX308 appear on every policy with a `k8s.boxe.dev` or third-party credential URI, so `--fail-on info` fails on any such policy.

### Conflicts and pairs

Conflicts and shadowing are checked for every pair of EgressPolicies that can select one Sandbox: they are in one namespace, and no label key's requirements, taken from both selectors, exclude each other. Each such finding names the labels of a Sandbox both select. A policy whose selector matches no label set gets BX005, and its own rules are still checked.

### Checks

| Code | Name | Severity | Meaning |
| --- | --- | --- | --- |
| BX001 | `schema` | error | The API server would refuse the policy: it fails the CRD's schema or CEL rules, or names a field the CRD does not have. |
| BX002 | `compile` | error | The gateway rejects the policy as Invalid: it allows nothing. An EgressPolicy keeps denying its hosts; an IngressPolicy makes a call to a Sandbox it may select, that no other policy allows, deny as `PolicyInvalid`. |
| BX003 | `conflict` | error | Two rules that can apply to one Sandbox name a host and port with different verdicts or credentials, in any mode: both policies are rejected for that Sandbox and deny their hosts. |
| BX004 | `explicit-null` | error or warning | An explicit `null` under `spec` is dropped by the API server and reads as omitted. An error on `routes`, `paths` or a selector's `matchLabels` or `matchExpressions` (`sandboxSelector`, or an IngressPolicy's `sandboxes`), where omitted allows more; a warning elsewhere. |
| BX005 | `selects-nothing` | warning | The `sandboxSelector` can match no label set (for example `a=b` with `a NotIn [b]`), so it selects no Sandbox. |
| BX101 | `audit-switch-changes` | error | An `Audit` rule has no effect: an `Enforce` rule decides its host and port instead, and switching the policy to `Enforce` changes those decisions. |
| BX102 | `audit-shadowed` | warning | An `Audit` rule has no effect on some or all of its names: an `Enforce` rule decides them instead. |
| BX103 | `audit-wildcard` | warning | An `Audit` rule names `*` or a wildcard host: every request to those names is forwarded, without any route allowing it. |
| BX104 | `audit-never-would-deny` | info | An `Audit` rule can never produce a would-deny: it is `tlsPassthrough`, or its routes are omitted, so `Audit` changes nothing about it. |
| BX201 | `shadowed-by-specific` | warning | A wildcard rule does not apply to a name that a more specific pattern names on the same leg and port: there, that pattern's rules decide alone. |
| BX202 | `routes-add-nothing` | warning | A rule's routes add nothing: another rule naming the same pattern, leg and port omits routes and allows every request. |
| BX203 | `empty-routes` | warning or error | `routes: []` allows no request: the host is still Inspected and each request gets 403. An error on `*` or a wildcard host in `Enforce`, which Inspects every matching name. |
| BX301 | `cleartext-credential` | warning | A credential is on an `http` rule: the gateway sends the real secret to the upstream without TLS. |
| BX302 | `credential-secret-grant` | info | The Secret a `k8s.boxe.dev` URI names is served only if the k8s provider's namespace policy lets the Sandbox's namespace read its namespace; that cannot be checked offline. |
| BX303 | `credential-unused` | warning | A credential is on a rule that allows no request (`routes: []`): it is never injected. |
| BX304 | `credential-header` | error | A credential's header name or prefix fails the compiler's checks: not an HTTP token, a reserved header, or a prefix outside printable ASCII. |
| BX305 | `credential-mismatch` | error | One rule has a credential and another none, on one host pattern, leg and port of policies that can select one Sandbox: both are rejected for it. |
| BX306 | `credential-every-path` | warning | A credential is on a rule whose routes are omitted, omit `paths`, or have a `**` path: the credential is sent on every path, and any endpoint that reflects request headers shows it to the Guest. `TRACE` and `CONNECT` never get it. |
| BX307 | `credential-uri` | error | A credential URI names a bundled provider with a path it refuses or an RPC it does not serve, so every request the rule allows gets 403. For `k8s.boxe.dev`: `<namespace>/<secret>/<key>` for `replaceHeaders`, `<namespace>/<secret>` for `resignAwsSigV4`. For `aws.boxe.dev`: `role/<role ARN>`, and only on `resignAwsSigV4`. |
| BX308 | `credential-provider` | info | A credential URI names a provider other than the bundled ones, which the install setting `credentialProviders` must select by that name; not checkable offline. |
| BX401 | `sandboxes-selects-nothing` | warning | An IngressPolicy `sandboxes` selector can match no label set: the entry admits no Sandbox. |
| BX402 | `entry-adds-nothing` | warning | An IngressPolicy from entry admits, on a port, only Callers another entry already admits there for every Sandbox its policy selects, so removing it changes no decision. The other entry is of the same kind and lists every group, email or SPIFFE ID this one does (`creator: {}` covers `creator: {}`; a `sandboxes` selector covers one that has all its requirements and more), in a policy of the namespace whose `sandboxSelector` requirements are all among this policy's. Of two entries that cover each other, the later one in the gateway's order (policy name, rule, from index) is reported. |
| BX403 | `email-case` | info | An IngressPolicy `emails` entry has upper-case letters: emails compare byte for byte, so it matches only a login that presents the address in exactly that case. |

The BX0xx checks apply to both kinds, BX1xx to BX3xx to EgressPolicies, BX4xx to IngressPolicies. IngressPolicy rules only allow and are unioned, so they have no conflicts, no shadowing by a more specific rule and no modes.

`boxectl lint --list` prints this table from the code, with each check's code, name, default severity and summary.

### Examples

```shell
boxectl lint -f policies/
boxectl lint --fail-on warning -f examples/
kubectl get egresspolicies,ingresspolicies -n agents -o yaml | boxectl lint -f -
```

### Output

One line per finding: file (with `#<n>` for the nth document of a multi-document file), policy (followed by `(IngressPolicy)` for an IngressPolicy), field, severity, code and name, and message. Then a summary line, counting policies of both kinds.

```text
policies/coding-agent.yaml: agents/coding-agent: spec.rules[0].https.effects.replaceHeaders[0].credentialUri: info BX302 (credential-secret-grant): Secret agents/anthropic (api-key) is served only if the k8s provider's namespace policy lets the Sandbox's namespace read namespace agents (nothing is granted by default, not even the policy's own namespace); without it every request this rule allows gets 403 credential_refused. Not checkable offline

2 policies: 0 errors, 0 warnings, 1 info
```

That run exits 0 with the default `--fail-on error`, and 1 with `--fail-on info`. Adding a second policy that inspects the passed-through host gives a conflict, reported on both policies (exit 1):

```text
policies/coding-agent.yaml: agents/coding-agent: error BX003 (conflict): conflicts with agents/pinned-inspect for Sandboxes in agents labelled {boxe.dev/class=coding-agent}: pinned.example.com:443 is named by tlsPassthrough (agents/coding-agent rules[2]), https (agents/pinned-inspect rules[0]); both are rejected for those Sandboxes and deny the hosts they name
...
bad/conflict.yaml: agents/pinned-inspect: error BX003 (conflict): conflicts with agents/coding-agent for Sandboxes in agents labelled {boxe.dev/class=coding-agent}: pinned.example.com:443 is named by tlsPassthrough (agents/coding-agent rules[2]), https (agents/pinned-inspect rules[0]); both are rejected for those Sandboxes and deny the hosts they name

2 policies: 2 errors, 0 warnings, 1 info
```

An IngressPolicy finding reads:

```text
policies/web-app.yaml: research/web-app (IngressPolicy): spec.rules[1].from[0]: warning BX402 (entry-adds-nothing): adds nothing on port 8080: research/web-app rules[0].from[1] already admits every Caller this entry admits there, in this policy; removing this entry changes no decision
```

With `-o json`, `{"findings": [...], "summary": {"error": n, "warning": n, "info": n}}`. Each finding has `code`, `name`, `severity`, `kind` (`EgressPolicy` or `IngressPolicy`), `policy`, `file`, `document`, `field` and `message`:

```json
{
  "findings": [
    {
      "code": "BX302",
      "name": "credential-secret-grant",
      "severity": "info",
      "kind": "EgressPolicy",
      "policy": "agents/coding-agent",
      "file": "policies/coding-agent.yaml",
      "document": 1,
      "field": "spec.rules[0].https.effects.replaceHeaders[0].credentialUri",
      "message": "Secret agents/anthropic (api-key) is served only if ..."
    }
  ],
  "summary": {"error": 0, "info": 1, "warning": 0}
}
```

`--list -o json` prints an array of `{code, name, severity, summary}`.

## version

```
boxectl version
```

Prints the build version, the EgressPolicy API version and the schema revision the binary was built against, and exits 0. Policies are checked against that schema, so use a `boxectl` whose schema revision matches the cluster's CRDs.

A build from source without a version stamp prints `dev` as its version:

```text
dev (EgressPolicy boxe.boxeai.github.io/v1alpha1, schema revision 7)
```

## sandbox

```
boxectl sandbox create  <name> --class <class> [--image <ref>] [--env NAME=VALUE]... [--cpu <q>] [--memory <q>]
                        [--port <n>]... [--entrypoint <cmd>] [--no-wait] [--timeout <duration>] [-- args...]
boxectl sandbox get     <name>
boxectl sandbox list
boxectl sandbox classes
boxectl sandbox exec    <name> [-c <container>] [-i] [-t] -- <command> [args...]
boxectl sandbox shell   <name> [-c <container>]
boxectl sandbox delete  <name> [--no-wait] [--timeout <duration>]
```

The sandbox commands use your kubeconfig and act as you. They never impersonate: the Sandbox's creator stamp and the audit log name the person running `boxectl`. `boxectl sandbox help` prints the usage and exits 0; `boxectl sandbox` alone or an unknown subcommand prints it to stderr and exits 2.

A Sandbox's labels, security level, and so its Egress and Ingress Policies, come from its SandboxClass. No flag sets them. See [the sandboxes guide](../guides/sandboxes.md), the [Sandbox reference](./sandbox.md) and the [SandboxClass reference](./sandboxclass.md).

### Sandbox flags

Every sandbox subcommand takes:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--kubeconfig <file>` | `$KUBECONFIG`, else `~/.kube/config` | The kubeconfig to use. |
| `--context <context>` | the current context | The kubeconfig context. |
| `-n`, `--namespace <namespace>` | the context's namespace, else `default` | The namespace. |

`create`, `get`, `list` and `classes` also take:

| Flag | Default | Meaning |
| --- | --- | --- |
| `-o`, `--output <format>` | `text` | `text` or `json`. |
| `--ingress-domain <domain>` | the install's published one | The ingress domain the printed hostnames are under. |

The trust domain (for the SPIFFE ID) and the ingress domain come from the ConfigMap `boxe-system/boxe-install`, which any authenticated user may read. See [install settings](./install-settings.md).

`get`, `list`, `exec`, `shell` and `delete` also accept the name of a SandboxClaim written directly instead of a boxe Sandbox. A Sandbox name must be a DNS-1123 label.

### sandbox create

Writes a boxe `Sandbox` of a SandboxClass, then waits until it is bound to a pod and its Sandbox Certificate is issued, and prints its summary.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--class <class>` | required | The SandboxClass. It decides the Sandbox's labels, and so its policies, and its security level. |
| `--image <ref>` | the class's default | Another image; the class's `image.allowed` must allow it. |
| `--env NAME=VALUE` | none | A variable to add to the environment. Repeatable. A name the class or boxe sets is refused. |
| `--cpu <quantity>` | the class's default | CPU, at most the class's max. |
| `--memory <quantity>` | the class's default | Memory, at most the class's max. |
| `--port <n>` | none | A TCP port (1-65535) the Sandbox declares. Repeatable, at most 16. Ingress reaches only declared ports, and only as an IngressPolicy allows; with none, nothing can connect to the Sandbox. |
| `--entrypoint <cmd>` | the image's | Replaces the image's `ENTRYPOINT`. |
| `-- args...` | the image's | Replace the image's `CMD`, as `docker run` does. The image's own entrypoint keeps running unless `--entrypoint` replaces it. No `$(VAR)` expansion. |
| `--no-wait` | `false` | Return once the Sandbox is created. |
| `--timeout <duration>` | `5m` | How long to wait. Must be positive. |

You need `create` on `sandboxes.boxe.boxeai.github.io` in the namespace and the verb `use` on the class. You need no rights on SandboxClaims or templates.

Before writing, `create` reads the class and makes the checks `boxe-controller` makes, so a missing class (`ClassNotFound`), a class that is not `Accepted` (`ClassNotAccepted`), or a choice outside its bounds (`ImageNotAllowed`, `EnvNotAllowed`, `ResourcesNotAllowed`, `PortsNotAllowed`) fails at once with the reason. If it cannot read the class, it leaves the decision to `boxe-controller`. While waiting, if `boxe-controller` reports it made no claim, `create` prints the summary and stops with the reason. Class-made Sandboxes start cold, in a few seconds.

```shell
boxectl sandbox create my-agent --class coding-agent -n agents
boxectl sandbox create my-agent --class coding-agent -n agents \
  --image ghcr.io/acme/opencode:1.4 --env MODEL=sonnet --memory 2Gi --port 8080 -- serve --port 8080
```

Progress goes to stderr; the summary (as for [`get`](#sandbox-get)) goes to stdout:

```text
Sandbox agents/my-agent created from class coding-agent
waiting up to 5m0s for the Sandbox to be bound and its certificate issued
```

Exit codes: 0 once the Sandbox is wired (or created, with `--no-wait`); 1 if the API server or admission refuses it, the class check fails, `boxe-controller` made no claim, the wait times out, or you interrupt it (the Sandbox stays: `boxectl sandbox delete` removes it); 2 for a missing `--class`, a bad name or bad flags.

### sandbox get

```shell
boxectl sandbox get my-agent -n agents
boxectl sandbox get my-agent -n agents -o json
```

Prints the Sandbox's summary. For a boxe Sandbox this is its status as `boxe-controller` wrote it; for a SandboxClaim written directly, `boxectl` computes it from the cluster's objects and shows its template and warm pool in place of a class. The summary only reports: the gateways and the node enforce on their own.

```text
Sandbox:      agents/my-agent
Phase:        Ready
Class:        coding-agent
Creator:      alice@example.com
State:        bound: Sandbox my-agent-x7k2p, pod my-agent-x7k2p on boxe-worker (Running)
SPIFFE ID:    spiffe://boxe.local/ns/agents/sandbox/my-agent
Certificate:  issued, serial 4f1c..., valid until 2026-11-30T14:00:00Z
Labels:       boxe.dev/class=coding-agent,boxe.dev/sandbox=my-agent

Egress Policies:
  NAME          MODE     ACCEPTED  REASON
  coding-agent  Enforce  True      -
  npm-audit     Audit    True      -

Ingress Policies:
  (none select this Sandbox)

Ingress hostnames:
  (no declared TCP ports)
```

The layout is exact; the values above are illustrative. A `Warnings:` list follows when there is something to fix, such as no EgressPolicy selecting the Sandbox, or one that is not `Accepted`. With `-o json` the summary has `kind`, `name`, `namespace`, `phase`, `conditions`, `class`, `template`, `warmPool`, `creator`, `bound`, `state`, `sandbox`, `pod`, `podUID`, `node`, `podPhase`, `spiffeID`, `certificate` (`issued`, `known`, `serial`, `notAfter`, `recordedAt`), `labels`, `egressPolicies`, `ingressPolicies`, `hostnames` and `warnings`.

Exit codes: 0 found; 1 neither a Sandbox nor a SandboxClaim of that name, or the read failed; 2 bad usage.

### sandbox list

```shell
boxectl sandbox list -n agents
```

Lists the boxe Sandboxes and directly written SandboxClaims in the namespace, one line each:

```text
NAME      CLASS         STATE  CERTIFICATE  EGRESS                  INGRESS  WARNINGS
my-agent  coding-agent  Bound  issued       coding-agent,npm-audit  -        0
```

`CLASS` reads `template <name>` for a SandboxClaim written directly. With none it prints `No Sandboxes in namespace agents.` With `-o json` it prints an array of summaries, as `get` does. Exit codes: 0, or 1 if listing fails, or 2 for bad usage.

### sandbox classes

```shell
boxectl sandbox classes -n agents
```

Lists the SandboxClasses you may use in the namespace: those for which the API server says you have the verb `use`. For each it prints the level and RuntimeClass, the UID and GID it runs as, added capabilities, the default image and which others are allowed, the default and maximum size, the disk, the labels its Sandboxes get (the class's own plus `boxe.dev/class: <class>`), the env names it fixes, its `Accepted` condition, and the Egress and Ingress Policies of the namespace that would select its Sandboxes, with warnings. It says so when you may not create Sandboxes in the namespace at all. When the API server cannot be asked, every class is listed with a warning.

```text
Class:     coding-agent (NonRoot, RuntimeClass kata-qemu)
Runs as:   UID 1000, GID 1000
Image:     ghcr.io/acme/agent-base:1.0 (also allowed: the default only)
Size:      1 CPU, 1Gi memory (at most 2 CPU, 4Gi)
Labels:    boxe.dev/class=coding-agent
Accepted:  True
Egress Policies:
  NAME          MODE     ACCEPTED  REASON
  coding-agent  Enforce  True      -
Ingress Policies:
  (none select this Sandbox)
```

The layout is exact; the values are illustrative. Use the `Labels` line for the `labels` of a [test file](#group-fields) group.

### sandbox exec

```shell
boxectl sandbox exec my-agent -n agents -- curl -sI https://api.anthropic.com/v1/models
```

Runs a command in the Sandbox's pod through `pods/exec`, as you.

| Flag | Default | Meaning |
| --- | --- | --- |
| `-c <container>` | the pod's default container, else its first | The container. |
| `-i` | `false` | Pass stdin to the command. |
| `-t` | `false` | Allocate a TTY; only with `-i` and a terminal on stdin. |
| `-- <command> [args...]` | required | The command. |

Exit codes: the command's own exit code when it exits non-zero; 1 if the Sandbox is not found or not bound to a running pod, or exec fails; 2 for bad usage or no command.

> [!NOTE]
> With `-i` and piped (non-terminal) stdin, a Kata Guest loses the command's output after the first command once stdin ends. `kubectl exec -i` behaves the same. Use `shell`, or pass the command as arguments.

### sandbox shell

```shell
boxectl sandbox shell my-agent -n agents
```

Opens an interactive shell in the Sandbox: `bash` if the image has it, else `sh`, with a TTY when stdin is a terminal. Takes `-c <container>` as `exec` does, and no command. It exits with the shell's own exit code when that is non-zero.

### sandbox delete

```shell
boxectl sandbox delete my-agent -n agents
```

Deletes the Sandbox (or the SandboxClaim written directly) and waits until it and its claim are gone, then prints `Sandbox agents/my-agent deleted`.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--no-wait` | `false` | Return once the deletion is accepted. |
| `--timeout <duration>` | `2m` | How long to wait for it to be gone. Must be positive. |

Exit codes: 0 deleted; 1 not found, refused, or timed out; 2 bad usage.

### With kubectl

boxe's kinds have short names: `kubectl get box` for Sandboxes and `kubectl get boxclass` for SandboxClasses, or the full names `sandboxes.boxe.boxeai.github.io` and `sandboxclasses.boxe.boxeai.github.io`. A bare `sandbox` also names agent-sandbox's kind, and kubectl picks one of the two.

## console

```
boxectl console [--kubeconfig <file>] [--context <name>] [-n <namespace>]... [--address 127.0.0.1:0] [--no-browser]
```

Starts a local web UI on your kubeconfig: Sandboxes, the SandboxClasses you may use, Egress and Ingress Policies, credentials, and each Sandbox's decision events as they happen. Stop it with Ctrl-C.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--kubeconfig <file>` | `$KUBECONFIG`, else `~/.kube/config` | The kubeconfig. |
| `--context <name>` | the current context | The kubeconfig context. |
| `-n <namespace>` | every namespace you may list Sandboxes in, else the context's | A namespace to show. Repeatable, or comma-separated. |
| `--address <host:port>` | `127.0.0.1:0` (a free port) | Where to listen. Must be a loopback address; `localhost` means `127.0.0.1`. |
| `--no-browser` | `false` | Print the link without opening a browser. |

```text
boxe console on 127.0.0.1:53817 (context kind-boxe)

  http://127.0.0.1:53817/?t=<one-time key>

It acts as you. Press Ctrl-C to stop.
```

The link carries a one-time key, which the first visit trades for a cookie in that browser. The server listens only on loopback, answers only to its own loopback address, and acts only as you: an action your permissions refuse is shown disabled, with the reason. It creates and deletes boxe Sandboxes of a class, and writes `EgressPolicy` and `IngressPolicy` objects; it never writes a SandboxClass. It reads Secrets as metadata only, never their values. Its EgressPolicy explanations and editor checks run the same code as `boxectl explain` and `boxectl lint`, over the cluster's policies with your draft in place; its IngressPolicy editor checks with the Ingress Gateway's validation and flags ports no Sandbox declares. The activity view needs `get` on `pods/log` in `boxe-system`.

Exit codes: 0 when stopped; 1 if it cannot reach the cluster or the server fails; 2 for bad flags, an argument, or an `--address` that is not loopback.
