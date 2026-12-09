---
title: boxectl
weight: 7
description: boxectl CLI commands, flags, exit codes, test-file formats, and lint checks.
---

# boxectl

`boxectl` checks policies offline using the gateways' own decision code (`test`, `explain`, `lint`), manages Sandboxes on your kubeconfig (`sandbox`), and serves a local web UI (`console`). Build with `go build -o boxectl ./cmd/boxectl`.

## Commands and exit codes

| Command | Uses cluster | Purpose |
|---|---|---|
| [`test`](#test) | no | Run offline EgressPolicy or IngressPolicy test files. |
| [`explain`](#explain) | no | Evaluate one outbound request or inbound `INGRESS <port>` call and explain why. |
| [`lint`](#lint) | no | Check policies for schema, compile, conflict, and risky-shape issues. |
| [`version`](#version) | no | Print build version, API version, and schema revision. |
| [`sandbox`](#sandbox) | yes | `create`, `get`, `list`, `classes`, `exec`, `shell`, `delete`. |
| [`console`](#console) | yes | Serve the local web UI on `127.0.0.1`. |

Exit codes: `0` success (for `explain`, any valid decision; for `lint`, no findings ≥ `--fail-on`); `1` test/policy/command failure; `2` usage/flag/malformed-input error; `sandbox exec`/`shell` propagate the command's own non-zero exit code.

## Policy input (`-f`) and common offline flags

`-f <file|dir|->` is repeatable. Directories are walked recursively (skipping `.*` dirs and non-policy manifests, while still erroring on unknown kinds in `boxe.boxeai.github.io`); install schema sentinels are skipped automatically. Every policy is validated against its CRD OpenAPI schema + CEL rules (rejecting unknown fields) and compiled before `test` or `explain` runs.

| Flag | Default | Meaning |
|---|---|---|
| `-f <file>` | — | Policy file, directory, or `-` (stdin). Repeatable. |
| `-n <namespace>` | `default` | Default namespace for manifests without one (and Sandbox namespace for `explain`; overrides test file `namespace`). |
| `-o <format>` | `text` | `text` or `json`. |
| `--ingress-domain <domain>` | `sandboxes.internal` | Install's `settings.ingressDomain` (for EgressPolicy `sandboxToken` validation). |
| `--ingress-audience <audience>` | `boxe-ingress` | Install's `settings.ingressAudience`. |

Flags accept single or double dashes and may appear in any order. Offline decisions cover only the files provided — pass the full namespace's policies when linting for conflicts.

## Requests and outcomes

Outbound requests take two forms:
- **`<METHOD> <URL>`** (`http://` defaults port 80; `https://` defaults port 443). Parsed without normalising paths; `#fragment` dropped; `?query` ignored by routes.
- **`TLS <host>[:<port>]`** (default port 443) for connection classification (`Inspect` vs `Passthrough`).

Outcomes: `allow` (`Inspect` or `Passthrough`), `deny` (`Deny`), `audit` (HTTP request forwarded only because deciding rules are in `Audit` mode; no credentials injected).

Reasons: `Allowed`, `NoPolicy`, `NoMatchingRule`, `PolicyRejected`, `NoServerName`, `InvalidHost`, `InvalidInput`, `NoMatchingRoute`, `PathNotCanonical`.

## `test`

```shell
boxectl test [-f <policies>]... [-n <namespace>] [--as-enforce] [-o text|json] <test file>...
```

- `-f` overrides the test file's `policies`; `--as-enforce` evaluates every `Audit` policy as `Enforce`.
- `-o json` outputs `{"passed", "failed", "files": [...]}`.

### EgressPolicy test files

Keep `<name>.tests.yaml` beside the policy (unknown fields are an error):

```yaml
policies: [coding-agent.yaml]   # relative to this file; overridden by -f
namespace: agents               # default namespace; overridden by -n
tests:
- name: model API with injected key
  labels: {boxe.dev/class: coding-agent}
  allow:
  - request: POST https://api.anthropic.com/v1/messages
    verdict: Inspect            # optional: Deny | Inspect | Passthrough
    policy: coding-agent        # optional: name or namespace/name
    rule: 0                     # optional: 0-based index in spec.rules
    host: api.anthropic.com     # optional: matched host pattern
    template: /v1/messages      # optional: matched route path template
    mode: Enforce               # optional: Enforce | Audit
    credential: x-api-key=boxe-secret://k8s.boxe.dev/agents/anthropic/api-key
  deny:
  - {request: GET https://api.anthropic.com/v1/models, reason: NoMatchingRoute}
  audit:                        # HTTP requests only
  - {request: GET https://registry.npmjs.org/left-pad, reason: NoMatchingRoute}
```

Groups accept optional `name`, `namespace`, and `asEnforce: true`. An expectation may be a bare request string or a mapping. `credential` formats: `<header>=<uri>` or `<header>=sandboxJwt:<aud>` (comma-separated in header order), `resignAwsSigV4 <uri>`, `sandboxToken <aud>`, or `none`.

### IngressPolicy test files

Use `ingress:` instead of `tests:` (a file holds one or the other):

```yaml
policies: [people-and-services.yaml]
namespace: research
ingress:
- name: web app
  target: {name: app-1, labels: {boxe.dev/profile: web-app}, creator: alice}
  allow:
  - {port: 8080, person: {username: alice}, policy: web-app, rule: 0, from: 0}
  - {port: 8080, service: "spiffe://boxe.local/ns/tools/sa/dashboard"}
  deny:
  - {port: 9090, person: {username: bob, groups: [research-team]}, reason: NoMatchingRule}
  - {port: 8080, sandbox: {name: peer, labels: {boxe.dev/profile: web-app}}}
```

Each call specifies `port` and exactly one of `person` (`username`, `email`, `emailVerified`, `groups`), `service` (SPIFFE ID), or `sandbox` (`name`, optional `namespace`, `labels`), plus optional `reason` (`Allowed`, `NoPolicy`, `NoMatchingRule`, `PolicyInvalid`), `policy`, `rule`, and `from`.

## `explain`

```shell
boxectl explain -f <policies>... [-n <ns>] [-l k=v,...] [--as-enforce] [-o text|json] <METHOD> <URL>
boxectl explain -f <policies>... [-n <ns>] [-l k=v,...] [--as-enforce] [-o text|json] TLS <host>[:<port>]
boxectl explain -f <policies>... [-n <ns>] [-l k=v,...] [--creator <user>] <caller> [-o text|json] INGRESS <port>
```

Prints the decision, verdict/reason, deciding rule, credential effect, selected/rejected policies, and diagnostic notes.

Caller flags for `INGRESS <port>` (exactly one Caller kind): `--person <username>`, `--email <addr>` (`--email-unverified`), `--groups <g1,g2>`, `--service <spiffe-id>`, or `--sandbox [<ns>/]<name>` (`--sandbox-labels <k=v,...>`), plus optional `--creator <username>`.

## `lint`

```shell
boxectl lint -f <policies>... [-n <ns>] [--fail-on error|warning|info|never] [-o text|json]
boxectl lint --list [-o text|json]
```

Exits `1` if any finding has severity ≥ `--fail-on` (default `error`; ranking `error > warning > info`). Run `boxectl lint --list` for live descriptions.

| Code | Name | Severity | Summary |
|---|---|---|---|
| `BX001` | `schema` | error | Fails CRD OpenAPI/CEL validation or contains unknown fields. |
| `BX002` | `compile` | error | Rejected as `Invalid` by gateway compiler/validator. |
| `BX003` | `conflict` | error | Conflicting verdicts or credentials on the same host/leg/port for overlapping selectors. |
| `BX004` | `explicit-null` | error / warning | Explicit `null` under `spec` (error on widening fields like `routes`/`paths`/selectors). |
| `BX005` | `selects-nothing` | warning | `sandboxSelector` is unsatisfiable. |
| `BX101` | `audit-switch-changes` | error | Shadowed `Audit` rule whose decisions change if switched to `Enforce`. |
| `BX102` | `audit-shadowed` | warning | `Audit` rule shadowed by an `Enforce` rule. |
| `BX103` | `audit-wildcard` | warning | `Audit` rule with `*` or wildcard host. |
| `BX104` | `audit-never-would-deny` | info | `Audit` rule is `tlsPassthrough` or omits `routes`. |
| `BX201` | `shadowed-by-specific` | warning | Wildcard rule shadowed on a host by a more specific pattern. |
| `BX202` | `routes-add-nothing` | warning | Routes shadowed by another rule on the same slot that omits `routes`. |
| `BX203` | `empty-routes` | warning / error | `routes: []` denies all requests (error on wildcards in `Enforce`). |
| `BX301` | `cleartext-credential` | warning | Credential injected on cleartext `http` rule. |
| `BX302` | `credential-secret-grant` | info | Reminder that `k8s.boxe.dev` requires an admin namespace grant (not checkable offline). |
| `BX303` | `credential-unused` | warning | Credential on a rule with `routes: []`. |
| `BX304` | `credential-header` | error | Invalid or reserved header name/prefix. |
| `BX305` | `credential-mismatch` | error | One rule specifies a credential and an overlapping rule specifies none. |
| `BX306` | `credential-every-path` | warning | Credential on rule omitting `routes`/`paths` or using `**` (reflection risk). |
| `BX307` | `credential-uri` | error | Bundled provider URI path shape or RPC mismatch. |
| `BX308` | `credential-provider` | info | Non-bundled provider URI must be registered in `credentialProviders`. |
| `BX401` | `sandboxes-selects-nothing` | warning | IngressPolicy `sandboxes` selector is unsatisfiable. |
| `BX402` | `entry-adds-nothing` | warning | Redundant IngressPolicy `from` entry already covered by another entry. |
| `BX403` | `email-case` | info | Upper-case letters in `emails` (matched byte-for-byte). |

## `version`

`boxectl version` prints build version, `EgressPolicy` API version, and schema revision.

## `sandbox`

```shell
boxectl sandbox create  <name> --class <class> [--image <ref>] [--env K=V]... [--cpu <q>] [--memory <q>]
                        [--port <n>]... [--entrypoint <cmd>] [--no-wait] [--timeout 5m] [-- args...]
boxectl sandbox get     <name>
boxectl sandbox list
boxectl sandbox classes
boxectl sandbox exec    <name> [-c <container>] [-i] [-t] -- <command> [args...]
boxectl sandbox shell   <name> [-c <container>]
boxectl sandbox delete  <name> [--no-wait] [--timeout 2m]
```

Common flags: `--kubeconfig`, `--context`, `-n`/`--namespace` (plus `-o text|json` and `--ingress-domain` on `create`, `get`, `list`, `classes`). All commands run on your kubeconfig without impersonation, reading trust/ingress domains from `boxe-system/boxe-install`. `get`, `list`, `exec`, `shell`, and `delete` also work on directly written `SandboxClaim`s.

### `sandbox create`

Validates choices against the `SandboxClass` locally (when readable), creates the `Sandbox`, waits up to `--timeout` (`5m`) for pod binding and Sandbox Certificate issuance (unless `--no-wait`), and prints the summary (same format as `sandbox get`). Requires `create` on `sandboxes.boxe.boxeai.github.io` and `use` on the class.

### `sandbox get`, `list`, `classes`, `exec`, `shell`, `delete`

- **`get` / `list`:** Show Sandbox phase, class, binding, SPIFFE ID, certificate status, labels, selecting policies, ingress hostnames, and warnings.
- **`classes`:** Lists `SandboxClass`es you hold RBAC `use` on in the namespace, with bounds, labels, and matching policies.
- **`exec` / `shell`:** Run a command or interactive `bash`/`sh` via `pods/exec`. Avoid piping stdin via `exec -i` into Kata pods (output after EOF is dropped); pass scripts as arguments or use `shell`.
- **`delete`:** Deletes the Sandbox and waits up to `--timeout` (`2m`) for removal.

With `kubectl`, use short names `box`, `boxclass`, and `boxpool` (bare `sandbox` collides with agent-sandbox).

## `console`

```shell
boxectl console [--kubeconfig <file>] [--context <name>] [-n <ns>]... [--address 127.0.0.1:0] [--no-browser]
```

Serves a local React web UI on loopback only (one-time token traded for an `HttpOnly`, `SameSite=Strict` cookie; refuses non-loopback `--address` and foreign `Host` headers; no CORS). Acts strictly as your kubeconfig (Secrets read as metadata only; live decision feed requires `get` on `pods/log` in `boxe-system`).
