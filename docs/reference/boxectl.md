---
title: boxectl
weight: 7
description: boxectl CLI commands, flags, exit codes, test-file formats, and lint checks.
---

# boxectl

`boxectl` checks policies offline using the gateway's own decision code (`test`, `explain -f`, `lint`) and manages Sandboxes, live policy explanations, decision events, and install health checks on your kubeconfig (`sandbox`, `explain --sandbox`, `events`, `doctor`). Build with `go build -o boxectl ./cmd/boxectl`.

## Commands and exit codes

| Command | Uses cluster | Purpose |
|---|---|---|
| [`test`](#test) | no | Run offline EgressPolicy test files. |
| [`explain`](#explain) | `--sandbox` only | Evaluate one outbound request and explain why (offline `-f` or live `--sandbox`). |
| [`lint`](#lint) | `--cluster` only | Check policies for schema, compile, conflict, risky-shape, and (with `--cluster`) live cluster issues. |
| [`events`](#events) | yes | Inspect or follow live `boxe.decision` events across all `boxe-egress` replicas. |
| [`doctor`](#doctor) | yes (read-only) | Check that the boxe install is healthy and a namespace is ready for Sandboxes. |
| [`advise`](#advise) | unless `--events` | Synthesise a minimal `EgressPolicy` from denied and Audit `would_deny` decision events. |
| [`version`](#version) | no | Print build version and API version. |
| [`sandbox`](#sandbox) | yes | `create` (including `--from-snapshot`, `--ttl`), `run`, `cp`, `get`, `list`, `classes`, `snapshot`, `pause`, `resume`, `exec`, `shell`, `delete`. |

Exit codes: `0` success (for `explain`, any valid decision; for `lint`, no findings ≥ `--fail-on`); `1` test/policy/command failure or a failed `doctor` check; `2` usage/flag/malformed-input error; `sandbox exec`/`shell` propagate the command's own non-zero exit code.

## Policy input (`-f`) and common offline flags

`-f <file|dir|->` is repeatable. Directories are walked recursively (skipping `.*` dirs and non-policy manifests, while still erroring on unknown kinds in `boxe.ai`). Every policy is validated against its CRD OpenAPI schema + CEL rules (rejecting unknown fields) and compiled before `test` or `explain` runs.

| Flag | Default | Meaning |
|---|---|---|
| `-f <file>` | — | Policy file, directory, or `-` (stdin). Repeatable. |
| `-n <namespace>` | `default` | Default namespace for manifests without one (and Sandbox namespace for `explain`; overrides test file `namespace`). |
| `-o <format>` | `text` | `text` or `json`. |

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
  labels: {boxe.ai/class: coding-agent}
  allow:
  - request: POST https://api.anthropic.com/v1/messages
    verdict: Inspect            # optional: Deny | Inspect | Passthrough
    policy: coding-agent        # optional: name or namespace/name
    rule: 0                     # optional: 0-based index in spec.rules
    host: api.anthropic.com     # optional: matched host pattern
    template: /v1/messages      # optional: matched route path template
    mode: Enforce               # optional: Enforce | Audit
    credential: x-api-key=boxe-secret://k8s.boxe.ai/agents/anthropic/api-key
  deny:
  - {request: GET https://api.anthropic.com/v1/models, reason: NoMatchingRoute}
  audit:                        # HTTP requests only
  - {request: GET https://registry.npmjs.org/left-pad, reason: NoMatchingRoute}
```

Groups accept optional `name`, `namespace`, and `asEnforce: true`. An expectation may be a bare request string or a mapping. `credential` formats: `<header>=<uri>` or `<header>=sandboxJwt:<aud>` (comma-separated in header order), `resignAwsSigV4 <uri>`, or `none`.

## `explain`

```shell
boxectl explain -f <policies>... [-n <ns>] [-l k=v,...] [--as-enforce] [-o text|json] <METHOD> <URL>
boxectl explain -f <policies>... [-n <ns>] [-l k=v,...] [--as-enforce] [-o text|json] TLS <host>[:<port>]
boxectl explain --sandbox <name> [-n <ns>] [--kubeconfig <file>] [--context <ctx>] [--as-enforce] [-o text|json] <METHOD> <URL> | TLS <host>[:<port>]
```

Prints the decision, verdict/reason, deciding rule, credential effect, selected/rejected policies, and diagnostic notes. With `--sandbox`, reads the live `Sandbox`'s effective labels (falling back to its pod or `SandboxClass` before controller status is reported) and all `EgressPolicy` objects in its namespace from Kubernetes instead of local files; `--sandbox` cannot be combined with `-f` or `-l`.

## `lint`

```shell
boxectl lint -f <policies>... [--cluster] [--kubeconfig <file>] [--context <ctx>] [-n <ns>] [--fail-on error|warning|info|never] [-o text|json]
boxectl lint --cluster [-n <ns>] [--kubeconfig <file>] [--context <ctx>] [--fail-on error|warning|info|never] [-o text|json]
boxectl lint --list [-o text|json]
```

Exits `1` if any finding has severity ≥ `--fail-on` (default `error`; ranking `error > warning > info`). With `--cluster`, checks policies against live `boxe-system/boxe-install` providers, `SandboxClass`es, `Sandbox`es, and namespace fence labels (and when `-f` is omitted, loads `EgressPolicy` objects from `-n`). Run `boxectl lint --list` for live descriptions.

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
| `BX302` | `credential-secret-grant` | info | Reminder that `k8s.boxe.ai` requires an admin namespace grant (not checkable offline). |
| `BX303` | `credential-unused` | warning | Credential on a rule with `routes: []`. |
| `BX304` | `credential-header` | error | Invalid or reserved header name/prefix. |
| `BX305` | `credential-mismatch` | error | One rule specifies a credential and an overlapping rule specifies none. |
| `BX306` | `credential-every-path` | warning | Credential on rule omitting `routes`/`paths` or using `**` (reflection risk). |
| `BX307` | `credential-uri` | error | Bundled provider URI path shape or RPC mismatch. |
| `BX308` | `credential-provider` | info | Non-bundled provider URI must be registered in `credentialProviders`. |
| `BX401` | `cluster-provider-missing` | error | (`--cluster`) Credential URI provider is not registered in `boxe-install`'s `credentialProviders`. |
| `BX402` | `cluster-selector-unmatched` | warning | (`--cluster`) `sandboxSelector` matches no `SandboxClass` and no `Sandbox` in the namespace. |
| `BX403` | `cluster-namespace-unfenced` | warning | (`--cluster`) Policy namespace is missing `boxe.ai/enabled=true`. |

## `events`

```shell
boxectl events [-n <ns>] [--sandbox <name>] [--decision allow|deny|audit] [-f] [--tail <n>] [--since <duration>] [-o text|json]
```

Reads structured `"msg":"boxe.decision"` events from every `boxe-egress` pod (`extproc` container) in `boxe-system` using your kubeconfig (`--kubeconfig`, `--context`).

- **Filters:** `-n`/`--namespace` (empty = all namespaces), `--sandbox <name>`, and `--decision <allow|deny|audit>` (where `audit` matches `Audit`-mode `would_deny` events) are combined with AND.
- **Window & streaming:** By default fetches the last `--tail` lines (`100`) per pod (or logs newer than `--since`, e.g. `10m`), sorts chronologically, and exits. Pass `-f`/`--follow` to stream live events until interrupted.
- **Output:** `-o text` prints one summary line per event (timestamp, decision/verdict, Sandbox `ns/name`, target, reason, policy/rule); `-o json` emits the raw NDJSON event lines.

## `doctor`

```shell
boxectl doctor [-n <ns>] [--kubeconfig <file>] [--context <ctx>] [-o text|json]
```

Checks the install and one namespace (`-n`/`--namespace`, default the context's) with your own kubeconfig and RBAC. It only reads: the single request it creates is a `SelfSubjectAccessReview`, which stores nothing.

| Check | Passes when |
|---|---|
| `api` | `sandboxes`, `sandboxclasses`, and `egresspolicies` are served in `boxe.ai/v1alpha1`. |
| `install-settings` | ConfigMap `boxe-system/boxe-install` exists and validates (reports `trustDomain` and `sandboxRuntimeClasses`). |
| `components` | Core Deployments `boxe-controller`, `boxe-egress`, and `boxe-credprovider-k8s` — plus optional `boxe-identity` and `boxe-credprovider-aws` when enabled or installed — have every replica available. |
| `runtime-classes` | Every `RuntimeClass` in `sandboxRuntimeClasses` exists. |
| `sandbox-nodes` | A node labelled `boxe.ai/sandbox-node=true` is Ready and carries taint `boxe.ai/sandbox-node:NoSchedule` (`warn` when another labelled node lacks the taint). |
| `trust-bundles` | `ClusterTrustBundle`s `boxe.ai:component-identity:primary`, `boxe.ai:egress-mitm:primary`, and `boxe.ai:guest-trust:primary` exist, with at least one of signer `boxe.ai/public-roots`. |
| `namespace` | The namespace is labelled `boxe.ai/enabled=true` and `boxe.ai/fenced=true` (`warn` when fenced but no longer enabled). |
| `sandbox-classes` | You hold RBAC `use` on at least one `SandboxClass` in the namespace. |
| `egress-policies` | Every `EgressPolicy` in the namespace is `Accepted` (`warn` when there is none, or any is not). |

Each check reports a status, a one-line finding, and for `warn`/`fail` a one-line fix:

- `ok`, `warn`, `fail`.
- `unknown`: the check could not be made because your RBAC refuses the read (the finding names the verb and resource) or the API server did not answer. It is neither a pass nor a failure; `runtime-classes` is `unknown` whenever the install settings are.

Exits `1` when any check is `fail`; `warn` and `unknown` exit `0`. `-o json` emits `{"namespace", "ok", "checks": [{"name", "status", "finding", "fix"}]}`, where `ok` is `false` only when a check failed and `fix` is empty unless the status is `warn` or `fail`.

## `advise`

```shell
boxectl advise [--sandbox <name>] [-n <ns>] [--events <file|->] [--name <policy>]
               [--selector k=v,...] [--mode Enforce|Audit] [--tail <n>] [--since <duration>]
               [-o yaml|json] [--kubeconfig <file>] [--context <ctx>]
```

Synthesises a minimal `EgressPolicy` from denied and Audit `would_deny` `boxe.decision` events (read live from `boxe-egress` pods, or offline from NDJSON via `--events <file|->`). Prints the generated policy YAML/JSON to stdout and summary/review notes to stderr.

## `version`

`boxectl version` prints build version and `EgressPolicy` API version.

## `sandbox`

```shell
boxectl sandbox create    <name> --class <class> [--from-snapshot <snap>] [--image <ref>] [--env K=V]... [--cpu <q>] [--memory <q>]
                          [--ttl <duration>] [--entrypoint <cmd>] [--no-wait] [--timeout 5m] [-- args...]
boxectl sandbox run       [name] --class <class> [--image <ref>] [--env K=V]... [--cpu <q>] [--memory <q>]
                          [--ttl <duration>] [--entrypoint <cmd>] [--timeout 5m] [-c <container>] [-i] [-t] [--keep]
                          -- <command> [args...]
boxectl sandbox cp        [-c <container>] <src> <dst>
boxectl sandbox get       <name>
boxectl sandbox list
boxectl sandbox classes
boxectl sandbox snapshot  <name> --from <sandbox> [--no-wait] [--timeout 5m]
boxectl sandbox pause     <name>
boxectl sandbox resume    <name>
boxectl sandbox exec      <name> [-c <container>] [-i] [-t] -- <command> [args...]
boxectl sandbox shell     <name> [-c <container>]
boxectl sandbox delete    <name> [--no-wait] [--timeout 2m]
```

Common flags: `--kubeconfig`, `--context`, `-n`/`--namespace` (plus `-o text|json` on `create`, `get`, `list`, `classes`). All commands run on your kubeconfig without impersonation, reading the trust domain from `boxe-system/boxe-install`.

### `sandbox create`

Validates choices against the `SandboxClass` locally (when readable), creates the `Sandbox` (optionally restoring from a `Ready` `SandboxSnapshot` via `--from-snapshot`), waits up to `--timeout` (`5m`) for pod binding and readiness (unless `--no-wait`), and prints the summary (same format as `sandbox get`). Requires `create` on `sandboxes.boxe.ai` and `use` on the class.

### `sandbox snapshot`, `pause`, `resume`, `get`, `list`, `classes`, `exec`, `shell`, `delete`

- **`run`:** Creates an ephemeral Sandbox (auto-naming `run-<hex>` when `[name]` is omitted), waits for Ready, executes `<command> [args...]`, propagates its exit code, and deletes the Sandbox on exit (unless `--keep` is set).
- **`cp`:** Copies files or directories between the local host and a Sandbox (`<local> <sandbox>:<path>` or `<sandbox>:<path> <local>`). Downloads from a Sandbox validate tar entries against path traversal, symlink/hardlink escapes, device nodes, and setuid/setgid bits.
- **`snapshot`:** Creates a `SandboxSnapshot` from `--from <sandbox>` in the same namespace and waits until `Ready` (unless `--no-wait`).
- **`pause` / `resume`:** Toggles `spec.paused` on the Sandbox (`true` closes egress immediately and pauses vCPUs; `false` resumes with a fresh `instance_uid` and clock/entropy fixup).
- **`get` / `list`:** Show Sandbox phase (`Pending`, `Ready`, `Paused`, `Failed`), class, binding, SPIFFE ID, pod readiness, labels, expiry, selecting policies, and warnings.
- **`classes`:** Lists `SandboxClass`es you hold RBAC `use` on in the namespace, with bounds, labels, and matching policies.
- **`exec` / `shell`:** Run a command or interactive `bash`/`sh` inside the Firecracker Guest via the Anchor Pod's `guest-exec` bridge over `pods/exec`.
- **`delete`:** Deletes the Sandbox and waits up to `--timeout` (`2m`) for removal.

With `kubectl`, use short names `box`, `boxclass`, and `boxsnap`.
