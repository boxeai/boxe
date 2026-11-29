# boxectl

`boxectl` checks EgressPolicy files offline, with `internal/policy`, the code the Egress Gateway decides with: `test`, `explain` and `lint` need no cluster. Its `sandbox` commands create and inspect Sandboxes on your own kubeconfig ([below](#sandbox)). Build it with `go build ./cmd/boxectl`.

```
boxectl test    [-f <policies>]... [--as-enforce] <test file>...
boxectl explain  -f <policies>... [-n <namespace>] [-l k=v,...] [--as-enforce] <METHOD> <URL>
boxectl explain  -f <policies>... [-n <namespace>] [-l k=v,...] [--as-enforce] TLS <host>[:<port>]
boxectl lint     -f <policies>... [--fail-on error|warning|info|never] [--list]
```

`-f` is a file, a directory (recursive; other kinds are skipped) or `-`. `-n` is the namespace of manifests that name none (default `default`). Every command takes `-o json`. Exit codes: 0 fine, 1 a test failed, a policy is invalid or lint found something at `--fail-on`, 2 bad usage or input.

Decisions cover only the files given. Policies that are in the cluster but not in the set can still select the same Sandboxes, and conflict with or shadow these, so a clean run says nothing about them. `boxectl version` prints the EgressPolicy schema revision it was built against.

Every policy is first checked as the API server would check it, with the CRD's schema and CEL rules, and unknown fields refused (decision D46). `test` and `explain` refuse to decide over a set holding one that fails.

## test

A test file lists requests a Sandbox must have allowed, denied or audited:

```yaml
policies: [coding-agent.yaml]   # relative to the test file; -f replaces them
namespace: research             # default for policies and groups naming none
tests:
- name: the model API, with the key injected
  labels: {boxe.dev/profile: coding}   # the Sandbox; {} for none
  # namespace: research                # per group, optional
  # asEnforce: true                    # decide as if Audit policies were Enforce
  allow:
  - POST https://api.anthropic.com/v1/messages
  - request: POST https://api.anthropic.com/v1/messages
    policy: coding-agent        # name, or namespace/name
    rule: 0                     # index in spec.rules
    host: api.anthropic.com     # the host pattern that decided
    template: /v1/messages
    mode: Enforce               # or Audit
    credential: anthropic[api-key]   # Secret name[key], or none
  - request: TLS pinned.example.com:443   # a connection, for tlsPassthrough
    verdict: Passthrough
  deny:
  - request: GET https://api.anthropic.com/v1/models
    reason: NoMatchingRoute
  audit:                        # forwarded only because its rules are in Audit
  - request: GET https://registry.npmjs.org/left-pad
    reason: NoMatchingRoute
```

`-n` replaces the file's `namespace`, for its groups and its policies. An `allow` with a `credential` means the policy names that Secret for the request; the cluster still answers 403 `credential_refused` if the Secret lacks the label `boxe.dev/credential: "true"` (D11), which no offline check can see.

`http://` URLs are the cleartext leg and `https://` the TLS leg; the URL's port is the port the Guest dials. Paths are sent as written, so odd ones can be tried. Reasons are `internal/policy`'s: `Allowed`; for deny `NoPolicy`, `NoMatchingRule`, `PolicyRejected`, `NoServerName`, `InvalidHost`, `InvalidInput`, `NoMatchingRoute`, `PathNotCanonical`; for audit the last two.

## explain

Prints the decision, verdict and reason, the deciding rule and host pattern, the mode, the matched template, the credential reference the gateway would inject, the selected and rejected policies, and notes: a method routes cannot name (D17), less specific patterns that add nothing (D19), Audit rules an Enforce rule shadowed (D41), would-deny requests (D43), the reminder that the Secret needs the label `boxe.dev/credential: "true"` (D11), "query ignored for matching" on any request with a query (D58), and that `TRACE` and `CONNECT` never pass a rule with a credential (D59).

Routes never see the query. For Git over smart HTTP, a read-only rule (`GET /<repo>/info/refs`, `POST /<repo>/git-upload-pack`) also allows `GET /<repo>/info/refs?service=git-receive-pack`, with the credential. That request is a read of ref names and object IDs, which may be more than a clone lists: `receive.hideRefs` differs from `uploadpack.hideRefs`, and the advertisement carries `.have` lines and its own capabilities. The push is still denied, at `POST /<repo>/git-receive-pack` (P2.G).

## lint

`boxectl lint --list` prints every check with its code and severity. Conflicts and shadowing are found for every pair of policies that can select one Sandbox (same namespace, selectors not mutually exclusive); each finding names the labels of such a Sandbox. A policy whose selector nothing satisfies gets a `selects-nothing` warning and its own rules are still checked. There is no per-finding suppression: `--fail-on warning` fails on a deliberate cleartext credential or on the Audit host-discovery recipe. `credential-every-path` (BX306, a warning) flags a credential on a rule whose routes are omitted, omit `paths`, or use a `**` path: the credential is sent on every path, and any endpoint that reflects request headers shows it to the Guest (D59). See [decisions D46-D49](decisions/P2.6.md).

## sandbox

```
boxectl sandbox create    <name> --template <template> [-n <namespace>] [--no-wait] [--timeout <duration>]
boxectl sandbox get       <name> [-n <namespace>]
boxectl sandbox list      [-n <namespace>]
boxectl sandbox delete    <name> [-n <namespace>] [--no-wait] [--timeout <duration>]
boxectl sandbox shell     <name> [-n <namespace>] [-c <container>]
boxectl sandbox exec      <name> [-n <namespace>] [-c <container>] [-i] [-t] -- <command> [args...]
boxectl sandbox templates [-n <namespace>]
```

ADR 0005, P5.5; ADR 0008, P8.1. Every command takes `--kubeconfig`, `--context` and `-n`, and acts as you, never impersonating. `create` writes a boxe Sandbox (`sandboxes.boxe.samueltorres.github.io`, addressed by explicit group, version and resource) naming a template, so its creator stamp names you; `boxe-controller` makes the SandboxClaim, and `create` waits until the Sandbox's status says it is bound and its Sandbox Certificate issued, or stops at once with the reason when `boxe-controller` made no claim (condition `Claimed` False). You need rights on boxe Sandboxes, not on SandboxClaims. `create`, `get` and `list` print the Sandbox's phase, SPIFFE ID, the Egress and Ingress Policies that select it with their `Accepted` condition, its ingress hostnames and warnings: for a boxe Sandbox, its status as `boxe-controller` wrote it, shown as not wired when it is for an older generation or its certificate has since expired. `get`, `list`, `delete`, `shell` and `exec` also take the name of a SandboxClaim written directly, and summarize it from the cluster's objects as before (D109). `delete` waits until the Sandbox and its claim are gone. `templates` lists the templates you can create from and the policies each would get. No flag sets labels or a policy: they come from the template. The trust domain and ingress domain come from ConfigMap `boxe-system/boxe-install`. `exec -i` with piped stdin loses output after the first command in a Kata Guest (docs/findings/P5.5.md); use `shell`, or pass the command as arguments. [The getting-started guide](getting-started.md) walks through them.

With kubectl, use `kubectl get box` or the full resource name `kubectl get sandboxes.boxe.samueltorres.github.io`. A bare `sandbox` or `sandboxes` also names agent-sandbox's kind, and kubectl picks one of the two (D106).
