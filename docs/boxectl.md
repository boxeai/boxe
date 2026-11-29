# boxectl

`boxectl` checks EgressPolicy files offline, with `internal/policy`, the code the Egress Gateway decides with. It needs no cluster. Build it with `go build ./cmd/boxectl`.

```
boxectl test    [-f <policies>]... [--as-enforce] <test file>...
boxectl explain  -f <policies>... [-n <namespace>] [-l k=v,...] [--as-enforce] <METHOD> <URL>
boxectl explain  -f <policies>... [-n <namespace>] [-l k=v,...] [--as-enforce] TLS <host>[:<port>]
boxectl lint     -f <policies>... [--fail-on error|warning|info|never] [--list]
```

`-f` is a file, a directory (recursive; other kinds are skipped) or `-`. `-n` is the namespace of manifests that name none (default `default`). Every command takes `-o json`. Exit codes: 0 fine, 1 a test failed, a policy is invalid or lint found something at `--fail-on`, 2 bad usage or input.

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

`http://` URLs are the cleartext leg and `https://` the TLS leg; the URL's port is the port the Guest dials. Paths are sent as written, so odd ones can be tried. Reasons are `internal/policy`'s: `Allowed`; for deny `NoPolicy`, `NoMatchingRule`, `PolicyRejected`, `NoServerName`, `InvalidHost`, `InvalidInput`, `NoMatchingRoute`, `PathNotCanonical`; for audit the last two.

## explain

Prints the decision, verdict and reason, the deciding rule and host pattern, the mode, the matched template, the credential reference the gateway would inject, the selected and rejected policies, and notes: a method routes cannot name (D17), less specific patterns that add nothing (D19), Audit rules an Enforce rule shadowed (D41), would-deny requests (D43), and the reminder that the Secret needs the label `boxe.dev/credential: "true"` (D11).

## lint

`boxectl lint --list` prints every check with its code and severity. Conflicts and shadowing are found for every pair of policies that can select one Sandbox (same namespace, selectors not mutually exclusive); each finding names the labels of such a Sandbox. See [decisions D46-D49](decisions/P2.6.md).
