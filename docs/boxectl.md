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
    credential: x-api-key=boxe-secret://k8s.boxe.dev/research/anthropic/api-key   # or none
  - request: TLS pinned.example.com:443   # a connection, for tlsPassthrough
    verdict: Passthrough
  deny:
  - request: GET https://api.anthropic.com/v1/models
    reason: NoMatchingRoute
  audit:                        # forwarded only because its rules are in Audit
  - request: GET https://registry.npmjs.org/left-pad
    reason: NoMatchingRoute
```

`-n` replaces the file's `namespace`, for its groups and its policies. `credential` is the effects the gateway would apply, written as `boxectl explain` prints them: for `replaceHeaders`, `<header>=<credentialUri>` or `<header>=sandboxJwt:<audience>` for each entry, comma-separated in header order with the header lower-cased; `resignAwsSigV4 <credentialUri>`; `sandboxToken <audience>`; or `none`. An `allow` with a `credential` means the policy names that credential for the request; the cluster still answers 403 if the provider refuses it: for a `k8s.boxe.dev` URI, when the grant table does not grant the Sandbox's namespace the Secret's (D91) or the Secret lacks the label `boxe.dev/credential: "true"` (D11), which no offline check can see; for any other host, when it is not registered in the install (`credential_provider_unknown`, D90).

`http://` URLs are the cleartext leg and `https://` the TLS leg; the URL's port is the port the Guest dials. Paths are sent as written, so odd ones can be tried. Reasons are `internal/policy`'s: `Allowed`; for deny `NoPolicy`, `NoMatchingRule`, `PolicyRejected`, `NoServerName`, `InvalidHost`, `InvalidInput`, `NoMatchingRoute`, `PathNotCanonical`; for audit the last two.

## explain

Prints the decision, verdict and reason, the deciding rule and host pattern, the mode, the matched template, the effects the gateway would apply (each credential URI or `sandboxJwt` audience), the selected and rejected policies, and notes: a method routes cannot name (D17), less specific patterns that add nothing (D19), Audit rules an Enforce rule shadowed (D41), would-deny requests (D43), what the provider needs beyond the policy (for `k8s.boxe.dev`, the label `boxe.dev/credential: "true"` and a grant of the Secret's namespace, D11, D91; for another host, its registration, D90), "query ignored for matching" on any request with a query (D58), and that `TRACE` and `CONNECT` never pass a rule with a credential (D59).

Routes never see the query. For Git over smart HTTP, a read-only rule (`GET /<repo>/info/refs`, `POST /<repo>/git-upload-pack`) also allows `GET /<repo>/info/refs?service=git-receive-pack`, with the credential. That request is a read of ref names and object IDs, which may be more than a clone lists: `receive.hideRefs` differs from `uploadpack.hideRefs`, and the advertisement carries `.have` lines and its own capabilities. The push is still denied, at `POST /<repo>/git-receive-pack` (P2.G).

## lint

`boxectl lint --list` prints every check with its code and severity. Conflicts and shadowing are found for every pair of policies that can select one Sandbox (same namespace, selectors not mutually exclusive); each finding names the labels of such a Sandbox. A policy whose selector nothing satisfies gets a `selects-nothing` warning and its own rules are still checked. There is no per-finding suppression: `--fail-on warning` fails on a deliberate cleartext credential or on the Audit host-discovery recipe. `credential-every-path` (BX306, a warning) flags a credential on a rule whose routes are omitted, omit `paths`, or use a `**` path: the credential is sent on every path, and any endpoint that reflects request headers shows it to the Guest (D59). `credential-uri` (BX307, an error) flags a URI of a bundled provider that it would refuse: a `k8s.boxe.dev` path other than `<namespace>/<secret>/<key>` for `replaceHeaders` or `<namespace>/<secret>` for `resignAwsSigV4`, an `aws.boxe.dev` path other than `role/<role ARN>`, or an `aws.boxe.dev` URI on `replaceHeaders` (that provider serves only `FetchAWSCredentials`). `credential-provider` (BX308, info) notes a URI of any other provider, which must be registered in the install (D90). `credential-secret-label` (BX302, info) reminds that a `k8s.boxe.dev` Secret needs both an admin's grant of its namespace (D91) and its label (D11). See [decisions D46-D49](decisions/P2.6.md).

## sandbox

```
boxectl sandbox create    <name> --class <class> [--image <ref>] [--env NAME=VALUE]... [--cpu <q>] [--memory <q>]
                          [--port <n>]... [--entrypoint <cmd>] [-n <namespace>] [--no-wait] [--timeout <duration>] [-- args...]
boxectl sandbox get       <name> [-n <namespace>]
boxectl sandbox list      [-n <namespace>]
boxectl sandbox delete    <name> [-n <namespace>] [--no-wait] [--timeout <duration>]
boxectl sandbox shell     <name> [-n <namespace>] [-c <container>]
boxectl sandbox exec      <name> [-n <namespace>] [-c <container>] [-i] [-t] -- <command> [args...]
boxectl sandbox classes   [-n <namespace>]
```

ADR 0005, P5.5; ADR 0008, P8.1, P8.4. Every command takes `--kubeconfig`, `--context` and `-n`, and acts as you, never impersonating. `create`, `get`, `list` and `classes` take `-o text|json`.

**create** writes a boxe Sandbox (`sandboxes.boxe.samueltorres.github.io`, addressed by explicit group, version and resource) of a SandboxClass, so its creator stamp names you. You need `create` on boxe Sandboxes and the verb `use` on the class in the namespace (D113); you need no rights on SandboxClaims or templates. The class decides the Sandbox's labels, and so its policies, and its security level; no flag sets them. The flags choose only what the class lets a Sandbox choose (D115):

- `--image`: an image other than the class's default, which the class's `image.allowed` must allow (`ImageNotAllowed`).
- `--env NAME=VALUE`, repeatable: a variable to add. A name the class or boxe already sets is refused (`EnvNotAllowed`): env only adds (provisional).
- `--cpu`, `--memory`: a size other than the class's default, at most its max, or its default when it sets no max (`ResourcesNotAllowed`).
- `--port <n>`, repeatable, at most 16: a TCP port the Sandbox declares (Q216). Ingress reaches only declared ports, and only as an IngressPolicy allows; with none, nothing can connect to the Sandbox.
- `-- args...`: replace the image's CMD. `--entrypoint <cmd>` replaces its ENTRYPOINT, as `docker run` does, so an image's own entrypoint (`boxe-guest-init` in the base image) keeps running unless you ask otherwise (provisional). Both are literal: no `$(VAR)` expansion.

Before writing, `create` reads the class and makes the checks `boxe-controller` makes, so a missing class, a class that is not `Accepted` or a choice outside its bounds fails at once with the reason. When it cannot read the class it leaves the decision to `boxe-controller`. `boxe-controller` then renders the class into the Sandbox's backend objects and makes the SandboxClaim. `create` waits until the Sandbox's status says it is bound and its Sandbox Certificate issued, or stops at once with the reason when `boxe-controller` made no claim (condition `Claimed` False, reason as in [the operator guide](operator-guide.md)). The Sandbox starts cold, in a few seconds; class-made Sandboxes have no warm pool yet (provisional, until `SandboxPool`).

```
boxectl sandbox create my-agent --class agent -n agents
boxectl sandbox create my-agent --class agent -n agents --image ghcr.io/acme/opencode:1.4 --env MODEL=sonnet --memory 2Gi --port 8080 -- serve --port 8080
```

**classes** lists the SandboxClasses you may use in the namespace: those for which the API server says you have the verb `use` (a `SelfSubjectAccessReview` per class). For each it prints the level and RuntimeClass, the default image and which others are allowed, the default and maximum size, the disk, the labels its Sandboxes get (the class's, plus `boxe.dev/class: <class>`), the UID and GID at level `NonRoot`, the env names it fixes, its `Accepted` condition, and the Egress and Ingress Policies of the namespace that would select its Sandboxes, with warnings (no Egress Policy, a class not accepted). It says so when you may not create Sandboxes in the namespace at all. When the API server cannot be asked, every class is listed with a warning.

**get** and **list** print the Sandbox's phase, class, creator, SPIFFE ID, labels, the Egress and Ingress Policies that select it with their `Accepted` condition, its ingress hostnames and warnings: for a boxe Sandbox, its status as `boxe-controller` wrote it, shown as not wired when it is for an older generation or its certificate has since expired. `get`, `list`, `delete`, `shell` and `exec` also take the name of a SandboxClaim written directly, and summarize it from the cluster's objects as before, with its template and warm pool in place of a class (D109). `delete` waits until the Sandbox and its claim are gone.

The trust domain and ingress domain come from ConfigMap `boxe-system/boxe-install`. `exec -i` with piped stdin loses output after the first command in a Kata Guest (docs/findings/P5.5.md); use `shell`, or pass the command as arguments. [The getting-started guide](getting-started.md) walks through them.

With kubectl, use `kubectl get box` or the full resource name `kubectl get sandboxes.boxe.samueltorres.github.io`, and `kubectl get boxclass` or `kubectl get sandboxclasses.boxe.samueltorres.github.io` for classes. A bare `sandbox` or `sandboxes` also names agent-sandbox's kind, and kubectl picks one of the two (D106).

## console

`boxectl console` starts a local web UI on your own kubeconfig (ADR 0007): Sandboxes, the SandboxClasses you may use, Egress and Ingress Policies, credentials, and each Sandbox's decision events as they happen.

```
boxectl console [--kubeconfig <file>] [--context <name>] [-n <namespace>]... [--address 127.0.0.1:0] [--no-browser]
```

It prints a link with a one-time key and opens it; the key becomes a cookie for that browser and the link stops being needed. It listens only on loopback, answers only to its own address, and acts only as you: every action is checked with a `SelfSubjectAccessReview` and shown disabled, with the reason, when your permissions refuse it. Without `-n` it shows every namespace if you may list boxe Sandboxes in all of them, else your context's namespace.

What it reads and writes is what `kubectl` and `boxectl sandbox` would: it creates boxe Sandboxes of a class and deletes them, as `boxectl sandbox create` and `delete` do (P8.1, P8.4), lists the classes you may use per namespace as `boxectl sandbox classes` does, and also lists SandboxClaims written directly; it writes `EgressPolicy` and `IngressPolicy` objects. It never writes a SandboxClass, a template or a warm pool: classes are admin-only (D112). Secrets are read as metadata only, never their values; Credentials shows which `boxe-secret://` URIs the policies name, whether each Secret is labelled, and, when you may read it, whether the k8s provider's grant table (`boxe-system/boxe-credprovider-k8s-grants`, D91) grants the policy's namespace the Secret's. Explanations and the editors' checks run `boxectl explain` and `boxectl lint` over the cluster's policies with your draft in place. Activity needs `get` on `pods/log` in `boxe-system`; it starts an hour back and keeps the last 20 000 decisions while the console runs.

To work on the page itself, see `web/console` (`npm run dev` with `VITE_MOCK=1` runs it against sample data); `make console-ui` rebuilds the embedded copy, which must be committed.
