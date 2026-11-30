# Policy cookbook

Egress Policies for common jobs. Each one is a file under [`examples/policies/`](../examples/policies/) with a `<name>.tests.yaml` next to it, and `make policy-test` runs every test file and lints every policy (`boxectl test`, then `boxectl lint --fail-on warning`), offline, with the gateway's own decision code. `go test ./internal/ctl/` (`TestExamples`) checks the same and fails if an example policy has no test file. Copy a file, change the namespace, the selector and the hosts, and keep its tests passing:

```sh
boxectl test examples/policies/model-api.tests.yaml
boxectl explain -f examples/policies/model-api.yaml -n research -l boxe.dev/profile=model-agent POST https://api.anthropic.com/v1/messages
boxectl lint -f examples/policies/
```

[`docs/boxectl.md`](boxectl.md) describes the test format and every lint check.

## Rules every recipe relies on

- **Default deny.** A Sandbox no policy selects has no egress at all, DNS included. A policy only allows; the effective policy is the union of every policy that selects the Sandbox.
- **Selectors use the class's labels.** Policies select on the Sandbox pod's labels, which come from its SandboxClass: `boxe.dev/class: <class>`, which boxe sets, and the class's own `labels` ([below](#selecting-sandboxes)). A Sandbox cannot add or change them, so the person creating a Sandbox cannot choose its policy. Only platform admins write classes; who may use a class in a namespace is an RBAC grant (D113).
- **`hosts`** is an exact name, `*.name` (exactly one label) or `*`. An `https` rule with no `ports` is port 443; `http` is port 80.
- **`routes`** omitted allows any request; `methods` is required in a route (`GET HEAD POST PUT PATCH DELETE OPTIONS`); `paths` omitted is any path. A path segment is a literal, `*` (one segment) or a final `**` (one or more). Paths an upstream could read differently from the matcher (encoded slashes, dot segments, empty segments, non-ASCII) are denied, never normalised.
- **Routes never see the query string** (D58). Two operations that differ only in the query cannot be told apart.
- **Credentials.** A rule's `effects` are one kind: `replaceHeaders` (each entry a header, an optional `prefix`, and a `credentialUri` or a `sandboxJwt`), `resignAwsSigV4` or `sandboxToken` (D92). A credential is named by URI, `boxe-secret://<provider>/<path>` (D90); the host picks a provider registered in the install, which decides whether the Sandbox may have it. For the bundled Kubernetes provider, `boxe-secret://k8s.boxe.dev/<namespace>/<secret>/<key>`, two things are needed besides the policy: an admin's grant of the Secret's namespace to the Sandbox's (nothing is granted by default, not even the Sandbox's own namespace, D91; [operator guide](operator-guide.md#granting-a-namespace)), and the label `boxe.dev/credential: "true"` on the Secret (D11). The Guest sends a Placeholder in each header; a header the request does not carry is left alone and nothing is fetched for it, and a header sent twice refuses the request (D54). Every rule naming the same host pattern and port must give the same effects, or all none, or every policy involved is rejected (D50, ADR 0004). `TRACE` and `CONNECT` never get a credential. Give credential rules narrow routes: an allowed route whose response reflects request headers shows the secret to the Guest (D59, architecture section 11), which is why lint warns (BX306) on a credential whose routes are omitted or use `**`.
- **Allowed destinations are exfiltration channels.** A Guest that may `POST` somewhere can send data there.

## Selecting Sandboxes

- **One class.** Every pod made from a SandboxClass carries `boxe.dev/class: <class name>`, set by boxe. A policy that selects it covers every Sandbox of that class in the policy's namespace, with no label an admin had to write:

  ```yaml
  spec:
    sandboxSelector:
      matchLabels: {boxe.dev/class: agent}
  ```

  [`examples/classes/agent-egress-policy.yaml`](../examples/classes/agent-egress-policy.yaml) does this for classes `agent` and `docker`, and its tests show each class getting only its own rules.
- **Several classes.** A class's `labels` group classes under one policy. Each key starts with `boxe.dev/`; `boxe.dev/class` and `boxe.dev/sandbox` are boxe's and refused. Classes `agent` and `docker` both set `boxe.dev/profile: coding-agent`, so a policy selecting that label covers both. `matchExpressions` works too, for example `{key: boxe.dev/class, operator: In, values: [agent, docker]}`.
- **Test with the same labels.** In a test file or `boxectl explain -l`, give the labels the pod gets: `boxe.dev/class` and the class's labels (`boxectl sandbox classes` prints them). `labels: {boxe.dev/class: agent, boxe.dev/profile: coding-agent}` is a Sandbox of class `agent`.
- **Nobody else can claim the label.** Admission refuses `boxe.dev/class` on a SandboxTemplate written by anyone but `boxe-controller`, and on an agent-sandbox Sandbox or pod written by anyone but agent-sandbox's controller (D117). A hand-written template (the admin escape hatch, [`examples/sandbox-base`](../examples/sandbox-base/sandbox-template.yaml)) selects policies with its own `boxe.dev/` labels, as before.
- **One Sandbox.** The per-Sandbox label `boxe.dev/sandbox: <name>` (D102) is planned in P8.2 and not built yet.

## A model API

[`model-api.yaml`](../examples/policies/model-api.yaml): `POST /v1/messages` and `/v1/messages/count_tokens` on `api.anthropic.com`, with `x-api-key` replaced by key `api-key` of Secret `research/anthropic`. This is the policy [the getting-started guide](getting-started.md) uses.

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
```

The tests show the key injected on the two routes, and `GET /v1/models`, `/v1/messages/batches`, `TRACE`, dot-segment and double-slash paths, cleartext and port 8443 all denied. For a provider that takes a bearer token, use `header: Authorization` with `prefix: "Bearer "`. On a cluster, research's Sandboxes also need the grant of namespace `research`. To allow more of the API (batches, files), add its routes; each one is a path the key is sent on.

## GitHub read-only

[`github-readonly.yaml`](../examples/policies/github-readonly.yaml): `GET` and `HEAD` on the `acme` organisation's repositories, pull requests, issues, commits and top-level contents on `api.github.com`, with `Authorization: Bearer <token>` from `boxe-secret://k8s.boxe.dev/research/github-readonly/token`. `caseInsensitive: true`, because GitHub's owner and repository names are.

The paths are listed one depth at a time (`/repos/acme/*/contents/*` reaches top-level files only) rather than with `/repos/acme/**`, which would send the token on every path below and draws BX306. The tests show writes (`POST`, `PATCH`, `DELETE`), another organisation, `/user`, a deeper contents path and an encoded-slash trick all denied. Use a fine-grained token that can only read as well: the policy limits what the Guest can ask, the token limits what GitHub would do.

## Git over smart HTTP, read-only

[`git-readonly.yaml`](../examples/policies/git-readonly.yaml): `git clone` and `git fetch` of `acme` repositories on `github.com`; `git push` is denied.

```yaml
      routes:
      - methods: [GET]
        paths: [/acme/*/info/refs]
      - methods: [POST]
        paths: [/acme/*/git-upload-pack]
```

- A clone is `GET /<repo>/info/refs?service=git-upload-pack` and then `POST /<repo>/git-upload-pack`; a push ends in `POST /<repo>/git-receive-pack`, which no route allows. `*` matches `widget` and `widget.git` alike.
- Because the query is not matched (D58), the same route also allows `GET /<repo>/info/refs?service=git-receive-pack`, with the token. That is a read of ref names and object IDs, which may be more than a clone lists (`receive.hideRefs` differs from `uploadpack.hideRefs`, and the advertisement carries `.have` lines). The push itself is still denied at its POST; the phase 2 gate shows it from a Guest with the real git client (P2.G).
- GitHub's Git endpoint takes HTTP Basic with user `x-access-token` and the token as password, so the Secret holds `base64("x-access-token:<token>")` and the rule's prefix is `"Basic "`. The Guest must send an `Authorization` header for it to be replaced, for example `git config --global http.https://github.com/.extraHeader "Authorization: Basic placeholder"`.

## Package registries

[`package-registries.yaml`](../examples/policies/package-registries.yaml): `GET` and `HEAD`, any path, no credential, on PyPI (`pypi.org`, `files.pythonhosted.org`), npm (`registry.npmjs.org`) and the Go module proxy and checksum database (`proxy.golang.org`, `sum.golang.org`). Publishing (`upload.pypi.org`, `PUT` to npm) is denied.

- Each ecosystem uses more than one host, and some tools do more than download: `npm audit` POSTs to `/-/npm/v1/security/advisories/bulk` (denied here; add a route for it), and `go get` of a module the proxy does not serve falls back to the module's own host (set `GOPROXY=https://proxy.golang.org`).
- Hosts that are not named stay denied, mirrors included. To find what a build needs, run it under an Audit policy first: [`npm-audit.yaml`](../examples/policies/npm-audit.yaml) forwards and records requests its routes would deny, and its tests include the decisions after switching to Enforce (`asEnforce`). Audit relaxes routes, never hosts. An Audit rule with `hosts: ["*"]` and `routes: []` records every request to any name no other rule decides; that is an open door for the Sandboxes it selects while it is applied.
- Package managers that pin certificates fail against the gateway's minted leaf; a `tlsPassthrough` rule lets such a host through uninspected, without credentials (see [`coding-agent.yaml`](../examples/policies/coding-agent.yaml)).

## One S3 bucket

[`s3-single-bucket.yaml`](../examples/policies/s3-single-bucket.yaml): bucket `research-data` in `eu-west-1`, virtual-hosted (`research-data.s3.eu-west-1.amazonaws.com`) and path-style (`s3.eu-west-1.amazonaws.com/research-data/...`), re-signed as role `research-sandbox`.

```yaml
  - https:
      hosts: [research-data.s3.eu-west-1.amazonaws.com]
      routes:
      - methods: [GET, HEAD, PUT, POST, DELETE]
      effects:
        resignAwsSigV4: {credentialUri: "boxe-secret://aws.boxe.dev/role/arn:aws:iam::123456789012:role/research-sandbox"}
```

- The Guest's SDK signs with Placeholder keys from its environment: a class's `env` sets `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_REGION` to Placeholders (as the hand-written `examples/sandbox-base/sandbox-template.yaml` does). The gateway strips that signature and re-signs with credentials `boxe-credprovider-aws` gets by `AssumeRoleWithWebIdentity` with the Sandbox's own Sandbox Token. The Guest never talks to STS.
- Three things decide access: the role's trust policy (the boxe issuer as OIDC provider, audience `sts.amazonaws.com`, a `sub` condition such as `spiffe://<trust-domain>/ns/research/sandbox/*`); the role's permissions; and these rules. Routes cannot tell S3 subresources apart (`?acl`, `?delete` and `?policy` differ only in the query, D58), so "read objects but not change the ACL" belongs in the role's permissions.
- Use the regional hostname and set `AWS_REGION` to its region: the gateway checks the signature's region and service against the hostname, and the global endpoint `s3.amazonaws.com` accepts only `us-east-1` (D10). Presigned URLs made in the Guest, SigV4A and chunk-signed uploads are refused (`sigv4_invalid`).
- The role is named by URI, `boxe-secret://aws.boxe.dev/role/<role ARN>` (D93): the aws provider serves it, with no grant table and no label; the role's trust policy decides.
- For an S3-compatible store without STS, `resignAwsSigV4: {credentialUri: "boxe-secret://k8s.boxe.dev/<namespace>/<secret>", endpoint: {region: ..., service: s3}}` re-signs with fixed keys from a labelled Secret with keys `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, in a namespace granted to the Sandbox's, served by the k8s provider ([`examples/sandbox-base/aws-egress-policy.yaml`](../examples/sandbox-base/aws-egress-policy.yaml)).
- AWS itself can verify Sandbox Tokens only once the issuer is published at a public HTTPS URL (phase 6); locally this path is tested against the in-cluster simulator.

## An organisation-wide shared key

One key for many Teams, kept in a namespace of its own, `shared-keys`, that only its owners can write. Each Team's rule names it by URI; an admin grants each Team that may use it (D91):

```yaml
  - https:
      hosts: [api.openai.com]
      routes:
      - methods: [POST]
        paths: [/v1/chat/completions, /v1/responses]
      effects:
        replaceHeaders:
        - header: Authorization
          prefix: "Bearer "
          credentialUri: boxe-secret://k8s.boxe.dev/shared-keys/openai/api-key
```

```sh
kubectl -n shared-keys create secret generic openai --from-literal=api-key="$OPENAI_API_KEY"
kubectl -n shared-keys label secret openai boxe.dev/credential=true
# An admin: Team research may read shared-keys (and only that; add research itself if it has keys of its own).
kubectl -n boxe-system patch configmap boxe-credprovider-k8s-grants --type merge -p '{"data":{"research":"[shared-keys]"}}'
```

- A Team without the grant gets `403 credential_refused` (`NAMESPACE_NOT_GRANTED`) before any Secret is read; removing the grant takes effect on the next request, without a restart. The label still applies: an unlabelled Secret in `shared-keys` is refused (`SECRET_NOT_ENABLED`).
- A grant is per namespace, not per Secret: every labelled Secret in `shared-keys` becomes usable by research's policies. Keep only shared keys there.
- `TestCredentialURIs` shows the grant, its live revocation and the label from a Guest.

## A Sandbox Token for an upstream that trusts the boxe issuer

An upstream of your own can authenticate the calling Sandbox instead of a shared key: a `sandboxJwt` entry puts a Sandbox Token in the header, minted by boxe-identity for the calling Sandbox (D94):

```yaml
  - https:
      hosts: [tools.example.com]
      routes:
      - methods: [POST]
        paths: [/v1/run]
      effects:
        replaceHeaders:
        - header: Authorization
          prefix: "Bearer "
          sandboxJwt: {audiences: ["https://tools.example.com"], expirationSeconds: 900}
```

- The upstream verifies the token as any OIDC relying party: the issuer's discovery document and JWKS, `RS256`, `iss`, `aud` equal to its own audience, `nbf`/`exp`; `sub` is the Sandbox's SPIFFE ID ([sandbox token](contracts/sandbox-token.md#verifying)).
- `audiences` lists exactly one value; `expirationSeconds` is 300 to 3600 with no default. The gateway reuses a token until a third of its lifetime is left. The install's ingress audience and `sts.amazonaws.com` are refused: a token for either would let the upstream act as the Sandbox towards another Sandbox or towards AWS.
- A `sandboxJwt` entry and a `credentialUri` entry can sit in one `replaceHeaders`, each replacing its own header. The Guest never sees the token, and `TRACE` and `CONNECT` never get it.

## Sandbox to Sandbox

Two halves, both needed. The caller's Egress Policy, [`sandbox-to-sandbox.yaml`](../examples/policies/sandbox-to-sandbox.yaml), lets Sandboxes labelled `boxe.dev/profile: reviewer-client` call `POST /v1/review` and `GET /healthz` on any claimed Sandbox in `research`, and has the Egress Gateway attach a Sandbox Token naming the caller:

```yaml
  - https:
      hosts: ["*.research.sandboxes.internal"]
      routes:
      - methods: [POST]
        paths: [/v1/review]
      - methods: [GET]
        paths: [/healthz]
      effects:
        sandboxToken: {audience: boxe-ingress}
```

The target's IngressPolicy, [`sandbox-to-sandbox-ingress.yaml`](../examples/policies/sandbox-to-sandbox-ingress.yaml), admits those callers, and the target's creator, on port 8080:

```yaml
  rules:
  - ports: [8080]
    from:
    - sandboxes: {matchLabels: {boxe.dev/profile: reviewer-client}}
    - creator: {}
```

- The caller uses the target's ingress hostname, `https://8080-<claim>.research.<ingress-domain>/v1/review`, on port 443. The Egress Gateway strips any token the Guest sent, mints one, and sends the request to boxe-ingress, which checks the target's IngressPolicy; boxe-node delivers it. There is no direct path between Sandboxes.
- `*.research.sandboxes.internal` covers one label, so it reaches every claimed Sandbox's ports in the namespace but never a Direct Sandbox (`<port>-<name>.direct.research.<ingress-domain>`, D39), which needs its own pattern. The audience must be the install's `ingressAudience`, and a hostname in the ingress domain is reachable only through a `sandboxToken` rule: `*` never matches one.
- The target's SandboxClass must declare the port in `ports` (D26; a hand-written template, as a TCP `containerPort`), and the Guests' DNS must resolve the ingress domain ([install guide](install.md#dns-for-the-ingress-domain)).
- A Guest may open at most 16 new ingress hostnames at once, then 1 every 10 seconds, per egress replica (`429 ingress_rate_limited`, D67).
- Refusals at boxe-ingress are all `403 not_allowed` on the wire, so a caller learns nothing about Sandboxes it may not reach; the decision event has the precise reason (D66).
- `boxectl` checks EgressPolicies only. The tests cover the caller's half; check an IngressPolicy with `kubectl apply --dry-run=server -f <file>` and, once applied, its `Accepted` condition (`kubectl -n research get ingresspolicy`, or `boxectl sandbox get` on a target). [`a2a-caller.yaml`](../examples/policies/a2a-caller.yaml) is the same pattern for A2A (agent card and JSON-RPC, with streamed responses).

## More examples

- [`coding-agent.yaml`](../examples/policies/coding-agent.yaml): a model API, read-only GitHub, PyPI and a pinned host passed through, in one policy.
- [`npm-audit.yaml`](../examples/policies/npm-audit.yaml): routes tried out in Audit before enforcing them.
- [`a2a-caller.yaml`](../examples/policies/a2a-caller.yaml): A2A between a Team's agents.
- [`examples/sandbox-base/aws-egress-policy.yaml`](../examples/sandbox-base/aws-egress-policy.yaml): AWS roles and static keys for the sample hand-written template.

The shared-key and `sandboxJwt` recipes above have no example file of their own; `test/e2e/curi` exercises both.
