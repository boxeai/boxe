---
title: EgressPolicy
weight: 3
description: Every field of the EgressPolicy API, its limits, and how boxe decides outbound traffic from the policies that select a Sandbox.
---

# EgressPolicy

An `EgressPolicy` says where the Sandboxes it selects may connect, and what the Egress Gateway does to the requests it allows. It is namespaced, written by the Team that owns the namespace, and selects Sandboxes in that namespace only. Rules only allow: anything no rule allows is denied, and a Sandbox that no policy selects has no egress at all, not even DNS. When several policies select one Sandbox, its effective policy is the union of their rules.

API group and version: `boxe.samueltorres.github.io/v1alpha1`. Kind `EgressPolicy`, resource `egresspolicies`, category `boxe`.

## Example

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata:
  name: coding-agent
  namespace: research
spec:
  sandboxSelector:
    matchLabels:
      boxe.dev/class: coding-agent       # set by boxe from the SandboxClass name
  enforcementMode: Enforce               # the default
  rules:
  # A model API, with the real key added by the gateway.
  - https:
      hosts: [api.anthropic.com]
      routes:
      - methods: [POST]
        paths: [/v1/messages, /v1/messages/count_tokens]
      effects:
        replaceHeaders:
        - header: x-api-key
          credentialUri: boxe-secret://k8s.boxe.dev/research/anthropic/api-key
  # Read-only GitHub API for one organisation.
  - https:
      hosts: [api.github.com]
      routes:
      - methods: [GET, HEAD]
        paths: [/repos/acme/*, /repos/acme/*/pulls, /repos/acme/*/contents/*]
        caseInsensitive: true
      effects:
        replaceHeaders:
        - header: Authorization
          prefix: "Bearer "
          credentialUri: boxe-secret://k8s.boxe.dev/research/github-readonly/token
  # Package downloads, no credential.
  - https:
      hosts: [pypi.org, files.pythonhosted.org]
      routes:
      - methods: [GET, HEAD]
  # One S3 bucket, re-signed with an IAM role the Sandbox assumes.
  - https:
      hosts: [research-data.s3.eu-west-1.amazonaws.com]
      effects:
        resignAwsSigV4:
          credentialUri: boxe-secret://aws.boxe.dev/role/arn:aws:iam::123456789012:role/research-sandbox
  # Another Sandbox's port 8080, through the Ingress Gateway.
  - https:
      hosts: [8080-reviewer.research.sandboxes.internal]
      effects:
        sandboxToken:
          audience: boxe-ingress
  # A client that pins its server's certificate.
  - tlsPassthrough:
      hosts: [pinned.example.com]
      ports: [443]
```

Check a policy before you apply it with [`boxectl lint` and `boxectl test`](./boxectl.md). The [egress guide](../guides/egress.md) walks through writing one.

## Fields

Paths below use `[]` for "every item of a list": `spec.rules[].https.hosts` is the `hosts` field of the `https` object of every item of `spec.rules`.

### EgressPolicy

| Field | Type | Required | Description |
|---|---|---|---|
| `spec` | object | yes | What the policy allows and for whom. |
| `status` | object | no | Written by `boxe-controller`. See [Status](#status). |

### spec

| Field | Type | Required / default | Description | Validation |
|---|---|---|---|---|
| `spec.sandboxSelector` | label selector | yes | Selects Sandboxes in the policy's namespace by label. An empty selector (`{}`) selects every Sandbox in the namespace. | Standard Kubernetes label selector. |
| `spec.sandboxSelector.matchLabels` | map of string to string | no | Each key must have exactly this value. | |
| `spec.sandboxSelector.matchExpressions` | list | no | Set-based requirements, ANDed with `matchLabels`. | |
| `spec.sandboxSelector.matchExpressions[].key` | string | yes | Label key. | |
| `spec.sandboxSelector.matchExpressions[].operator` | string | yes | `In`, `NotIn`, `Exists` or `DoesNotExist`. | |
| `spec.sandboxSelector.matchExpressions[].values` | list of string | for `In`, `NotIn` | Values to compare with. | |
| `spec.enforcementMode` | string | `Enforce` | `Enforce` denies what no rule allows. `Audit` forwards requests that no route allows on the policy's hosts and logs them as would-deny. See [Audit mode](#audit-mode). | `Enforce` or `Audit`. |
| `spec.rules` | list of rule | yes | The allow rules. | 1 to 128 items. |

boxe matches the selector against a Sandbox's `boxe.dev/` labels only: `boxe.dev/class` (the SandboxClass name, set by boxe) and the labels the SandboxClass adds. A Sandbox cannot choose these labels, so it cannot choose its policy. A selector on any other key behaves as if the Sandbox did not carry that key.

### spec.rules[]

Each rule sets exactly one of these three fields.

| Field | Type | Description |
|---|---|---|
| `spec.rules[].https` | object | TLS that the gateway terminates and inspects. Each request is decided against routes and may carry effects. Verdict Inspect. |
| `spec.rules[].http` | object | Cleartext HTTP. Each request is decided against routes. Verdict Inspect. |
| `spec.rules[].tlsPassthrough` | object | Opaque TLS, allowed by server name only. No inspection, no routes, no credentials. Verdict Passthrough. |

### https rule

| Field | Type | Required / default | Description | Validation |
|---|---|---|---|---|
| `spec.rules[].https.hosts` | list of [host pattern](#host-patterns) | yes | Hosts the rule allows, as named by the TLS server name and by each inner request's `:authority` or `Host`. | 1 to 64 items, unique. |
| `spec.rules[].https.ports` | list of int | `[443]` | Ports the Guest may dial. | 1 to 16 items, unique, each 1 to 65535. |
| `spec.rules[].https.routes` | list of [route](#routes) | omitted: any request | The requests the rule allows. Omitted or `null`: any method and path. `[]`: no request at all. | At most 32 items. |
| `spec.rules[].https.effects` | [effects](#effects) | no | What the gateway does to the requests this rule allows. | Exactly one effect kind. |

### http rule

| Field | Type | Required / default | Description | Validation |
|---|---|---|---|---|
| `spec.rules[].http.hosts` | list of [host pattern](#host-patterns) | yes | Hosts the rule allows, as named by the request's `Host` header. | 1 to 64 items, unique. |
| `spec.rules[].http.ports` | list of int | `[80]` | Ports the Guest may dial. | 1 to 16 items, unique, each 1 to 65535. |
| `spec.rules[].http.routes` | list of [route](#routes) | omitted: any request | As for `https`. | At most 32 items. |
| `spec.rules[].http.effects` | [effects](#effects) | no | Only `replaceHeaders`, and only with `allowCleartextCredential: true`. | CEL: refused without `allowCleartextCredential: true`; `resignAwsSigV4` and `sandboxToken` refused. |
| `spec.rules[].http.allowCleartextCredential` | bool | `false` | Accepts `effects` on this rule. The gateway then sends the credential to the upstream without TLS, readable by anyone on the path. | |

### tlsPassthrough rule

| Field | Type | Required / default | Description | Validation |
|---|---|---|---|---|
| `spec.rules[].tlsPassthrough.hosts` | list of [host pattern](#host-patterns) | yes | Hosts the rule allows, as named by the TLS server name. | 1 to 64 items, unique. |
| `spec.rules[].tlsPassthrough.ports` | list of int | yes, no default | Ports the Guest may dial. A passthrough rule must say where it applies. | 1 to 16 items, unique, each 1 to 65535. |

### Route fields

A route allows the requests whose method is one of `methods` and whose path matches one of `paths`. The same fields exist under `http` and `https`.

| Field | Type | Required / default | Description | Validation |
|---|---|---|---|---|
| `spec.rules[].https.routes[].methods`<br>`spec.rules[].http.routes[].methods` | list of string | yes | Methods the route allows. Case-sensitive; a request with any other method matches no route. | 1 to 7 items, unique, from `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`. |
| `spec.rules[].https.routes[].paths`<br>`spec.rules[].http.routes[].paths` | list of path template | omitted: any path | Path templates. See [Path templates](#path-templates). | 1 to 32 items when set (`[]` is refused), unique, each at most 1024 bytes and matching the template grammar. |
| `spec.rules[].https.routes[].caseInsensitive`<br>`spec.rules[].http.routes[].caseInsensitive` | bool | `false` | Matches the literal segments of `paths` ASCII case-insensitively, for upstreams such as GitHub whose account and repository names are. | |

### Effect fields

`effects` holds exactly one of `replaceHeaders`, `resignAwsSigV4` and `sandboxToken`. The fields are the same under `https` and `http`; on `http` only `replaceHeaders` is accepted.

| Field | Type | Required | Description | Validation |
|---|---|---|---|---|
| `spec.rules[].https.effects.replaceHeaders`<br>`spec.rules[].http.effects.replaceHeaders` | list | no | Replaces each named header, on requests that carry it, with `prefix` plus a credential. | 1 to 8 items; each header named by one entry only (case-insensitive). |
| `spec.rules[].https.effects.replaceHeaders[].header`<br>`spec.rules[].http.effects.replaceHeaders[].header` | string | yes | The header to replace, matched without regard to case. | 1 to 256 bytes, an HTTP token. Refused: `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authorization`, `TE`, `Trailer`, `Upgrade`, `Expect`, `HTTP2-Settings`, `X-Request-Id`, `X-Amz-Date`, `X-Amz-Security-Token`, `X-Amz-Content-Sha256`, and any name starting `boxe-` or `x-envoy-`. |
| `spec.rules[].https.effects.replaceHeaders[].prefix`<br>`spec.rules[].http.effects.replaceHeaders[].prefix` | string | no | Written before the credential, for example `"Bearer "`. | At most 1024 bytes of printable ASCII and spaces, no leading space. |
| `spec.rules[].https.effects.replaceHeaders[].credentialUri`<br>`spec.rules[].http.effects.replaceHeaders[].credentialUri` | string | one of `credentialUri`, `sandboxJwt` | The credential, as a Credential URI `boxe-secret://<provider>/<path>`. See [Credential URIs](#credential-uris). | At most 4096 bytes; a DNS-name provider and at least two path segments. |
| `spec.rules[].https.effects.replaceHeaders[].sandboxJwt`<br>`spec.rules[].http.effects.replaceHeaders[].sandboxJwt` | object | one of `credentialUri`, `sandboxJwt` | Puts a Sandbox Token naming the calling Sandbox in the header, for an upstream that trusts the boxe issuer. | |
| `spec.rules[].https.effects.replaceHeaders[].sandboxJwt.audiences`<br>`spec.rules[].http.effects.replaceHeaders[].sandboxJwt.audiences` | list of string | yes | The token's `aud`: exactly one value, the one the upstream checks. | Exactly 1 item, 1 to 256 printable ASCII characters without spaces. The install's ingress audience and `sts.amazonaws.com` are refused. |
| `spec.rules[].https.effects.replaceHeaders[].sandboxJwt.expirationSeconds`<br>`spec.rules[].http.effects.replaceHeaders[].sandboxJwt.expirationSeconds` | int | yes, no default | The token's lifetime. The gateway reuses a token until a third of its lifetime is left. | 300 to 3600. |
| `spec.rules[].https.effects.resignAwsSigV4` | object | no | Re-signs the AWS Signature Version 4 requests the rule allows with real credentials for the Sandbox. See [Effects](#effects). | `https` only. |
| `spec.rules[].https.effects.resignAwsSigV4.credentialUri` | string | yes | The AWS credentials: `boxe-secret://aws.boxe.dev/role/<role ARN>` for an IAM role, or `boxe-secret://k8s.boxe.dev/<namespace>/<secret>` for fixed keys in a Secret. | As `credentialUri` above. |
| `spec.rules[].https.effects.resignAwsSigV4.endpoint` | object | no | The credential scope expected at a host that is not an AWS endpoint (an S3-compatible store, a private DNS name). When set, the Guest's scope must equal it exactly and the hostname is not checked against AWS endpoint names. | |
| `spec.rules[].https.effects.resignAwsSigV4.endpoint.region` | string | yes | Region, for example `us-east-1`. | 1 to 64 of `a-z`, `0-9`, `-`. |
| `spec.rules[].https.effects.resignAwsSigV4.endpoint.service` | string | yes | Signing name, for example `s3`. | 1 to 64 of `a-z`, `0-9`, `-`. |
| `spec.rules[].https.effects.sandboxToken` | object | no | Attaches a Sandbox Token naming the calling Sandbox, in header `boxe-sandbox-token`, for another Sandbox's port behind the Ingress Gateway. See [The ingress domain](#the-ingress-domain). | `https` only. |
| `spec.rules[].https.effects.sandboxToken.audience` | string | yes | The token's `aud`. Must equal the install's ingress audience (`boxe-ingress` unless the install changed it); any other value makes the policy Invalid. | 1 to 256 printable ASCII characters without spaces. |
| `spec.rules[].http.effects.resignAwsSigV4`<br>`spec.rules[].http.effects.resignAwsSigV4.credentialUri`<br>`spec.rules[].http.effects.resignAwsSigV4.endpoint`<br>`spec.rules[].http.effects.resignAwsSigV4.endpoint.region`<br>`spec.rules[].http.effects.resignAwsSigV4.endpoint.service`<br>`spec.rules[].http.effects.sandboxToken`<br>`spec.rules[].http.effects.sandboxToken.audience` | | | In the schema because `http` and `https` share one effects type; refused on `http` by a CEL rule. | Refused. |

### Status

| Field | Type | Description |
|---|---|---|
| `status.observedGeneration` | int | The generation the conditions describe. |
| `status.conditions` | list of condition | Holds the `Accepted` condition. |

The `Accepted` condition:

| Status | Reason | Meaning |
|---|---|---|
| `True` | `Accepted` | The policy is valid and conflicts with no other policy for the Sandboxes running now. For an Audit policy the message also names rules that have no effect because an enforcing rule decides instead. |
| `False` | `Invalid` | The policy holds something the gateway cannot compile, such as a field this build of boxe does not know, an `audience` that is not the install's, or a host in the ingress domain outside a `sandboxToken` rule. The message lists every problem. |
| `False` | `Conflict` | For at least one Sandbox it selects, a rule names the same host pattern and port as a rule of another selecting policy with a different verdict or different effects. The message names the rules and the number of Sandboxes. |

A rejected policy (`Invalid` or `Conflict`) allows nothing and keeps denying the hosts it names, in either mode, until it is fixed or deleted. The status reports; it never decides. The Egress Gateway compiles the policies itself and rejects and denies on its own. `Accepted=True` means no conflict among the Sandboxes running now: one that starts later can still cause a rejection.

`kubectl get egresspolicies` shows the columns `Mode`, `Accepted` and `Age`.

## Host patterns

A `hosts` entry is one of:

| Pattern | Matches | Does not match |
|---|---|---|
| `api.example.com` | exactly `api.example.com` | `example.com`, `x.api.example.com` |
| `*.example.com` | any one leftmost label: `api.example.com` | `example.com`, `a.b.example.com` |
| `*` | every name and every IP address, except names in the [ingress domain](#the-ingress-domain) | |

Names are lower-case DNS-1123 subdomains with no trailing dot, at most 253 characters, whose last label is not all digits. IP literals, ports and URLs are refused: a destination the Guest names by IP address is matched by `*` only. Before matching, the gateway lower-cases the server name or host and removes one trailing dot.

## Verdicts

Each destination gets one verdict, from the rules that decide it:

| Verdict | From | What the gateway does |
|---|---|---|
| Inspect | `https`, `http` | For TLS, terminates it with a leaf certificate minted for the server name, then decides each request against routes and applies effects. For cleartext HTTP, decides each request. |
| Passthrough | `tlsPassthrough` | Connects to the server name and copies bytes. No inspection, no credentials. |
| Deny | no rule, or a rejected policy | Closes the connection, or refuses the request with 403. |

`https` and `tlsPassthrough` rules apply to the TLS leg and match the TLS server name. `http` rules apply to the cleartext leg and match the `Host` header. TLS with no server name, and anything that is neither TLS nor HTTP, is denied. The gateway always resolves and dials the policed hostname itself; it never connects to the IP address the Guest dialed.

## Which rule decides

1. **Port first.** Only rules that name the dialed port, on the leg the Guest spoke, apply. An exact rule on another port does not hide a wildcard rule on this one.
2. **Most specific pattern.** Among those, the most specific matching pattern decides: an exact name, then `*.name`, then `*`. A less specific pattern adds nothing where a more specific one matches: a `*.example.com` rule's routes do not apply to `api.example.com` when another rule names `api.example.com` on the same leg and port.
3. **Union.** Every rule, in any selecting policy, that names that same pattern on the same leg and port counts. Their routes add up: a request is allowed when any of their routes matches it.

## Routes

- `routes` omitted (or `null`): any method and path.
- `routes: []`: no request. The host is still inspected, and each request gets 403.
- A route with `paths` omitted: any path for its methods.
- The query string is never matched. Routes cannot tell apart operations that differ only in the query (`?acl` on S3, GraphQL over GET, Git's `info/refs?service=...`).
- Where every rule deciding a host has routes, a path an upstream could read differently from the matcher is denied, never normalised: an encoded `/`, `\`, `.` or `;`, a dot segment, an empty segment other than one trailing slash, or a byte outside RFC 3986 `pchar` such as non-ASCII.
- `TRACE` and `CONNECT` never receive a credential: on a rule with effects they are refused, even where routes are omitted.

### Path templates

| Template | Matches |
|---|---|
| `/` | `/` only |
| `/v1/messages` | that path only |
| `/repos/*` | `/repos/` plus exactly one non-empty segment |
| `/repos/acme/**` | `/repos/acme/` plus one or more segments. `**` is allowed only as the last segment. |
| `/v2/` | `/v2/` only: a template ending in `/` matches that one trailing slash, and `*` and `**` never match the empty segment it leaves. |

A literal segment may contain letters, digits and ``_~!$&'()+,=:@.-``, and `;` after its first character, but never `%` or `*`, and it is not `.` or `..`.

## Conflicts

Every rule that names the same host pattern and port on the same leg, across every policy selecting one Sandbox, must agree:

- On the TLS leg, `https` and `tlsPassthrough` for the same pattern and port conflict.
- Rules must give the same `effects`, or all none. A credential on one rule and none on another conflicts. The order of `replaceHeaders` entries does not matter.

`http` and `tlsPassthrough` on the same pattern never conflict: they apply to different legs. Conflicts are found per Sandbox, in every mode: both policies are rejected for the Sandboxes they both select, and deny their hosts. The usual fix for a team-wide policy that allows a host without a credential and a per-agent policy that adds one: put the credential on the team-wide rule too, or exclude the per-agent Sandboxes from the team-wide `sandboxSelector` with `NotIn`.

## Effects

The credential is the one of the rule that allowed the request, after routes. A denied request never causes a credential fetch. The Guest never sees a real credential: it sends a Placeholder, which is discarded unread. If a credential cannot be fetched the request is refused, never forwarded without it (see [decision events](./decision-events.md) for the reasons and statuses).

- **`replaceHeaders`.** Each entry replaces its header with `prefix` plus the credential, on requests that carry the header. A request without the header gets nothing for it, and no credential is fetched. A request carrying one of the headers more than once is refused. `credentialUri` and `sandboxJwt` entries may be mixed. The gateway does not inspect responses: a route whose response reflects request headers shows the secret to the Guest, so give credential rules routes that do not reflect.
- **`resignAwsSigV4`.** The Guest signs with Placeholder keys; the gateway strips that signature and re-signs as its last step. The region and service come from the credential scope of the Guest's own signature and must belong to the hostname: use regional hostnames such as `bucket.s3.eu-west-1.amazonaws.com` and set `AWS_REGION` in the Guest. The global `s3.amazonaws.com` accepts only `us-east-1`. A host that is not an AWS endpoint needs `endpoint`. Requests the gateway cannot re-sign faithfully (SigV4A, chunk-signed uploads, presigned URLs, a raw `+` in the query) are refused with 400.
- **`sandboxToken`.** See [The ingress domain](#the-ingress-domain).

Effects are mutually exclusive because re-signing covers the headers a replacement writes, and a `sandboxToken` request goes to another Sandbox, which must never receive a secret.

### Credential URIs

`boxe-secret://<provider>/<path>`. The provider is the name of a CredentialProvider ([Credential Providers](./credential-providers.md#credentialprovider)), and that provider decides, by its own policy, whether the calling Sandbox may have the credential. A URI naming no registered provider is refused with 403; until the gateway has listed the CredentialProviders, every credential is refused with 503. The bundled providers:

| URI | Served by | Served when |
|---|---|---|
| `boxe-secret://k8s.boxe.dev/<namespace>/<secret>/<key>` | Kubernetes provider | A [CredentialGrant](./credential-providers.md#credentialgrant) lets the Sandbox's namespace read `<namespace>`, and the Secret carries the label `boxe.dev/credential: "true"`. |
| `boxe-secret://k8s.boxe.dev/<namespace>/<secret>` | Kubernetes provider | As above; for `resignAwsSigV4` only. The Secret holds `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. |
| `boxe-secret://aws.boxe.dev/role/<role ARN>` | AWS provider | The role's trust policy accepts the Sandbox Token's `sub`, the Sandbox's SPIFFE ID. For `resignAwsSigV4` only. |

Being allowed to write an `EgressPolicy` reaches no Secret, not even one in the policy's own namespace. [Credential Providers](./credential-providers.md) has each provider's URI forms, checks and refusals, the AWS IAM setup and the SigV4 details; the [credentials guide](../guides/credentials.md) walks through them.

## Audit mode

`enforcementMode: Audit` relaxes requests, not hosts.

- An Audit policy's hosts get the same verdicts as if it were enforced. A request on them that no route allows is forwarded, without any credential, and logged as would-deny with its reason.
- Hosts no rule names stay denied. Audit never opens a host.
- Enforce policies, and rejected policies of either mode, decide first wherever they name any matching pattern on the leg and port, even a less specific one. Audit rules decide only where none does. A shadowed Audit rule is named in its policy's `Accepted` message.
- A rejected Audit policy denies its hosts like any rejected policy, and an Audit rule that conflicts with an Enforce rule rejects the Enforce policy too.
- Switching an Audit policy to Enforce can change decisions Audit never showed: where an Enforce rule at a less specific pattern decided over an Audit rule, the switched rule, now enforced and more specific, decides instead. `boxectl lint` reports this as an error (BX101).

To discover which hosts a Sandbox needs, an Audit rule with `hosts: ["*"]` and `routes: []` forwards and records every request to any name nothing else decides, on its ports. That is an open door for the Sandboxes it selects. It shows only inspected and cleartext traffic: a client that pins its server's certificate fails against the minted leaf.

## The ingress domain

The install's ingress domain (`sandboxes.internal` unless the install changed it) is reserved for Sandbox-to-Sandbox calls:

- A `sandboxToken` rule is `https`, names the install's ingress audience exactly, and every one of its hosts lies in the ingress domain: an exact hostname such as `8080-reviewer.research.sandboxes.internal` (`<port>-<sandbox>.<namespace>.<domain>`, or `<port>-<name>.direct.<namespace>.<domain>` for an agent-sandbox Sandbox created directly), or a wildcard such as `*.research.sandboxes.internal`. A wildcard covers one label, so it never covers the `direct` form, which a rule must name explicitly.
- Any other rule naming a host in the ingress domain makes its policy Invalid.
- `*` never matches a name in the ingress domain.

So a Guest reaches another Sandbox only through a `sandboxToken` rule. The gateway removes any `boxe-sandbox-token` header the Guest sends, on every request to every destination, attaches one token, and delivers the request to the Ingress Gateway only. It limits how many new ingress hostnames each Sandbox opens. The target's [IngressPolicy](./ingresspolicy.md) still decides whether the calling Sandbox may reach the port.

## Behaviour to know

- Policy changes reach new requests within seconds. If the gateway cannot determine a Sandbox's policy it denies.
- When a change narrows a Sandbox's policy (anything but adding rules that only allow more), boxe resets that Sandbox's open tunnels, so a long-lived connection is not kept under the old policy.
- The DNS relay answers only names some rule covers. Other names get NXDOMAIN; when the policy cannot be determined, every name gets SERVFAIL.
- A field the gateway does not know (a typo, or a field from a newer boxe) is stored by the API server but makes the policy Invalid. `boxectl lint` reports it.
- The install creates the object `boxe-system/boxe-schema-sentinel`. It is not a policy and selects no Sandbox; do not edit or delete it (see the [operations guide](../guides/operations.md)).
- Who may write policies is decided by Kubernetes RBAC on the namespace.

## More examples

Allow a package registry for downloads only:

```yaml
spec:
  sandboxSelector: {}
  rules:
  - https:
      hosts: [registry.npmjs.org]
      routes:
      - methods: [GET, HEAD]
```

Send a Sandbox Token to an upstream that trusts the boxe issuer:

```yaml
  - https:
      hosts: [api.internal.example.com]
      routes:
      - methods: [GET, POST]
        paths: [/v1/reports, /v1/reports/*]
      effects:
        replaceHeaders:
        - header: Authorization
          prefix: "Bearer "
          sandboxJwt:
            audiences: [internal-api]
            expirationSeconds: 900
```

Re-sign requests to an S3-compatible store with fixed keys:

```yaml
  - https:
      hosts: [minio.storage.example.com]
      effects:
        resignAwsSigV4:
          credentialUri: boxe-secret://k8s.boxe.dev/research/minio-keys
          endpoint: {region: us-east-1, service: s3}
```

Discover what an agent calls, in Audit mode:

```yaml
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/class: new-agent}
  enforcementMode: Audit
  rules:
  - https:
      hosts: ["*"]
      routes: []
```

Every file in [`examples/egress-policies/`](../../examples/egress-policies/) is a complete policy with a `.tests.yaml` beside it.
