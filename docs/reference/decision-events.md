---
title: Decision events
weight: 9
description: The JSON record boxe writes for every allow and deny, where to read it, every field, stage and reason, the HTTP status each reason gives, the event budget and the metrics.
---

# Decision events

Every enforcement decision boxe makes, allow or deny, is written as one JSON line with `"msg":"boxe.decision"` on the stdout of the component that made it. To find out why a request was refused, find its event and read `reason`.

A decision event never holds a header value, a query string, a body, a credential, a token or a key. Credentials appear only as their credential URI.

## Where to read them

| `component` | Where | Stages |
|---|---|---|
| `egress-gateway` | container `extproc` of every `boxe-egress` pod; `extproc_unavailable`, and some `body_too_large` and `ingress_unavailable` events, from container `envoy` | `connect`, `connection`, `request` |
| `dns-relay` | every `boxe-node` pod | `dns` |
| `ingress-delivery` | every `boxe-node` pod | `delivery` |
| `ingress-gateway` | container `extproc` of every `boxe-ingress` pod; `extproc_unavailable` from container `envoy` | `ingress` |

Each decision is written once, by the replica that made it. `kubectl logs deploy/boxe-egress` reads a single pod and misses the others, so read every replica. For example, every request a Sandbox was denied in the last hour:

```sh
for p in $(kubectl --context <ctx> -n boxe-system get pods -l app.kubernetes.io/name=boxe-egress -o name); do
  kubectl --context <ctx> -n boxe-system logs "$p" -c extproc --since=1h
done | grep '"boxe.decision"' | grep '"spiffe_id":"spiffe://boxe.local/ns/research/sandbox/agent-1"' | grep '"decision":"deny"'
```

A denied Guest or Caller also gets the reason in the response header `boxe-deny-reason`, except where noted [below](#ingress-gateway-ingress). Ship the logs to your log pipeline to keep them; boxe does not store them.

## Examples

Each event is one line; these are wrapped for reading.

An allowed request, with a credential injected:

```json
{"time":"2026-11-28T10:15:02.118Z","level":"INFO","msg":"boxe.decision","schema":1,
 "component":"egress-gateway","instance":"boxe-egress-7c9d5b6f4-x2k4p",
 "stage":"request","decision":"allow","reason":"rule_matched","mode":"Enforce",
 "sandbox":{"spiffe_id":"spiffe://boxe.local/ns/research/sandbox/agent-1","namespace":"research","name":"agent-1",
            "sandbox_name":"agent-1","sandbox_uid":"7307c1a2-5d0e-4b8e-9a51-0c8f2f6d1e01",
            "pod_uid":"7d32a9b4-1f6c-4e2a-8b3d-2a6c9e0f4b12","claim_uid":"c1a1e5f0-3b7d-4c2e-9f8a-5d6b7c8d9e03"},
 "verdict":"Inspect","policy":{"namespace":"research","name":"model-api"},
 "rule":{"index":0,"type":"https","host":"api.anthropic.com"},
 "tunnel_id":"5b8f3c1e-2a4d-4f6b-9c0e-1d2f3a4b5c6d","request_id":"e1f2a3b4-c5d6-4e7f-8a9b-0c1d2e3f4a5b",
 "destination":{"authority":"160.79.104.10:443","host":"api.anthropic.com","port":443,"sni":"api.anthropic.com","transport":"tls"},
 "request":{"method":"POST","path":"/v1/messages","query_present":false},
 "credential":{"type":"replaceHeaders","headers":{"x-api-key":{"credential_uri":"boxe-secret://k8s.boxe.dev/research/model-api/key",
               "provider":"k8s.boxe.dev","injected":true}},"injected":true}}
```

A denied request: the host is allowed, but no route matches the method and path. The Guest got `403` with `boxe-deny-reason: route_not_matched`.

```json
{"time":"2026-11-28T10:16:40.502Z","level":"INFO","msg":"boxe.decision","schema":1,
 "component":"egress-gateway","instance":"boxe-egress-7c9d5b6f4-x2k4p",
 "stage":"request","decision":"deny","reason":"route_not_matched","mode":"Enforce",
 "sandbox":{"spiffe_id":"spiffe://boxe.local/ns/research/sandbox/agent-1","namespace":"research","name":"agent-1",
            "sandbox_name":"agent-1","sandbox_uid":"7307c1a2-5d0e-4b8e-9a51-0c8f2f6d1e01",
            "pod_uid":"7d32a9b4-1f6c-4e2a-8b3d-2a6c9e0f4b12","claim_uid":"c1a1e5f0-3b7d-4c2e-9f8a-5d6b7c8d9e03"},
 "verdict":"Inspect","policy":{"namespace":"research","name":"github-readonly"},
 "rule":{"index":0,"type":"https","host":"api.github.com"},
 "tunnel_id":"9a0b1c2d-3e4f-4a5b-8c6d-7e8f9a0b1c2d","request_id":"0f1e2d3c-4b5a-4968-8776-5a4b3c2d1e0f",
 "destination":{"authority":"140.82.121.6:443","host":"api.github.com","port":443,"sni":"api.github.com","transport":"tls"},
 "request":{"method":"DELETE","path":"/repos/acme/app","query_present":false}}
```

A DNS query for a name no rule covers (answered `NXDOMAIN`):

```json
{"time":"2026-11-28T10:16:41.007Z","level":"INFO","msg":"boxe.decision","schema":1,
 "component":"dns-relay","instance":"boxe-node-dddps",
 "stage":"dns","decision":"deny","reason":"name_not_covered","mode":"Enforce",
 "sandbox":{"spiffe_id":"spiffe://boxe.local/ns/research/sandbox/agent-1","namespace":"research","name":"agent-1",
            "sandbox_name":"agent-1","sandbox_uid":"7307c1a2-5d0e-4b8e-9a51-0c8f2f6d1e01",
            "pod_uid":"7d32a9b4-1f6c-4e2a-8b3d-2a6c9e0f4b12","claim_uid":"c1a1e5f0-3b7d-4c2e-9f8a-5d6b7c8d9e03"},
 "node":"boxe-worker","destination":{"host":"pastebin.com"},
 "dns":{"qname":"pastebin.com","qtype":"A","qclass":"IN","transport":"udp","rcode":"NXDOMAIN"}}
```

A Person's request delivered to a Sandbox's port through the Ingress Gateway:

```json
{"time":"2026-11-28T10:20:13.311Z","level":"INFO","msg":"boxe.decision","schema":1,
 "component":"ingress-gateway","instance":"boxe-ingress-5f7c8d9b6-q8w2n",
 "stage":"ingress","decision":"allow","reason":"rule_matched","mode":"Enforce",
 "caller":{"kind":"person","issuer":"https://idp.example.com","subject":"248289761001","username":"oidc:alice@example.com"},
 "sandbox":{"spiffe_id":"spiffe://boxe.local/ns/research/sandbox/agent-1","namespace":"research","name":"agent-1",
            "sandbox_name":"agent-1","sandbox_uid":"7307c1a2-5d0e-4b8e-9a51-0c8f2f6d1e01",
            "pod_uid":"7d32a9b4-1f6c-4e2a-8b3d-2a6c9e0f4b12","claim_uid":"c1a1e5f0-3b7d-4c2e-9f8a-5d6b7c8d9e03"},
 "policy":{"namespace":"research","name":"people-and-services"},"rule":{"index":0,"from_index":0,"kind":"creator"},
 "node":"boxe-worker","request_id":"3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f",
 "delivery_id":"d-8f3a2b1c0d9e8f7a","delivery_status":200,
 "destination":{"host":"8080-agent-1.research.sandboxes.internal","sni":"8080-agent-1.research.sandboxes.internal","port":8080},
 "request":{"method":"GET","path":"/","query_present":false}}
```

## Format

- One JSON object per line, UTF-8. Other log lines share the stream; decision events are those with `"msg":"boxe.decision"`.
- Keys are `snake_case`. Absent fields are omitted, never `null` or `""`. Field order carries no meaning.
- `schema` is `1`. A consumer should ignore fields it does not know and refuse a `schema` it does not know.
- Guest- and Caller-controlled strings (`destination.host`, `request.path`, `dns.qname`, `peer.uri_san`) are logged because they are the point of the record. They are hostile input: invalid UTF-8 is replaced with U+FFFD, names are cut at 253 bytes and paths at 2048. Do not interpret them. A Guest can still put data of its choosing in a path; an allowed destination is always a possible exfiltration channel.

## Stages

One decision, one event. A Guest's HTTPS request produces three kinds of event, joined on `tunnel_id`: one `connect` for the tunnel, one `connection` for the TLS connection in it, and one `request` per HTTP request on that connection.

| Stage | Component | One event per |
|---|---|---|
| `connect` | `egress-gateway` | Guest TCP connection: the Tunnel's CONNECT to the Egress Gateway, accepted or refused. A refusal resets the Guest's connection; the Guest never sees an HTTP status. |
| `connection` | `egress-gateway` | TLS connection inside a tunnel, by the path Envoy chose: inspected, passed through, or closed. Its `time` is the connection's start, but it is written when Envoy logs the connection (an inspected one at its close), so it can follow its own requests' events. Cleartext HTTP has no `connection` event; its requests do. |
| `request` | `egress-gateway` | HTTP request on an inspected TLS or cleartext connection, including WebSocket upgrades. |
| `dns` | `dns-relay` | DNS query a Sandbox sends to its relay. |
| `ingress` | `ingress-gateway` | HTTP request a Caller sends to the Ingress Gateway. An allow is written once the node answers the delivery, so it carries `delivery_id`. |
| `delivery` | `ingress-delivery` | Delivery stream from the Ingress Gateway to a Sandbox's port on this node. Its own decision, separate from the gateway's: joined to the `ingress` event on `delivery_id`. |

Not decisions, and so without an event: TLS handshake failures (they show only in metrics), and requests Envoy's HTTP codec rejects before any filter runs (a malformed path or framing: refused with a 400, a reset or a close, and never forwarded).

Retries are new decisions with new events. The gateways never retry for the Guest or Caller.

## Fields

### Always present

| Field | Type | Value |
|---|---|---|
| `time` | string | RFC 3339 UTC with milliseconds: when the decision was made |
| `level` | string | `INFO` |
| `msg` | string | `boxe.decision` |
| `schema` | integer | `1` |
| `component` | string | `egress-gateway`, `dns-relay`, `ingress-delivery` or `ingress-gateway` |
| `instance` | string | The pod that wrote the event |
| `stage` | string | `connect`, `connection`, `request`, `dns`, `delivery` or `ingress` |
| `decision` | string | `allow` or `deny`: what actually happened |
| `reason` | string | One of the [reasons](#reasons) |
| `mode` | string | `Audit` when the deciding rule belongs to an accepted `EgressPolicy` in `Audit` mode; `Enforce` otherwise, including on every deny. Always `Enforce` for `ingress` and `delivery`. |
| `would_deny` | boolean | Only on a `request` event with `mode: Audit`, and only `true`: Enforce would have denied the request. `decision` is then `allow`, `reason` is the deny reason (`route_not_matched` or `path_not_canonical`), and no credential was applied. |

### The Sandbox

| Field | Type | Present | Value |
|---|---|---|---|
| `sandbox.spiffe_id` | string | Once the Sandbox is authenticated (egress, DNS, delivery) or the target resolved (ingress). Absent on `connect` and `delivery` refusals before that point, and on events written by Envoy. | The Sandbox's SPIFFE ID. For `ingress` and `delivery`, the target Sandbox. |
| `sandbox.namespace` | string | with `sandbox` | Its namespace (the Team) |
| `sandbox.name` | string | with `sandbox` | Its identity name |
| `sandbox.sandbox_name`, `sandbox.sandbox_uid` | string | with `sandbox` | The agent-sandbox Sandbox object's name and UID |
| `sandbox.pod_uid` | string | with `sandbox` | The pod's UID |
| `sandbox.claim_uid` | string | with `sandbox`, when claimed | The claim's UID |
| `peer.uri_san`, `peer.cert_sha256` | string | `connect` refusals before authentication; `ingress` refusals `certificate_invalid` | The refused certificate's URI SAN and the hex SHA-256 of its DER. **Unverified**: a refused certificate is never reported as `sandbox`. |
| `peer.spiffe_id` | string | `delivery` | The verified identity of the delivery client (the Ingress Gateway) |
| `target.namespace`, `target.sandbox_name`, `target.sandbox_uid`, `target.pod_uid` | string | `delivery` refusals before the target is verified, each when well-formed | The target as the gateway named it. **Unverified.** |
| `node` | string | `dns`, `delivery`, `ingress` allows | The relay's node, the delivering node, or the node the request was delivered to |

### The rule

| Field | Type | Present | Value |
|---|---|---|---|
| `verdict` | string | `connection`, `request` | The host verdict: `Inspect`, `Passthrough` or `Deny` (no rule covers the host). Cleartext HTTP allowed by an `http` rule is `Inspect`. |
| `policy.namespace`, `policy.name` | string | when a policy rule decided | The `EgressPolicy` (or, for `ingress`, the `IngressPolicy`) holding the rule |
| `policy.rejected` | boolean | only `true` | The host is covered only by rejected (conflicting) policies |
| `rule.index` | integer | with `policy` | Zero-based index in the policy's `spec.rules` |
| `rule.type`, `rule.host` | string | with `policy`, egress and DNS | The rule type (`https`, `http`, `tlsPassthrough`) and the `hosts` entry that matched, as written (`*.github.com`) |
| `rule.from_index`, `rule.kind` | integer, string | with `policy`, `ingress` | The matching `from` entry's index and kind: `spiffeIDs`, `sandboxes`, `creator`, `groups` or `emails` |

On `route_not_matched` and `path_not_canonical` the rule named is the first rule (policy order, then rule order) that covers the host. See [EgressPolicy](./egresspolicy.md) and [IngressPolicy](./ingresspolicy.md).

### Identifiers

| Field | Type | Present | Value |
|---|---|---|---|
| `tunnel_id` | string | `connect`, `connection`, `request` | The gateway's ID of the tunnel, shared by every event inside it. Never taken from the Guest. |
| `request_id` | string | `request`, `ingress` | The gateway's ID of the request. Never the Guest's or Caller's own `x-request-id`, which is dropped. At the Ingress Gateway, returned to the Caller as `x-request-id`. |
| `delivery_id` | string | `delivery`; `ingress` allows the node answered | The node's ID of the delivery stream, `d-` and 16 hex digits |
| `delivery_status` | integer | `ingress` allows the node answered | The node's status: `200` delivered; anything else means the node refused, and its `delivery` event says why |

### Destination and request

| Field | Type | Present | Value |
|---|---|---|---|
| `destination.authority` | string | `connect`, `connection`, `request`, `delivery` | The IP and port the Guest dialled; for `delivery`, `<pod UID>:<port>` |
| `destination.host` | string | `connection`, `request`, `dns`, `ingress` | The name decided on, lower case, no trailing dot: the TLS server name, the HTTP `Host` without port, the DNS query name, or the ingress hostname |
| `destination.port` | integer | `connect`, `connection`, `request`, `delivery`, `ingress` (once the hostname parsed) | The dialled port; for `delivery` and `ingress`, the Sandbox's port |
| `destination.sni` | string | TLS connections and requests, `ingress` | The server name from the ClientHello |
| `destination.transport` | string | `connection`, `request` | `tls` or `cleartext` |
| `request.method` | string | `request`, `ingress` | HTTP method |
| `request.path` | string | `request`, `ingress` | The path as received, **without query string or fragment**, not normalised |
| `request.path_truncated` | boolean | when cut, only `true` | The path was cut to 2048 bytes |
| `request.query_present` | boolean | `request`, `ingress` | Whether the request had a query string |
| `request.upgrade` | string | upgrade requests | The `Upgrade` token, lower case (`websocket`) |
| `dns.qname` | string | `dns` | Same as `destination.host` |
| `dns.qtype` | string | `dns` | `A`, `AAAA`, `HTTPS`, ... or `TYPE<n>` |
| `dns.qclass` | string | `dns` | `IN` or `CLASS<n>` |
| `dns.transport` | string | `dns` | `udp` or `tcp` |
| `dns.rcode` | string | `dns`, when an answer was sent | The rcode the Guest got: `NOERROR`, `NXDOMAIN`, `REFUSED`, `SERVFAIL`, `FORMERR`, or an upstream's other rcode |

### The Caller (`ingress` only)

| Field | Type | Present | Value |
|---|---|---|---|
| `caller.kind` | string | once the Caller is authenticated | `service`, `sandbox` or `person` |
| `caller.spiffe_id` | string | `service`, `sandbox` | The service's component SPIFFE ID, or the calling Sandbox's (the Sandbox Token's `sub`) |
| `caller.namespace`, `caller.sandbox_name`, `caller.sandbox_uid`, `caller.pod_uid` | string | `sandbox` | The live calling Sandbox |
| `caller.issuer`, `caller.subject` | string | `person` | The Person's OIDC `iss` and `sub` |
| `caller.username` | string | `person`, when derived | The Kubernetes username, derived as the API server would |

### Credentials

Present on a `request` event when the policy allowed the request and the allowing rule has `effects`. Absent on every request the policy denies. See [Credentials](../guides/credentials.md).

| Field | Type | Value |
|---|---|---|
| `credential.type` | string | `replaceHeaders`, `resignAwsSigV4` or `sandboxToken` |
| `credential.injected` | boolean | Whether any credential was applied. `false` when the request carried none of the effect's headers (nothing to replace, no provider call), and on every refusal. |
| `credential.headers.<header>` | object | `replaceHeaders` only: one entry per header of the effect, keyed by the lower-case header name |
| `credential.headers.<header>.credential_uri`, `.provider` | string | The entry's credential URI as written, and its host |
| `credential.headers.<header>.audience`, `.expiration_seconds` | string, number | A `sandboxJwt` entry's audience and lifetime. Never the token. |
| `credential.headers.<header>.injected` | boolean | Whether this header was replaced |
| `credential.headers.<header>.cached` | boolean | `sandboxJwt` only, only `true`: the token came from the gateway's cache |
| `credential.credential_uri`, `credential.provider` | string | `resignAwsSigV4` only: the effect's URI and its host |
| `credential.body` | string | `resignAwsSigV4` only: `stream` (signed from a payload hash header, body not read) or `buffer` (signed over the buffered body) |
| `credential.header`, `credential.audience` | string | `sandboxToken` only: `boxe-sandbox-token`, and the token's audience. Never the token. |
| `credential.cached` | boolean | only `true`: the AWS credentials or the Sandbox Token came from the gateway's cache |
| `credential.failure` | string | Only when the gateway itself refused a `resignAwsSigV4` or `sandboxToken` effect: why. See [Credential failures](#credential-failures). |

## Reasons

A closed set. The status is what the Guest or Caller gets, with `boxe-deny-reason: <reason>`, unless the row says otherwise.

### Egress Gateway: `connect`

The status answers the Tunnel's CONNECT. The Guest sees its TCP connection reset, not the status.

| Reason | Decision | Status | Meaning |
|---|---|---|---|
| `connect_accepted` | allow | — | The tunnel is open. Its inner connection is decided next. |
| `connect_malformed` | deny | 400 | Not a well-formed CONNECT |
| `certificate_invalid` | deny | 403 | The Tunnel's certificate is not a valid Sandbox Certificate |
| `identity_state_unknown` | deny | 503 | The gateway cannot read the live Sandbox and pod state, or cannot prove its view of the API fresh |
| `sandbox_not_found` | deny | 403 | The certificate's Sandbox does not exist, or the pod is not that Sandbox's |
| `sandbox_uid_mismatch` | deny | 403 | The Sandbox was re-created under the same name |
| `pod_not_found` | deny | 403 | The certificate's pod does not exist |
| `pod_uid_mismatch` | deny | 403 | The pod was replaced |
| `pod_not_active` | deny | 403 | The pod is being deleted |
| `sandbox_not_claimed` | deny | 403 | A warm-pool Sandbox no claim has adopted: no identity yet |
| `binding_ambiguous` | deny | 403 | The pod's binding to a Sandbox is ambiguous |
| `claim_mismatch` | deny | 403 | The certificate's claim is not the Sandbox's current one |
| `policy_unknown` | deny | 503 | The gateway cannot determine the effective policy (for example while the CRD skew guard distrusts the policies, or while it cannot prove its view of the API fresh) |
| `no_egress_policy` | deny | 403 | No `EgressPolicy` selects the Sandbox |
| `extproc_unavailable` | deny | 503 | Envoy could not reach the decision service, or it timed out. Written by Envoy, without `sandbox`. |

### Egress Gateway: `connection`

A denied connection is closed; there is no HTTP status.

| Reason | Decision | Meaning |
|---|---|---|
| `rule_matched` | allow | A rule covers the host and port. `verdict` is `Inspect` or `Passthrough`. |
| `not_covered` | deny | No rule covers the host and port for this transport |
| `policy_rejected` | deny | The host is covered only by rejected (conflicting) policies |
| `sni_missing` | deny | TLS with no server name |
| `protocol_unsupported` | deny | Neither TLS nor HTTP |
| `policy_unknown` | deny | The policy the connection was opened under is unknown |

### Egress Gateway: `request`

| Reason | Decision | Status | Meaning |
|---|---|---|---|
| `rule_matched` | allow | — | A rule of the host allows the request: it has no `routes`, or one of its routes matches the method and path |
| `request_malformed` | deny | 403 | No `Host`, a CONNECT, or another request the gateway never forwards |
| `policy_unknown` | deny | 403 | The effective policy could not be determined |
| `host_sni_mismatch` | deny | 403 | On TLS, the `Host` differs from the server name |
| `not_covered` | deny | 403 | No rule lets this host be inspected |
| `policy_rejected` | deny | 403 | The host is covered only by rejected (conflicting) policies |
| `route_not_matched` | deny (allow with `would_deny` in Audit) | 403 | The host is inspected but no route of its rules matches the method and path, including `routes: []`. Also `TRACE` or `CONNECT` on a host whose rules carry a credential. |
| `path_not_canonical` | deny (allow with `would_deny` in Audit) | 403 | The host's rules have routes and the path is one an upstream could read differently from the matcher: an encoded `/`, `\`, `.`, `;`, `%` or control byte, a malformed escape, a dot segment, an empty segment other than one trailing slash, a byte outside RFC 3986 `pchar`, or no leading `/`. Denied, never normalised. |
| `credential_refused` | deny | 403 | The policy allowed the request but its credential cannot be served for this Sandbox: the provider refused it with any code but `UNAVAILABLE` or `DEADLINE_EXCEEDED` (not granted, Secret or key missing, role refused), `boxe-identity` cannot mint for it, or the gateway refused a `sandboxToken` or SigV4 request (see `credential.failure`). Not forwarded. |
| `credential_provider_unknown` | deny | 500 | No selected provider serves the credential URI: its host is not in the install setting `credentialProviders`. No provider is called. Logged at error level. |
| `credential_unavailable` | deny | 503 | The provider or `boxe-identity` is unavailable or timed out, the provider served a value the gateway cannot use (empty, or a control character after trimming trailing CR and LF), or the gateway has not listed the CredentialProviders yet. Not forwarded. |
| `sigv4_invalid` | deny | 400 | A `resignAwsSigV4` rule allowed the request but the gateway cannot re-sign it faithfully: missing or malformed `Authorization`, SigV4A, chunk-signed upload, presigned URL, raw `+` in the query, a credential scope that does not match the host. Nothing is fetched or forwarded. |
| `body_too_large` | deny | 413 | A `resignAwsSigV4` request without a payload hash header whose body is over `--sigv4-body-limit` (1 MiB). Written by Envoy, without `sandbox`, when the size is not known up front. |
| `ingress_rate_limited` | deny | 429 | A `sandboxToken` rule allowed the request, but the Sandbox opened too many new ingress hostnames on this replica. Sent with `Retry-After: 10`. No token minted. |
| `ingress_host_invalid` | deny | 403 | A `sandboxToken` rule's wildcard allowed a name in the ingress domain that is not an ingress hostname. No token minted. |
| `ingress_token_required` | deny | 403 | An ingress hostname allowed by a rule without `sandboxToken`. Policy validation prevents this; logged at error level if it ever happens. |
| `ingress_unavailable` | deny | 503 | An allowed request to an ingress hostname that never reached the Ingress Gateway. Written by Envoy after the request's `rule_matched` event, without `sandbox`. |
| `extproc_unavailable` | deny | 503 | Envoy could not reach the decision service, or it timed out. Written by Envoy. |

### DNS relay: `dns`

| Reason | Decision | Answer | Meaning |
|---|---|---|---|
| `name_covered` | allow | upstream's | The name is covered and was forwarded. `dns.rcode` is the upstream's, or `SERVFAIL` when no upstream answered validly. |
| `name_not_covered` | deny | `NXDOMAIN` | No rule covers the name |
| `no_egress_policy` | deny | `NXDOMAIN` | No `EgressPolicy` selects the Sandbox |
| `policy_rejected` | deny | `NXDOMAIN` | The name is covered only by rejected policies |
| `policy_unknown` | deny | `SERVFAIL` | The effective policy could not be determined, or `boxe-node` cannot prove its view of the API is fresh |
| `query_refused` | deny | `REFUSED` | An opcode other than `QUERY`, a class other than `IN`, a zone transfer, or `MAILA`, `MAILB`, `OPT` |
| `query_malformed` | deny | `FORMERR` | Unparsable, not exactly one question, answer or authority records, an additional record other than one OPT, or over 1024 bytes. Nothing is answered (no `dns.rcode`) when there is no header or the response bit is set. |

### Ingress Gateway: `ingress`

Eight refusals between authenticating the Caller and admitting it are sent on the wire as `boxe-deny-reason: not_allowed`, so a Caller cannot learn whether a Sandbox exists or which policies it has: `sandbox_not_found`, `sandbox_not_claimed`, `binding_ambiguous`, `pod_not_active`, `no_ingress_policy`, `caller_not_allowed`, `ingress_policy_invalid`, `ingress_policy_untrusted`. The event always carries the precise reason. A Person whose username is the target Sandbox's creator is told the precise reason. Join the Caller's `x-request-id` to the event's `request_id`.

| Reason | Decision | Status | Meaning |
|---|---|---|---|
| `rule_matched` | allow | — | An Ingress Rule allows the Caller on the port, and every check passed |
| `request_malformed` | deny | 400 | No method or authority, or a CONNECT |
| `host_sni_mismatch` | deny | 421 | The `Host` differs from the TLS server name |
| `host_unknown` | deny | 404 | Not an ingress hostname |
| `caller_unauthenticated` | deny | 401 | No credential |
| `caller_ambiguous` | deny | 401 | More than one kind of credential (client certificate, Sandbox Token, session cookie) |
| `certificate_invalid` | deny | 401 | A client certificate that is not a component certificate of this trust domain |
| `token_invalid` | deny | 401 | A Sandbox Token that does not verify, or more than one |
| `token_expired` | deny | 401 | A Sandbox Token past `exp` |
| `token_wrong_audience` | deny | 401 | A Sandbox Token for another audience |
| `token_keys_unavailable` | deny | 503 | The token issuer's keys were never loaded |
| `caller_sandbox_not_found` | deny | 403 | The calling Sandbox no longer exists |
| `caller_sandbox_uid_mismatch` | deny | 403 | The calling Sandbox, or its claim, was re-created under the same name |
| `caller_sandbox_no_identity` | deny | 403 | The calling Sandbox has no pod, or no active identity |
| `login_required` | deny | 302 | People: a browser navigation without a session, redirected to the issuer |
| `login_callback` | deny | 302 | People: the login callback completed, redirected to the Sandbox hostname |
| `session_started` | deny | 302 | People: the session cookie was set, redirected back to the page |
| `login_failed` | deny | 401 | People: the callback or landing step was refused |
| `session_invalid` | deny | 401 | People: a session cookie that does not open for this hostname, or more than one |
| `session_expired` | deny | 401 | People: a session cookie past its lifetime |
| `person_token_invalid` | deny | 401 | People: a bearer token that does not verify, or more than one `Authorization` |
| `person_token_expired` | deny | 401 | People: a bearer token past `exp` |
| `person_token_wrong_audience` | deny | 401 | People: a bearer token for no configured audience |
| `oidc_unavailable` | deny | 503 | People: the issuer's discovery document was never loaded |
| `identity_state_unknown` | deny | 503 | The gateway cannot read the target's live state, or cannot prove its view of the API fresh |
| `sandbox_not_found` | deny | 403 (`not_allowed`) | The hostname names no Sandbox |
| `sandbox_not_claimed` | deny | 403 (`not_allowed`) | The target has no identity yet |
| `binding_ambiguous` | deny | 403 (`not_allowed`) | The target's binding is ambiguous |
| `pod_not_active` | deny | 403 (`not_allowed`) | The target's pod is being deleted |
| `policy_unknown` | deny | 503 | The policies could not be read, or the gateway cannot prove its view of the API fresh |
| `no_ingress_policy` | deny | 403 (`not_allowed`) | No `IngressPolicy` selects the target |
| `caller_not_allowed` | deny | 403 (`not_allowed`) | Policies select the target, but no rule names the port with an entry matching the Caller |
| `ingress_policy_invalid` | deny | 403 (`not_allowed`) | As `caller_not_allowed`, and a policy that may select the target is invalid |
| `ingress_policy_untrusted` | deny | 403 (`not_allowed`) | The CRD skew guard does not trust the `IngressPolicy` cache, so every request whose target resolved is refused. `boxe-ingress` is not ready meanwhile. See [Operations](../guides/operations.md). |
| `port_not_exposed` | deny | 403 | The port is not one the Sandbox declares |
| `sandbox_unreachable` | deny | 503 | No address for the target's node |
| `extproc_unavailable` | deny | 503 | Envoy could not reach the decision service. Written by Envoy. |

An allowed request the node then refuses, or a node that cannot be reached, reaches the Caller as `502` with `boxe-deny-reason: delivery_failed`. The `ingress` event is still an allow, with `delivery_status`; the node's `delivery` event has the reason.

### Ingress delivery: `delivery`

The status answers the Ingress Gateway's delivery stream and appears as `delivery_status` in the gateway's event.

| Reason | Decision | Status | Meaning |
|---|---|---|---|
| `delivery_accepted` | allow | 200 | The node is connected to the Sandbox's port |
| `delivery_malformed` | deny | 400 | The delivery request is malformed |
| `identity_state_unknown` | deny | 503 | The node cannot read the live state |
| `pod_not_on_node` | deny | 403 | No such pod on this node |
| `pod_uid_mismatch` | deny | 403 | The pod was replaced |
| `sandbox_not_found` | deny | 403 | The target Sandbox does not exist |
| `sandbox_uid_mismatch` | deny | 403 | The Sandbox was re-created |
| `pod_not_active` | deny | 403 | The pod is being deleted |
| `sandbox_not_claimed` | deny | 403 | No identity yet |
| `binding_ambiguous` | deny | 403 | The binding is ambiguous |
| `sandbox_not_registered` | deny | 503 | `boxe-node` has not registered the Sandbox, or the registration changed before the dial |
| `port_not_exposed` | deny | 403 | Not a declared TCP `containerPort` |
| `sandbox_unreachable` | deny | 502 | The Guest's port refused or did not answer |

### Credential failures

A Credential Provider's refusal, and a `sandboxJwt` refusal, carry no failure name: the status and `reason` say it all, and `boxe-egress` logs the provider's gRPC code and message (`credential not applied`). `credential.failure` is set only when the gateway itself refused a `resignAwsSigV4` or `sandboxToken` effect:

| Failure | Meaning |
|---|---|
| `SIGV4_NO_AUTHORIZATION`, `SIGV4_SIGV4A`, `SIGV4_ALGORITHM`, `SIGV4_MALFORMED_AUTHORIZATION`, `SIGV4_STREAMING_SIGNED`, `SIGV4_PAYLOAD_HASH`, `SIGV4_PRESIGNED`, `SIGV4_HEADER`, `SIGV4_PATH`, `SIGV4_HOST_MISMATCH`, `SIGV4_INVALID` | Why the Guest's AWS signature cannot be re-signed (`sigv4_invalid`) |
| `BODY_TOO_LARGE` | The body is over the buffer limit (`body_too_large`) |
| `HEADER_TOO_LARGE` | The headers would pass Envoy's 60 KiB limit once the signature or Sandbox Token is written |
| `SANDBOX_IDENTITY_MISSING` | The tunnel carries no Sandbox identity to ask for |
| A `boxe-identity` failure reason | For `sandboxToken`: `POD_NOT_RUNNING`, `SANDBOX_NOT_FOUND`, `SANDBOX_UID_MISMATCH`, `CALLER_NOT_TOKEN_MINTER`, ... |
| `TOKEN_IDENTITY_MISMATCH` | For `sandboxToken`: the minted token names another identity than asked; discarded |
| `MINTER_ERROR` | For `sandboxToken`: `boxe-identity` failed with no reason |
| `PROVIDER_NOT_CONFIGURED` | For `sandboxToken`: no `boxe-identity` address is configured |

## Event budget

A Guest decides how many decisions it causes, so each producer gives every Sandbox a token bucket of events: `--event-rate` per second sustained (default 100), bursts of `--event-burst` (default 1000). `boxe-extproc`, `boxe-ingress-extproc` and `boxe-node` each have the flags; in `boxe-node` the DNS relay and ingress delivery have separate buckets.

- An `ingress` event spends the target Sandbox's bucket. Events with no authenticated Sandbox share one bucket. Past 65536 Sandboxes (gateways) or 4096 (`boxe-node`), new ones share an overflow bucket.
- Allows and denies spend the same budget. Nothing is sampled or preferred.
- A decision whose bucket is empty is still made, still enforced, and still counted in `boxe_decisions_total`. Only its event is not written. It is counted in `boxe_decision_events_suppressed_total` and in the next summary, so a suppressed deny is never silent.
- Every `--event-summary-interval` (default 10 s), and at shutdown, each bucket that suppressed something writes one summary:

```json
{"time":"2026-11-28T10:15:12.000Z","level":"WARN","msg":"boxe.decision.suppressed","schema":1,
 "component":"dns-relay","instance":"boxe-node-dddps",
 "sandbox":{"spiffe_id":"spiffe://boxe.local/ns/research/sandbox/agent-1","namespace":"research","name":"agent-1",
            "sandbox_name":"agent-1","sandbox_uid":"7307c1a2-5d0e-4b8e-9a51-0c8f2f6d1e01",
            "pod_uid":"7d32a9b4-1f6c-4e2a-8b3d-2a6c9e0f4b12"},
 "window_start":"2026-11-28T10:15:02.118Z","window_end":"2026-11-28T10:15:11.940Z","suppressed":4210,
 "counts":[{"stage":"dns","decision":"allow","reason":"name_covered","count":10},
           {"stage":"dns","decision":"deny","reason":"name_not_covered","count":4200}]}
```

`sandbox` is the first suppressed event's (absent for the shared and overflow buckets). `window_start` and `window_end` are the first and last suppressed decisions. A summary is not a decision event (its `msg` differs) and holds no Guest-controlled string.

Events Envoy writes itself (`extproc_unavailable` and the like) have no budget. To write every event, set `--event-rate=0`.

## Metrics

All metric labels have a closed set of values: never a host, path, name or Sandbox.

| Component | Endpoint |
|---|---|
| `boxe-extproc` (in `boxe-egress`), `boxe-ingress-extproc` (in `boxe-ingress`), `boxe-controller`, `boxe-identity` | `:9091/metrics` |
| `boxe-ingress` container `certs` | `:9092/metrics` |
| `boxe-node` (DNS relay and ingress delivery) | `:9465/metrics`, on the node's address |
| Envoy (in `boxe-egress`, `boxe-ingress`) | `:15021/stats/prometheus` |

### Decisions

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `boxe_decisions_total` | counter | `component`, `stage`, `decision`, `reason`, `verdict`, `mode` | Every decision, whether or not its event was written. An Audit would-deny counts as `decision="allow"`, `mode="Audit"` with its deny reason. |
| `boxe_decision_events_suppressed_total` | counter | `component`, `stage`, `decision`, `reason` | Events the budget did not write |
| `boxe_decision_event_summaries_total` | counter | `component` | Summary records written |
| `boxe_decision_event_write_errors_total` | counter | `component` | Events that could not be encoded or written |

### Egress Gateway (`boxe-extproc`)

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `boxe_egress_connection_records_total` | counter | `result`: `event`, `counted`, `ignored`, `malformed` | Records read from Envoy's connection log |
| `boxe_egress_connection_log_lag_bytes` | gauge | | Connection log not yet turned into events |
| `boxe_egress_connection_rule_unrecovered_total` | counter | | Allowed connections whose rule could not be recovered; their event omits `policy` and `rule` |
| `boxe_credential_fetches_total` | counter | `result`: `ok`; for a Credential Provider the status the request got (`403`, `500`, `503`); a `boxe-identity` failure reason; or a gateway failure from [the table above](#credential-failures) | Credential Provider and token calls, and the requests refused before or after a call |
| `boxe_credential_fetch_duration_seconds` | histogram | `outcome`: `ok`, `403`, `503` | Credential Provider call durations |
| `boxe_egress_ingress_hosts_total` | counter | `result`: `repeat`, `new`, `rate_limited`, `refused` | Requests to ingress hostnames checked by the new-hostname limit, per replica |
| `boxe_egress_ingress_limiter_sandboxes` | gauge | | Sandboxes the new-hostname limit tracks on this replica |

### Ingress Gateway (`boxe-ingress-extproc`)

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `boxe_ingress_delivery_records_total` | counter | `result`: `event`, `counted`, `ignored`, `malformed` | Records read from Envoy's delivery log |
| `boxe_ingress_delivery_log_lag_bytes` | gauge | | Delivery log not yet turned into events |
| `boxe_ingress_token_keys` | gauge | | Sandbox Token signing keys loaded. 0: Sandbox Callers are refused. |
| `boxe_ingress_token_key_fetch_errors_total` | counter | | Failed fetches of the token issuer's discovery document or JWKS |
| `boxe_ingress_certs_mints_total` | counter | | Serving certificates signed (`certs` container) |
| `boxe_ingress_certs_cache_hits_total` | counter | | Certificate requests answered from the cache |
| `boxe_ingress_certs_refusals_total` | counter | `reason` | Certificate requests refused |
| `boxe_ingress_certs_live_leaves` | gauge | | Hostnames holding a live certificate |
| `boxe_ingress_certs_max_leaves`, `boxe_ingress_certs_new_name_rate` | gauge | | The configured bounds (`--max-leaves`, `--new-name-rate`) |

### `boxe-node`

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `boxe_node_api_stale` | gauge | | 1 while `boxe-node` cannot prove its view of the API fresh; the DNS relay then answers `SERVFAIL` and delivery refuses |
| `boxe_egress_api_stale`, `boxe_ingress_api_stale` | gauge | | 1 while that gateway's processor cannot prove its view of the API fresh; it then refuses every decision (`identity_state_unknown`, `policy_unknown`) |
| `boxe_node_table_owned` | gauge | | 1 while table `inet boxe` is owned by `boxe-node`, so no other process can change it; 0 when it is built unowned |
| `boxe_node_pod_interface_bypasses` | gauge | | Hooks found on pod interfaces that act before the rule set (XDP, tc, TCX, master or upper devices, nftables device hooks), at the last scan; -1 if the scan failed |
| `boxe_node_quarantined_interfaces` | gauge | | Pod interfaces `boxe-node` set down because of a bypass |
| `boxe_node_policy_narrowings_total` | counter | | Narrowings of a Sandbox's Egress Policy detected |
| `boxe_node_tunnel_policy_resets_total` | counter | `phase`: `narrowed`, `window` | Tunnels reset because their Sandbox's Egress Policy narrowed |
| `boxe_ingress_delivery_handshake_failures_total` | counter | | Failed TLS handshakes on the delivery listener |
| `boxe_ingress_delivery_open_streams` | gauge | | Delivered streams open now |

### `boxe-controller` and `boxe-identity`

| Metric | Type | Labels | Counts |
|---|---|---|---|
| `boxe_egress_policies` | gauge | `state`, `reason`, `mode` | EgressPolicies by their `Accepted` condition |
| `boxe_egress_policy_crd_schema_outdated` | gauge | | 1 while the EgressPolicy CRD's schema revision is missing, unreadable or older than boxe's. The Egress Gateway then denies all egress. |
| `boxe_egress_policy_schema_sentinel_invalid` | gauge | | 1 while the EgressPolicy schema sentinel is missing or pruned. The Egress Gateway then denies all egress. |
| `boxe_egress_policy_status_writes_total`, `boxe_egress_policy_status_syncs_total` | counter | `result` | Status patches; status rounds (`ok`, `unready`) |
| `boxe_ingress_policies` | gauge | `state`, `reason` | IngressPolicies by their `Accepted` condition |
| `boxe_ingress_policy_schema_sentinel_invalid` | gauge | | 1 while the IngressPolicy schema sentinel is missing or pruned. The Ingress Gateway then refuses every request as `ingress_policy_untrusted`. |
| `boxe_ingress_policy_status_writes_total`, `boxe_ingress_policy_status_syncs_total` | counter | `result` | As for EgressPolicies |
| `boxe_sandbox_reconciles_total` | counter | `result`: `Pending`, `Ready`, `Failed`, `error` | boxe Sandbox reconciles |
| `boxe_identity_token_ready` | gauge | `component`: `key_pool`, `issuer_ca` | 1 while the token signing key pool and the issuer serving CA are loaded (`boxe-identity`) |

Alerts and runbooks built on these are in [Operations](../guides/operations.md).
