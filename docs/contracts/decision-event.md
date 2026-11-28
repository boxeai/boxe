# Decision event

One structured log record per enforcement decision. The record is what audit, metrics and the end-to-end suite read; it never contains a secret value.

| Side | Who |
|---|---|
| Producers | `boxe-egress` (P1.9, P1.11): the `ext_proc`, and Envoy's access log for the decisions Envoy makes alone (chain selection). The DNS relay in `boxe-node` (P1.8, P1.11) |
| Consumers | Log pipeline (stdout, collected by the cluster); Prometheus metrics derived in-process from the same records (P1.11); the e2e suite, which asserts on them (P1.G) |

## Format

- One JSON object per line on the producer's stdout, UTF-8, no pretty-printing. Other log lines may share the stream; decision events are the ones with `"msg": "boxe.decision"`.
- Keys are `snake_case`. Absent fields are omitted, never `null` or `""`.
- Field order is not significant. Unknown fields must be ignored by consumers (fields are added in later phases); a consumer refuses a `schema` it does not know.

## When an event is emitted

Exactly one event per decision; no decision without an event.

| Stage | Producer | Emitted for |
|---|---|---|
| `connect` | `ext_proc`; Envoy's access log on the `egress` listener when the `ext_proc` is unreachable | Every refused CONNECT ([tunnel to gateway](tunnel-to-gateway.md) steps 2–13, and the `503` Envoy returns without the `ext_proc`). An accepted CONNECT is not a destination decision and emits nothing (it is counted in metrics) |
| `connection` | Envoy access log on the `mitm_listener`, sent over gRPC (`tcp_grpc`) to `boxe-extproc`, which writes the event and names the rule from the logged policy key, server name and port | Every passthrough connection allowed (when its upstream connects, or at the end if it never did; not at close otherwise); every connection closed at chain selection (TLS with no or uncovered server name, unknown protocol) |
| `request` | `ext_proc`; Envoy's access log when the `ext_proc` is unreachable | Every HTTP request on an inspected TLS or cleartext connection, allowed or denied, including WebSocket handshakes |
| `dns` | DNS relay | Every query read from a Sandbox's relay listener, answered or refused. Datagrams and connections the listener drops as not the Sandbox's (wrong peer address or arrival interface, not redirected; [node listeners](node-listeners.md)) are not its queries and emit no event |

An inspected connection produces no event of its own: its requests do. TLS handshake failures (on the outer listener, or the Guest rejecting the minted leaf) are not policy decisions and appear only in metrics.

## Fields

### Always present

| Field | Type | Value |
|---|---|---|
| `time` | string | RFC 3339 UTC with milliseconds, the moment of the decision |
| `level` | string | `INFO` |
| `msg` | string | `boxe.decision` |
| `schema` | integer | `1` |
| `component` | string | `egress-gateway` or `dns-relay` |
| `instance` | string | Emitting pod's name |
| `stage` | string | `connect`, `connection`, `request` or `dns` |
| `decision` | string | `allow` or `deny`: what actually happened |
| `reason` | string | One value from the [reason table](#reasons) |
| `mode` | string | `Enforce` (phase 1 always). From phase 2, `Audit` for a policy in Audit mode |
| `would_deny` | boolean | Only with `mode: Audit`: `true` when the policy would have denied. `decision` is then `allow` and `reason` is the deny reason |

### Identity

| Field | Type | Present | Value |
|---|---|---|---|
| `sandbox.spiffe_id` | string | when the Sandbox is authenticated: every stage, except `connect` refusals at tunnel steps 2–11 | Sandbox SPIFFE ID |
| `sandbox.namespace` | string | with `sandbox` | Namespace (the Team) |
| `sandbox.name` | string | with `sandbox` | Identity name: claim name, or Sandbox name if no claim |
| `sandbox.sandbox_name`, `sandbox.sandbox_uid` | string | with `sandbox` | Sandbox object name and UID |
| `sandbox.pod_uid` | string | with `sandbox` | Pod UID |
| `sandbox.claim_uid` | string | with `sandbox`, if claimed | Claim UID |
| `peer.uri_san` | string | `connect` refusals at steps 2–11 | The URI SAN as presented. **Unverified**: from a certificate that chained but has not passed, or failed, the later checks |
| `peer.cert_sha256` | string | `connect` refusals at steps 2–11 | Hex SHA-256 of the leaf's DER |
| `node` | string | `dns` | The relay's node name |

For `connect` refusals at steps 2–11 the certificate's claims are recorded under `peer` and `sandbox` is omitted: a refused certificate is never reported as an authenticated identity. The DNS relay knows the Sandbox from the listener's registration and always sets `sandbox`.

### Decision

| Field | Type | Present | Value |
|---|---|---|---|
| `verdict` | string | `connection`, `request` | The host verdict: `Inspect`, `Passthrough` or `Deny` (`Deny` when no rule covers the host). Cleartext HTTP matched by an `http` rule is `Inspect` |
| `policy.namespace`, `policy.name` | string | when a policy rule decided | The Egress Policy that holds the rule |
| `rule.index` | integer | with `policy` | Zero-based index in that policy's `spec.rules` |
| `rule.type` | string | with `policy` | `https`, `http` or `tlsPassthrough` |
| `rule.host` | string | with `policy` | The `hosts` entry that matched, as written (`*.github.com`) |
| `policy.rejected` | boolean | when the host is denied because a policy is rejected | `true` |
| `tunnel_id` | string | gateway stages | Gateway-generated identifier of the CONNECT stream, shared by all events inside one tunnel: Envoy's stream ID of the CONNECT. Never taken from the Guest |
| `request_id` | string | `request` | Gateway-generated per request: Envoy's stream ID of the inner request. Never the Guest's `x-request-id`, which the gateway drops |

P1.3's decision function must return the policy, rule index, rule type and matched host entry with every allow, so these can be filled. For connection-stage events, which Envoy decides from the xDS-pushed server-name table, P1.9 must make the same identification available to the access log (for example through per-rule matcher actions or metadata).

### Destination and request

| Field | Type | Present | Value |
|---|---|---|---|
| `destination.authority` | string | gateway stages | The CONNECT `:authority` (the IP and port the Guest dialed) |
| `destination.host` | string | `connection`, `request`, `dns` | The name decided on: TLS server name, HTTP `Host` without port, or DNS query name, lower-cased, without a trailing dot |
| `destination.port` | integer | gateway stages | The dialed port |
| `destination.sni` | string | TLS connections | The server name from the ClientHello, when there was one |
| `destination.transport` | string | `connection`, `request` | `tls` or `cleartext` |
| `request.method` | string | `request` | HTTP method |
| `request.path` | string | `request` | The path **without query string or fragment**, as received (not normalised) |
| `request.path_truncated` | boolean | `request`, when cut | `true` if `path` was cut to 2048 bytes |
| `request.query_present` | boolean | `request` | Whether the request had a query string |
| `request.upgrade` | string | `request`, upgrade handshakes | The `Upgrade` token, lower-cased (`websocket`) |
| `dns.qname` | string | `dns` | Same as `destination.host` |
| `dns.qtype` | string | `dns` | Mnemonic (`A`, `AAAA`, `HTTPS`), or `TYPE<n>` |
| `dns.qclass` | string | `dns` | `IN`, or `CLASS<n>` |
| `dns.transport` | string | `dns` | `udp` or `tcp` |
| `dns.rcode` | string | `dns` | The rcode returned to the Guest (`NOERROR`, `NXDOMAIN`, `REFUSED`, `SERVFAIL`, `FORMERR`; an upstream's other rcodes as `NOTIMP`, `YXDOMAIN` and so on, or `RCODE<n>`). Omitted when the relay sent nothing: a message too short for a header, or with the response bit set |

### Credentials (reserved for phase 2 and 3)

| Field | Type | Value |
|---|---|---|
| `credential.type` | string | `header`, `awsSigV4` or `sandboxToken` |
| `credential.secret_ref` | object | `{namespace, name, key}` of the Secret reference, or the role ARN for `awsSigV4`, or the audience for `sandboxToken` |
| `credential.header` | string | The header name written |
| `credential.injected` | boolean | Whether the credential was applied |

## Reasons

A closed set, so it can be a metric label. Adding a reason is a contract change.

| Reason | Stage | Decision | Meaning |
|---|---|---|---|
| `connect_malformed` | connect | deny | Tunnel step 2 |
| `certificate_invalid` | connect | deny | Step 3 |
| `identity_state_unknown` | connect | deny | Step 4 |
| `sandbox_not_found` | connect | deny | Steps 5, 10 |
| `sandbox_uid_mismatch` | connect | deny | Step 6 |
| `pod_not_found` | connect | deny | Step 7 |
| `pod_uid_mismatch` | connect | deny | Step 8 |
| `pod_not_active` | connect | deny | Step 9 |
| `sandbox_not_claimed` | connect | deny | Step 10 |
| `binding_ambiguous` | connect | deny | Step 10 |
| `claim_mismatch` | connect | deny | Step 11 |
| `policy_unknown` | connect, connection, request, dns | deny | The effective policy could not be determined. The relay answers `SERVFAIL` |
| `extproc_unavailable` | connect, request | deny | Envoy could not reach the `ext_proc` or it timed out (emitted by Envoy's access log; `sandbox` omitted, `peer` set when known) |
| `no_egress_policy` | connect, dns | deny | No Egress Policy selects the Sandbox. The relay answers `NXDOMAIN` |
| `rule_matched` | connection, request | allow | A rule covers the host and port (and, from phase 2, the route) |
| `not_covered` | connection, request | deny | No rule covers the host and port for this transport |
| `policy_rejected` | connection, request, dns | deny | The host is covered only by rejected (conflicting) policies. The relay answers `NXDOMAIN` |
| `sni_missing` | connection | deny | TLS with no server name |
| `protocol_unsupported` | connection | deny | Neither TLS nor HTTP |
| `host_sni_mismatch` | request | deny | Inspected request whose `Host` differs from the server name |
| `request_malformed` | request | deny | No `Host`, or a CONNECT or other request the gateway never forwards |
| `name_covered` | dns | allow | The name is covered; the relay forwarded it (`dns.rcode` shows the upstream answer, `SERVFAIL` when no upstream gave a valid one) |
| `name_not_covered` | dns | deny | NXDOMAIN: no rule covers the name |
| `query_refused` | dns | deny | `REFUSED`: opcode other than `QUERY`, non-`IN` class, zone transfer (`AXFR`, `IXFR`) or other query type the relay refuses (`MAILA`, `MAILB`, `OPT`) |
| `query_malformed` | dns | deny | `FORMERR`: unparsable query, not exactly one question, answer or authority records, an additional record other than one OPT, or more than 1024 bytes. Nothing is answered (and `dns.rcode` omitted) without a header or with the response bit set |

## What never appears

These are never written into a decision event, in any field, at any level, including in Audit mode and in errors:

- Header values of any request or response (including `Authorization`, `Cookie`, `x-api-key`, and Placeholders sent by the Guest). Header names may appear where a field says so.
- Query strings and fragments, request and response bodies.
- Credential values, Sandbox Tokens, AWS keys and session tokens, signatures.
- Private keys, and certificates other than as `peer.cert_sha256`.

Secret references (`credential.secret_ref`) are what is logged instead.

Guest-controlled strings (`destination.host`, `request.path`, `dns.qname`, `peer.uri_san`) are logged because they are the point of the record, and are hostile: producers replace invalid UTF-8 with U+FFFD, cap names at 253 bytes and paths at 2048, and rely on JSON encoding for escaping. Consumers must not interpret them. A path can still carry data the Guest chose to put in it; that is a residual risk the architecture accepts (allowed destinations are exfiltration channels).

## Metrics

P1.11 derives counters from the same records, labelled only by bounded fields: `component`, `stage`, `decision`, `reason`, `verdict`, `mode`. Never by host, path, name or Sandbox.

## Example

```json
{"time":"2026-11-28T10:15:02.118Z","level":"INFO","msg":"boxe.decision","schema":1,"component":"egress-gateway","instance":"boxe-egress-7c9d-x2k4p","stage":"request","decision":"allow","reason":"rule_matched","mode":"Enforce","verdict":"Inspect","sandbox":{"spiffe_id":"spiffe://boxe.local/ns/research/sandbox/alice-1","namespace":"research","name":"alice-1","sandbox_name":"coding-dcxp8","sandbox_uid":"7307c1a2-5d0e-4b8e-9a51-0c8f2f6d1e01","pod_uid":"7d32a9b4-1f6c-4e2a-8b3d-2a6c9e0f4b12","claim_uid":"c1a1e5f0-3b7d-4c2e-9f8a-5d6b7c8d9e03"},"policy":{"namespace":"research","name":"coding-agent"},"rule":{"index":4,"type":"https","host":"pypi.org"},"tunnel_id":"t-5f0c2a","request_id":"r-91be44","destination":{"authority":"151.101.0.223:443","host":"pypi.org","port":443,"sni":"pypi.org","transport":"tls"},"request":{"method":"GET","path":"/simple/requests/","query_present":false}}
```
