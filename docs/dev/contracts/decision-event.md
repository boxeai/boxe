---
title: Decision event
weight: 9
description: The one structured log record written for every enforcement decision, its fields, every reason, the event budget and the metrics derived from it.
---

# Decision event

One structured log record per enforcement decision. The record is what audit, metrics and the end-to-end suite read; it never contains a secret value.

| Side | Who |
|---|---|
| Producers | `boxe-egress`: `boxe-extproc` for the decisions it makes and for those Envoy makes alone (chain selection, read from Envoy's connection log); Envoy's stdout access log for the decisions it makes without the `ext_proc` (`extproc_unavailable`, `body_too_large` when its buffer overflows, `ingress_unavailable`), which `boxe-extproc` counts from the connection log but does not re-emit. The DNS relay in `boxe-node`. Ingress delivery in `boxe-node`. `boxe-ingress`: `boxe-ingress-extproc` for every Caller request, Envoy's stdout access log only for its `extproc_unavailable` |
| Consumers | Log pipeline (stdout, collected by the cluster); Prometheus metrics derived in-process from the same records; the e2e suite, which asserts on them |

## Format

- One JSON object per line on the producer's stdout, UTF-8, no pretty-printing. Other log lines may share the stream; decision events are the ones with `"msg": "boxe.decision"`.
- Keys are `snake_case`. Absent fields are omitted, never `null` or `""`.
- Field order is not significant. Unknown fields must be ignored by consumers (fields may be added); a consumer refuses a `schema` it does not know.

## When an event is emitted

Exactly one event per decision; no decision without an event (see [What "exactly one" means](#what-exactly-one-means) and the [event budget](#event-budget)).

| Stage | Producer | Emitted for |
|---|---|---|
| `connect` | `ext_proc`; Envoy's access log on the `egress` listener when the `ext_proc` is unreachable | Every CONNECT: accepted (`connect_accepted`, once tunnel steps 2–13 pass and Envoy holds the policy's table) or refused ([tunnel to gateway](tunnel-to-gateway.md) steps 2–13, and the `503` Envoy returns without the `ext_proc`) |
| `connection` | `boxe-extproc`, from Envoy's connection log: `mitm_listener`'s listener access log (one record per connection, at its close) and the passthrough chain's `tcp_proxy` log (when the upstream connects), appended to a file on the pod's `emptyDir`. It names the rule from the logged policy key, server name and port | Every TLS connection inside a tunnel, by the chain Envoy selected for it: inspected (allow, verdict `Inspect`), passthrough (allow, when its upstream connects, or at the end if it never did; not at close otherwise), closed at chain selection (TLS with no or uncovered server name, unknown protocol, unknown policy key). A cleartext HTTP connection makes no destination decision of its own (no host is known before its requests) and emits nothing; its requests do |
| `request` | `ext_proc`; Envoy's access log when the `ext_proc` is unreachable | Every HTTP request on an inspected TLS or cleartext connection, allowed or denied, including WebSocket handshakes |
| `dns` | DNS relay | Every query read from a Sandbox's relay listener, answered or refused. Datagrams and connections the listener drops as not the Sandbox's (wrong peer address or arrival interface, not redirected; [node listeners](node-listeners.md)) are not its queries and emit no event |
| `delivery` | Ingress delivery in `boxe-node` | Every CONNECT stream from the Ingress Gateway on the node's delivery listener, delivered or refused ([ingress delivery](ingress-delivery.md) steps 2–12). TLS handshake failures on that listener (any client but the gateway) are not decisions: they appear only in `boxe_ingress_delivery_handshake_failures_total` |
| `ingress` | `boxe-ingress-extproc`; Envoy's access log on the `ingress` listener when the `ext_proc` is unreachable | Every HTTP request a Caller sends to `boxe-ingress` that reaches the `ext_proc`, allowed or refused ([ingress gateway](ingress-gateway.md) steps 1–10). A refusal's event is written when it is decided. An allow's event is written once the delivery leg's CONNECT is answered (or fails), from the record Envoy's delivery `tcp_proxy` writes to a file on the pod's `emptyDir` with the rendered event and the CONNECT's response headers, so it carries the node's `delivery_id`. TLS handshake failures (no or a foreign client certificate, a server name outside the scheme) are not decisions and have no event |

A `delivery` event is the node's own decision, separate from the gateway's `ingress` decision for the same request: each forwarded Caller request is one CONNECT stream, and yields the gateway's `ingress` allow event and one `delivery` event, joined on `delivery_id`, which the node returns in the `boxe-delivery-id` response header and the gateway records in its event (with the node's status as `delivery_status`). A request the gateway refuses never reaches a node and has no `delivery` event. An allowed request the node refuses has both: the gateway's allow and the node's deny.

Requests Envoy's HTTP codec rejects before any filter runs (a non-ASCII request-target in HTTP/1, an invalid `:path` in HTTP/2, malformed framing) never reach the `ext_proc` and are not policy decisions. They produce no `request` event and appear only in Envoy's access log and its metrics. They are still refused, with a 400, a stream reset or a closed connection, and never forwarded.

So one tunnel yields one `connect` event, then for a TLS connection one `connection` event, and one `request` event per inner request. A connection event is written when Envoy logs it (an inspected connection's at its close), and its `time` is the connection's start, when the chain was selected: it may follow the events of its own requests in the stream. TLS handshake failures (on the outer listener, or the Guest rejecting the minted leaf) are not policy decisions and appear only in metrics; the inspected connection on which the Guest rejected the leaf still has its `connection` event.

The connection log outlives `boxe-extproc` restarts (it is a file Envoy appends to, read from the last recorded offset), so a connection decided while `boxe-extproc` is down gets its event when it is back, with the original time.

### What "exactly one" means

- **Several requests on one connection** (HTTP/1.1 keep-alive, HTTP/2 multiplexing, WebSocket): each request is its own decision and has its own `request` event, with its own `request_id` and the connection's `tunnel_id`. The connection has its one `connection` event and the tunnel its one `connect` event. The events of one tunnel share `tunnel_id`; consumers join on it.
- **Retries** are new decisions. A Guest that reconnects or resends a request gets new events (new `tunnel_id` or `request_id`); a Guest resolver retransmitting a query gets a new `dns` event. The gateway itself does not retry: the inner routes have no retry policy, the `ext_proc` is called once per request, and the Tunnel does not retry a refused CONNECT. The relay's attempts at several upstreams for one query are one decision.
- **Gateway replicas**: each decision is made by exactly one replica, the one holding the tunnel, and only it writes the event (`instance` names it). All events of one tunnel come from the same replica. A consumer counts the union of every replica's stream; reading a single pod (`kubectl logs deploy/boxe-egress` picks one) misses decisions.
- **Crash windows**: if `boxe-extproc` dies after writing an allow event and before Envoy receives the answer, Envoy denies the same CONNECT or request with `extproc_unavailable` too: two events with the same `tunnel_id` (and `request_id`), of which the later deny is what happened. A crash between writing a connection event and recording its offset in the connection log repeats that one event after the restart (same `tunnel_id`, same `time`). Nothing is lost while the pod lives.
- **Ingress**: each Caller request is one decision and one `ingress` event, by the replica that received it, with its own `request_id` (the gateway's, returned to the Caller as `x-request-id`). The gateway never retries a request or a CONNECT. An allow decided just before `boxe-ingress-extproc` dies still gets its event when it is back (Envoy's delivery record is on the `emptyDir`); if it dies before answering, Envoy refuses the request with `extproc_unavailable`. A crash between writing an allow event and recording its offset repeats that event (same `request_id`).
- **Suppressed events**: past a Sandbox's event budget a decision's event is replaced by a count in a summary (below); the decision is still made, counted in metrics, and, if a deny, enforced.

## Fields

### Always present

| Field | Type | Value |
|---|---|---|
| `time` | string | RFC 3339 UTC with milliseconds, the moment of the decision (for `connection`, the connection's start, when its chain was selected) |
| `level` | string | `INFO` |
| `msg` | string | `boxe.decision` |
| `schema` | integer | `1` |
| `component` | string | `egress-gateway`, `dns-relay`, `ingress-delivery` or `ingress-gateway` |
| `instance` | string | Emitting pod's name |
| `stage` | string | `connect`, `connection`, `request`, `dns`, `delivery` or `ingress` |
| `decision` | string | `allow` or `deny`: what actually happened |
| `reason` | string | One value from the [reason table](#reasons) |
| `mode` | string | `Audit` when the deciding rule belongs to an accepted Audit policy: an allowed connection, request or DNS answer, or a would-deny request. `Enforce` otherwise, including every denial |
| `would_deny` | boolean | Only on a `request` event with `mode: Audit`, and only `true`: no route of the Audit rules deciding the host allowed the request, so Enforce would have denied it. `decision` is then `allow`, `reason` is the deny reason (`route_not_matched` or `path_not_canonical`) and `rule` is as for that reason. No credential is applied to such a request. Absent otherwise |

### Identity

| Field | Type | Present | Value |
|---|---|---|---|
| `sandbox.spiffe_id` | string | when the Sandbox is authenticated: every stage, except `connect` refusals at tunnel steps 2–11 and `delivery` refusals at delivery steps 2–9; for `ingress`, once the target resolved (gateway step 7) | Sandbox SPIFFE ID. For `delivery`, the target Sandbox as verified against the node's live objects; for `ingress`, the target Sandbox as resolved from the gateway's caches |
| `sandbox.namespace` | string | with `sandbox` | Namespace (the Team) |
| `sandbox.name` | string | with `sandbox` | Identity name: claim name, or Sandbox name if no claim |
| `sandbox.sandbox_name`, `sandbox.sandbox_uid` | string | with `sandbox` | Sandbox object name and UID |
| `sandbox.pod_uid` | string | with `sandbox` | Pod UID |
| `sandbox.claim_uid` | string | with `sandbox`, if claimed | Claim UID |
| `peer.uri_san` | string | `connect` refusals at steps 2–11 | The URI SAN as presented. **Unverified**: from a certificate that chained but has not passed, or failed, the later checks |
| `peer.cert_sha256` | string | `connect` refusals at steps 2–11 | Hex SHA-256 of the leaf's DER |
| `node` | string | `dns`, `delivery` | The relay's or the delivering node's name |
| `peer.spiffe_id` | string | `delivery` | The verified SPIFFE ID of the delivery listener's client (the Ingress Gateway) |
| `target.namespace`, `target.sandbox_name`, `target.sandbox_uid`, `target.pod_uid` | string | `delivery` refusals at delivery steps 2–9, each when the request carried it well-formed | The target as the gateway named it. **Unverified**: a refused target is never reported as `sandbox` |
| `delivery_id` | string | `delivery`; `ingress` allows whose CONNECT got an answer | Node-generated identifier of the CONNECT stream (`d-` and 16 hex digits), also returned to the gateway as `boxe-delivery-id` |
| `delivery_status` | integer | `ingress` allows whose CONNECT got an answer | The node's `:status` on the CONNECT (`200` delivered; otherwise the node refused, and its `delivery` event says why) |
| `caller.kind` | string | `ingress`, once the Caller is authenticated; for People also on `login_callback` and `session_started` | `service`, `sandbox` or `person` |
| `caller.spiffe_id` | string | with `caller`, kinds `service` and `sandbox` | The verified Caller: the component certificate's SPIFFE ID, or the Sandbox Token's `sub` |
| `caller.issuer`, `caller.subject`, `caller.username` | string | with `caller`, kind `person` (`username` only when derived) | The Person's `iss`, `sub`, and the Kubernetes username derived as the API server would |
| `caller.namespace`, `caller.sandbox_name`, `caller.sandbox_uid`, `caller.pod_uid` | string | with `caller`, kind `sandbox` | The live calling Sandbox the token resolved to |
| `peer.uri_san`, `peer.cert_sha256` | string | `ingress` refusals `certificate_invalid` | The refused client certificate, unverified |

For `connect` refusals at steps 2–11 the certificate's claims are recorded under `peer` and `sandbox` is omitted: a refused certificate is never reported as an authenticated identity. The DNS relay knows the Sandbox from the listener's registration and always sets `sandbox`.

### Decision

| Field | Type | Present | Value |
|---|---|---|---|
| `verdict` | string | `connection`, `request` | The host verdict: `Inspect`, `Passthrough` or `Deny` (`Deny` when no rule covers the host). Cleartext HTTP matched by an `http` rule is `Inspect` |
| `policy.namespace`, `policy.name` | string | when a policy rule decided | The Egress Policy (for `ingress`, the IngressPolicy) that holds the rule |
| `rule.index` | integer | with `policy` | Zero-based index in that policy's `spec.rules` |
| `rule.type` | string | with `policy`, egress stages only | `https`, `http` or `tlsPassthrough`. `ingress` events have no `rule.type` |
| `rule.host` | string | with `policy`, egress | The `hosts` entry that matched, as written (`*.github.com`) |
| `rule.from_index`, `rule.kind` | integer, string | with `policy`, `ingress` | The matching `from` entry: its index in the rule and its kind (`spiffeIDs`, `sandboxes`, `creator`, `groups`, `emails`) |
| `policy.rejected` | boolean | when the host is denied because a policy is rejected | `true` |
| `tunnel_id` | string | gateway stages | Gateway-generated identifier of the CONNECT stream, shared by all events inside one tunnel: Envoy's stream ID of the CONNECT. Never taken from the Guest |
| `request_id` | string | `request`, `ingress` | Gateway-generated per request: Envoy's stream ID of the inner request. Never the Guest's (or Caller's) `x-request-id`, which the gateway drops |
| `node` | string | `ingress` allows | The target pod's node, delivered to |

The decision function returns the policy, rule index, rule type and matched host entry with every allow, so these can be filled. For a request decided by routes the rule is the one whose route matched; on `route_not_matched` and `path_not_canonical` it is the first rule covering the host, with `policy.rejected` absent. For connection-stage events, which Envoy decides from the xDS-pushed server-name table, the connection log carries the policy key, server name and dialed port, and `boxe-extproc` re-decides them against the compiled policy the key names (kept for 24 hours after its last use, so a connection that outlives a policy change still gets its rule).

### Destination and request

| Field | Type | Present | Value |
|---|---|---|---|
| `destination.authority` | string | gateway stages, `delivery` | The CONNECT `:authority`: the IP and port the Guest dialed; for `delivery`, `<podUID>:<port>` as the gateway sent it |
| `destination.host` | string | `connection`, `request`, `dns`, `ingress` | The name decided on: TLS server name, HTTP `Host` without port, or DNS query name, lower-cased, without a trailing dot; for `ingress`, the ingress hostname from `:authority` |
| `destination.port` | integer | gateway stages, `delivery` (when well-formed), `ingress` (once the hostname parsed: the Sandbox port in it) | The dialed port; for `delivery`, the Sandbox port. Envoy's `extproc_unavailable` CONNECT event has it only when `:authority` is a canonical IPv4 `a.b.c.d:port` |
| `destination.sni` | string | TLS connections, `ingress` | The server name from the ClientHello, when there was one |
| `destination.transport` | string | `connection`, `request` | `tls` or `cleartext` |
| `request.method` | string | `request`, `ingress` | HTTP method |
| `request.path` | string | `request`, `ingress` | The path **without query string or fragment**, as received (not normalised) |
| `request.path_truncated` | boolean | `request`, when cut | `true` if `path` was cut to 2048 bytes |
| `request.query_present` | boolean | `request`, `ingress` | Whether the request had a query string (its `:path` contains `?`) |
| `request.upgrade` | string | `request`, upgrade handshakes | The `Upgrade` token, lower-cased (`websocket`) |
| `dns.qname` | string | `dns` | Same as `destination.host` |
| `dns.qtype` | string | `dns` | Mnemonic (`A`, `AAAA`, `HTTPS`), or `TYPE<n>` |
| `dns.qclass` | string | `dns` | `IN`, or `CLASS<n>` |
| `dns.transport` | string | `dns` | `udp` or `tcp` |
| `dns.rcode` | string | `dns` | The rcode returned to the Guest (`NOERROR`, `NXDOMAIN`, `REFUSED`, `SERVFAIL`, `FORMERR`; an upstream's other rcodes as `NOTIMP`, `YXDOMAIN` and so on, or `RCODE<n>`). Omitted when the relay sent nothing: a message too short for a header, or with the response bit set |

### Credentials

Present on a `request` event when the request was allowed by the policy and the allowing rule carries `effects`. Absent on every request the policy denies, so a route denial never names a credential.

| Field | Type | Value |
|---|---|---|
| `credential.type` | string | `replaceHeaders`, `resignAwsSigV4` or `sandboxToken` |
| `credential.headers` | object | `replaceHeaders` only: one entry per header of the effect, keyed by the header name lower-cased (for example `credential.headers.x-api-key`), each as below |
| `credential.headers.<h>.credential_uri` | string | A `credentialUri` entry's URI, as written (a reference, never a value) |
| `credential.headers.<h>.provider` | string | That URI's host: the provider it was routed to, or would have been |
| `credential.headers.<h>.audience`, `.expiration_seconds` | string, number | A `sandboxJwt` entry's token audience and lifetime. Never the token |
| `credential.headers.<h>.injected` | boolean | Whether this header was replaced. `false` when the request did not carry it (nothing fetched for it), and on any refusal |
| `credential.headers.<h>.cached` | boolean | `sandboxJwt` only, and only `true`: the token came from the gateway's cache |
| `credential.headers.<h>.failure` | string | The failure of the entry that refused the request, as `credential.failure` |
| `credential.credential_uri`, `credential.provider` | string | `resignAwsSigV4` only: the effect's URI and its host |
| `credential.header` | string | `sandboxToken` only: `boxe-sandbox-token` |
| `credential.audience` | string | `sandboxToken` only: the token's audience (the install's ingress audience). Never the token |
| `credential.injected` | boolean | Whether any credential was applied: some header replaced, the request re-signed, or the token attached. `false` on an allowed request that carried none of the effect's headers (nothing to replace, so nothing injected and no call), and on every refusal |
| `credential.body` | string | `resignAwsSigV4` only, once the Guest's signature parsed: `stream` (a payload hash header: signed from the headers, body not read) or `buffer` (no payload hash: signed over the buffered body) |
| `credential.cached` | boolean | Only `true`: the AWS credentials, the Sandbox Token or a `sandboxJwt` came from the gateway's cache, without a provider or `boxe-identity` call |
| `credential.failure` | string | With `credential_refused`, `credential_unavailable`, `credential_provider_unknown`, `sigv4_invalid` and `body_too_large` only. The provider's `FailureReason` name ([credential provider](credential-provider.md), for example `NAMESPACE_NOT_GRANTED`, `SECRET_NOT_ENABLED` or `VALUE_INVALID`, also when the gateway's own check of a served value refuses it), or the gateway's own: `PROVIDER_REGISTRY_NOT_LOADED` (the gateway has not listed the CredentialProviders yet; 503, no call), `PROVIDER_NOT_REGISTERED` (the URI's host has no valid CredentialProvider; no call), `PROVIDER_RPC_NOT_SERVED` (the provider does not declare the RPC the effect needs; no call), `HEADER_REPEATED` (the request carries one of the effect's headers more than once), `HEADER_TOO_LARGE` (the request's headers would pass Envoy's 60 KiB limit once every credential is written), `PROVIDER_ERROR` (an error with no `FailureReason`: transport failure, the gateway's own deadline), `PROVIDER_NOT_CONFIGURED`, `SANDBOX_IDENTITY_MISSING`. For `resignAwsSigV4` also the gateway's `SIGV4_NO_AUTHORIZATION`, `SIGV4_SIGV4A`, `SIGV4_ALGORITHM`, `SIGV4_MALFORMED_AUTHORIZATION`, `SIGV4_STREAMING_SIGNED`, `SIGV4_PAYLOAD_HASH`, `SIGV4_PRESIGNED`, `SIGV4_HEADER`, `SIGV4_PATH` (including a raw `+` in the query), `SIGV4_HOST_MISMATCH`, `SIGV4_INVALID`, `BODY_TOO_LARGE`. For `sandboxToken` and `sandboxJwt`, `boxe-identity`'s `FailureReason` name ([sandbox token](sandbox-token.md#errors): `POD_NOT_RUNNING`, `SANDBOX_NOT_FOUND`, `SANDBOX_UID_MISMATCH`, `CALLER_NOT_TOKEN_MINTER`, ...) or the gateway's `TOKEN_IDENTITY_MISMATCH` (the minted token names another identity than asked: discarded), `MINTER_ERROR` (no `FailureReason`: transport failure, deadline), `PROVIDER_NOT_CONFIGURED` (no `--identity-addr`) |

## Reasons

A closed set, so it can be a metric label. Adding a reason is a contract change.

**Wire reason and event reason differ for `ingress`.** The gateway answers every refusal between Caller authentication and admission (`sandbox_not_found`, `sandbox_not_claimed`, `binding_ambiguous`, `pod_not_active`, `no_ingress_policy`, `caller_not_allowed`, `ingress_policy_invalid`, `ingress_policy_untrusted`) with `boxe-deny-reason: not_allowed` ([ingress gateway](ingress-gateway.md#what-the-gateway-checks-on-every-request)); the event, log line and `boxe_decisions_total` carry the precise reason below. `not_allowed` is a wire reason only, never an event reason. For every other stage and reason, the `boxe-deny-reason` a client sees is the event's reason.

| Reason | Stage | Decision | Meaning |
|---|---|---|---|
| `connect_accepted` | connect | allow | Tunnel steps 2–13 passed: the tunnel is open, its inner connection is decided next |
| `delivery_accepted` | delivery | allow | [Delivery](ingress-delivery.md) steps 2–12 passed: the node is connected to the Sandbox's port |
| `delivery_malformed` | delivery | deny | Delivery step 2 |
| `pod_not_on_node` | delivery | deny | Delivery step 4: no such pod on this node |
| `sandbox_not_registered` | delivery | deny | Delivery step 10, or the registration changed before the dial |
| `port_not_exposed` | delivery, ingress | deny | Delivery step 11: not a declared TCP `containerPort`; for `ingress`, gateway step 9 (the same function) |
| `sandbox_unreachable` | delivery, ingress | deny | Delivery step 12: the Guest's port refused or did not answer; for `ingress`, gateway step 10: no address for the pod's node |
| `connect_malformed` | connect | deny | Tunnel step 2 |
| `certificate_invalid` | connect, ingress | deny | Step 3; for `ingress`, a client certificate that is not a component certificate of this trust domain |
| `identity_state_unknown` | connect, delivery, ingress | deny | Step 4; for `delivery` and `ingress`, the same check in [delivery](ingress-delivery.md) and [gateway](ingress-gateway.md) order (for `delivery`, also while `boxe-node`'s view of the API is stale) |
| `sandbox_not_found` | connect, delivery, ingress | deny | Steps 5, 10; for `delivery`, the same check in [delivery](ingress-delivery.md) order; for `ingress`, the hostname names no Sandbox of its form |
| `sandbox_uid_mismatch` | connect, delivery | deny | Step 6; for `delivery`, the same check in [delivery](ingress-delivery.md) order |
| `pod_not_found` | connect | deny | Step 7 |
| `pod_uid_mismatch` | connect, delivery | deny | Step 8; for `delivery`, the same check in [delivery](ingress-delivery.md) order |
| `pod_not_active` | connect, delivery, ingress | deny | Step 9; for `delivery` and `ingress`, the same check in their order |
| `sandbox_not_claimed` | connect, delivery, ingress | deny | Step 10; for `delivery` and `ingress`, the same check in their order (for `ingress`, before the engine) |
| `binding_ambiguous` | connect, delivery, ingress | deny | Step 10; for `delivery` and `ingress`, the same check in their order |
| `claim_mismatch` | connect | deny | Step 11 |
| `policy_unknown` | connect, connection, request, dns, ingress | deny | The effective policy could not be determined: `503` at connect and ingress, `403` at request. The relay answers `SERVFAIL`; it does so for every name while `boxe-node`'s view of the API is stale (no watch or heartbeat success for 30 s) |
| `extproc_unavailable` | connect, request, ingress | deny | Envoy could not reach the `ext_proc` or it timed out (emitted by Envoy's access log; `sandbox` omitted, `peer` set when known) |
| `no_egress_policy` | connect, dns | deny | No Egress Policy selects the Sandbox. The relay answers `NXDOMAIN` |
| `rule_matched` | connection, request, ingress | allow | A rule covers the host and port, and for a request a rule of that host allows it: it has no `routes`, or one of its routes matches the method and path. `rule` names that rule. For `ingress`: an Ingress Rule allows the Caller on the port and every gateway check passed |
| `not_covered` | connection, request | deny | No rule covers the host and port for this transport |
| `policy_rejected` | connection, request, dns | deny | The host is covered only by rejected (conflicting) policies. The relay answers `NXDOMAIN` |
| `sni_missing` | connection | deny | TLS with no server name |
| `protocol_unsupported` | connection | deny | Neither TLS nor HTTP |
| `host_sni_mismatch` | request, ingress | deny | Inspected request whose `Host` differs from the server name: `403` at request, `421` at ingress |
| `request_malformed` | request, ingress | deny | No `Host`, or a CONNECT or other request the gateway never forwards: `403` at request, `400` at ingress |
| `host_unknown` | ingress | deny | The hostname is not one of the [scheme](ingress-gateway.md#hostnames) |
| `caller_unauthenticated` | ingress | deny | No credential (and not a browser navigation, with People configured) |
| `login_required` | ingress | deny | People: a browser navigation without a valid session, answered with `302` to the issuer (nothing forwarded) |
| `login_callback` | ingress | deny | People: the callback on the login host completed, `302` to the Sandbox hostname's landing path |
| `session_started` | ingress | deny | People: the landing path set the session cookie, `302` back to the page |
| `login_failed` | ingress | deny | People: the callback or landing refused (state, code exchange, ID token, nonce, ticket, login binding) |
| `session_invalid` | ingress | deny | People: a session cookie that does not open for this hostname (another hostname's, forged), or more than one |
| `session_expired` | ingress | deny | People: a session cookie past its lifetime |
| `person_token_invalid` | ingress | deny | People: a bearer token that does not verify, or more than one `Authorization` |
| `person_token_expired` | ingress | deny | People: a bearer token past `exp` |
| `person_token_wrong_audience` | ingress | deny | People: a bearer token for no configured audience |
| `oidc_unavailable` | ingress | deny | People: the issuer's discovery document was never loaded |
| `caller_ambiguous` | ingress | deny | More than one of the gateway's credentials (a client certificate, a Sandbox Token, a session cookie) |
| `token_invalid` | ingress | deny | A Sandbox Token that does not verify (format, signature, unknown key, issuer, lifetime, claims, a `sub` inconsistent with its Sandbox claim), or more than one |
| `token_expired` | ingress | deny | A Sandbox Token past `exp` |
| `token_wrong_audience` | ingress | deny | A Sandbox Token whose `aud` is not the gateway's (`boxe-ingress`) |
| `token_keys_unavailable` | ingress | deny | The issuer's keys were never loaded |
| `caller_sandbox_not_found` | ingress | deny | The token's Sandbox no longer exists |
| `caller_sandbox_uid_mismatch` | ingress | deny | The token's Sandbox, or its claim, was re-created under the same name |
| `caller_sandbox_no_identity` | ingress | deny | The token's Sandbox has no pod, or its binding is not `Claimed`/`Direct` and active |
| `no_ingress_policy` | ingress | deny | No IngressPolicy selects the target |
| `caller_not_allowed` | ingress | deny | Policies select the target, but no rule names the port with an entry matching the Caller |
| `ingress_policy_invalid` | ingress | deny | As `caller_not_allowed`, and a policy that may select the target is invalid |
| `ingress_policy_untrusted` | ingress | deny | The CRD skew guard: the IngressPolicy cache is not shown to be decoded under the CRD's current schema, so no policy is read and every request whose target resolved is refused, whatever the policies say. The IngressPolicy LIST the gate last saw lacked an intact IngressPolicy schema sentinel (missing, or a field pruned or altered: the CRD is older than, or stripped of, a field this build knows), the cached sentinel was deleted or pruned by a watch event, the watch was opened under an older CRD generation, or the CRD is gone; also a cache that stops being readable between gateway steps 6 and 8. `boxe-ingress` is not ready meanwhile |
| `route_not_matched` | request | deny (allow, with `would_deny`, in Audit) | The host is inspected (`verdict: Inspect`) but no route of the rules naming it matches the method and path, including `routes: []`; also a `TRACE` or `CONNECT` (any case) on a host whose rules carry a credential, even rules with routes omitted. `rule` is the first rule (policy, then rule order) covering the host |
| `path_not_canonical` | request | deny (allow, with `would_deny`, in Audit) | The host's rules have routes and the path is one an upstream could read differently from the matcher: an encoded `/`, `\`, `.`, `;`, `%` or control byte, a malformed escape, a dot segment, an empty segment other than one trailing slash, a byte outside RFC 3986 pchar (non-ASCII, `\`, space), or not starting with `/`. Denied, never normalised. `rule` as for `route_not_matched` |
| `credential_refused` | request | deny | The policy allowed the request but its rule's credential cannot be served for this Sandbox: the provider refused it (not granted, not found, not labelled, invalid value: a 403 code), `boxe-identity` cannot mint for it now, or the gateway did (`HEADER_REPEATED`, `HEADER_TOO_LARGE`, `PROVIDER_RPC_NOT_SERVED`). The Guest gets 403 and the request is not forwarded. `verdict: Inspect`, `rule` is the allowing rule, `credential.failure` says why |
| `credential_provider_unknown` | request | deny | The allowing rule's `credentialUri` names a host no valid CredentialProvider registers. 403, not forwarded, no provider called; `credential.failure` is `PROVIDER_NOT_REGISTERED`. Logged at error level: a policy naming a provider this install lacks |
| `credential_unavailable` | request | deny | As `credential_refused`, for a provider that is unavailable, timed out, refused the gateway as caller (`CALLER_NOT_EGRESS_GATEWAY`, a deployment fault) or is not configured. The Guest gets 503 and the request is not forwarded |
| `sigv4_invalid` | request | deny | A `resignAwsSigV4` rule allowed the request but the gateway cannot re-sign it faithfully: `internal/sigv4` refused the Guest's signature (missing or malformed `Authorization`, SigV4A, chunk-signed upload, presigned URL, raw `+` in the query, a credential scope that does not belong to the host or the rule's endpoint). The Guest gets 400 and nothing is forwarded or fetched; `credential.failure` names the rule |
| `body_too_large` | request | deny | A `resignAwsSigV4` request without a payload hash header whose body passes the buffer cap (`--sigv4-body-limit`, 1 MiB by default): 413, not forwarded. Written by `boxe-extproc` when `Content-Length` says so before any provider call, otherwise by Envoy's access log when its buffer overflows (then without `sandbox`, like `extproc_unavailable`) |
| `ingress_rate_limited` | request | deny | A `sandboxToken` rule allowed the request, but the Sandbox (`sandbox` names it) has opened too many *new* ingress hostnames on this gateway replica. 429 with `Retry-After: 10`, before any token is minted or any connection to `boxe-ingress` made; whether the target exists is never asked. Counted in `boxe_egress_ingress_hosts_total{result="rate_limited"}` |
| `ingress_host_invalid` | request | deny | A `sandboxToken` rule's wildcard allowed a name in the ingress domain that is not a hostname of its scheme (by syntax alone). 403, no token minted |
| `ingress_token_required` | request | deny | A guard the compiler makes unreachable: an ingress hostname allowed by a rule without `sandboxToken`, or a `sandboxToken` rule on another host. 403, logged at error level |
| `ingress_unavailable` | request | deny | An allowed request to an ingress hostname that never reached `boxe-ingress` (unreachable, or the TLS handshake refused, for example a hostname its minter would not certify yet). 503 with `boxe-deny-reason: ingress_unavailable`, the same whether or not the target exists. Written by Envoy's access log (without `sandbox`; `tunnel_id` joins it), after the request's `rule_matched` allow event with the same `request_id` |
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

Credential URIs (`credential.headers.<h>.credential_uri`, `credential.credential_uri`) and token audiences are what is logged instead.

Guest-controlled strings (`destination.host`, `request.path`, `dns.qname`, `peer.uri_san`) are logged because they are the point of the record, and are hostile: producers replace invalid UTF-8 with U+FFFD, cap names at 253 bytes and paths at 2048, and rely on JSON encoding for escaping. Consumers must not interpret them. A path can still carry data the Guest chose to put in it; that is an accepted residual risk: allowed destinations are exfiltration channels ([security](../../security.md)).

## Event budget

A Guest decides how many decisions it causes (every DNS query is an event), so each producer process gives every Sandbox a token bucket of events: `-event-rate` per second sustained (default 100) with a burst of `-event-burst` (default 1000), on `boxe-extproc` and `boxe-node` alike. Events with no authenticated Sandbox (CONNECT refusals at steps 2–11, delivery refusals at steps 2–9) share one bucket; `ingress` events spend the target Sandbox's bucket (those without a resolved target share one); ingress delivery has its own buckets, separate from the relay's in the same `boxe-node`; past 65536 (gateway) or 4096 (relay) Sandboxes, new ones share an overflow bucket.

- Allows and denies spend the same budget; nothing is sampled or preferred, so a flood of denials cannot keep later allows from being logged indefinitely, and the reverse.
- A decision whose bucket is empty is still made and enforced and still counted in `boxe_decisions_total`; its event is not written. It is counted in `boxe_decision_events_suppressed_total` and in the Sandbox's next summary, so a suppressed deny is never silent.
- Every `-event-summary-interval` (default 10 s), and at shutdown, each bucket that suppressed something writes one summary record and starts a new window:

```json
{"time":"2026-11-28T10:15:12.000Z","level":"WARN","msg":"boxe.decision.suppressed","schema":1,"component":"dns-relay","instance":"boxe-node-dddps","sandbox":{"spiffe_id":"spiffe://boxe.local/ns/research/sandbox/alice-1","namespace":"research","name":"alice-1","sandbox_name":"coding-dcxp8","sandbox_uid":"7307c1a2-5d0e-4b8e-9a51-0c8f2f6d1e01","pod_uid":"7d32a9b4-1f6c-4e2a-8b3d-2a6c9e0f4b12"},"window_start":"2026-11-28T10:15:02.118Z","window_end":"2026-11-28T10:15:11.940Z","suppressed":4210,"counts":[{"stage":"dns","decision":"allow","reason":"name_covered","count":10},{"stage":"dns","decision":"deny","reason":"name_not_covered","count":4200}]}
```

  `sandbox` is the first suppressed event's (absent for the shared and overflow buckets); `window_start` and `window_end` are the first and last suppressed decision; `counts` is by stage, decision and reason. A summary is not a decision event (its `msg` differs) and carries no Guest-controlled string.
- Envoy's own `extproc_unavailable` events have no budget: they happen only while the `ext_proc` is down.

The budget bounds log volume per Sandbox and producer instance, not decisions: an operator who needs every event raises or disables it (`-event-rate=0`).

## Metrics

Derived in-process from the same records, labelled only by bounded fields, never by host, path, name or Sandbox. `boxe-extproc` and `boxe-ingress-extproc` serve them on `:9091/metrics`, `boxe-node` on `:9465/metrics` (the node's address; DNS relay and ingress delivery share `boxe_decisions_total`, told apart by `component`); Envoy's own stats stay on `:15021/stats/prometheus`.

| Metric | Labels | Counts |
|---|---|---|
| `boxe_decisions_total` | `component`, `stage`, `decision`, `reason`, `verdict`, `mode` | Every decision, whether or not its event was written. Envoy's `extproc_unavailable` decisions are counted by `boxe-extproc` from the connection log once it runs again |
| `boxe_decision_events_suppressed_total` | `component`, `stage`, `decision`, `reason` | Events the budget did not write |
| `boxe_decision_event_summaries_total` | `component` | Summary records written |
| `boxe_decision_event_write_errors_total` | `component` | Events that could not be encoded or written |
| `boxe_egress_connection_records_total` | `result`: `event`, `counted`, `ignored`, `malformed` | Records read from Envoy's connection log |
| `boxe_egress_connection_log_lag_bytes` | | Connection log not yet turned into events |
| `boxe_egress_connection_rule_unrecovered_total` | | Allowed connections whose policy key had expired, so `policy` and `rule` are omitted |
| `boxe_credential_fetches_total` | `result`: `ok`, a provider `FailureReason` name, an identity `FailureReason` name (`sandboxToken`, `sandboxJwt`), `PROVIDER_ERROR`, `PROVIDER_NOT_CONFIGURED`, `PROVIDER_REGISTRY_NOT_LOADED`, `PROVIDER_NOT_REGISTERED`, `PROVIDER_RPC_NOT_SERVED`, `HEADER_REPEATED`, `HEADER_TOO_LARGE`, and for `resignAwsSigV4` the gateway's `SIGV4_*`, `BODY_TOO_LARGE`, `SANDBOX_IDENTITY_MISSING` | Credential Provider and token calls by `boxe-extproc`, and the requests refused before (`HEADER_REPEATED`, `PROVIDER_REGISTRY_NOT_LOADED`, `PROVIDER_NOT_REGISTERED`, `PROVIDER_RPC_NOT_SERVED`) or after (`HEADER_TOO_LARGE`) a call. `CALLER_NOT_EGRESS_GATEWAY` is its own series: a deployment fault, also logged at error level |
| `boxe_egress_ingress_hosts_total` | `result`: `repeat`, `new`, `rate_limited`, `refused` | Requests to ingress hostnames checked by the per-Sandbox new-hostname limit, per replica |
| `boxe_egress_ingress_limiter_sandboxes` | | Gauge: Sandboxes the limit tracks on this replica |
| `boxe_credential_fetch_duration_seconds` | `outcome`: `ok`, `403`, `503` | Histogram of Credential Provider call durations |
| `boxe_egress_policies` (`boxe-controller`, `:9091/metrics`) | `state` (`accepted`, `rejected`), `reason` (`Accepted`, `Conflict`, `Invalid`), `mode` | Gauge: EgressPolicies by their Accepted condition, as of the last trusted round |
| `boxe_egress_policy_crd_schema_outdated` (`boxe-controller`) | | Gauge: 1 while the EgressPolicy CRD's schema revision is outdated, missing or unreadable: the gateway denies everything and the controller writes no status, else 0 |
| `boxe_egress_policy_schema_sentinel_invalid` (`boxe-controller`) | | Gauge: 1 while the schema sentinel is missing or pruned: the gateway denies everything and the controller writes no status, else 0 |
| `boxe_ingress_policy_schema_sentinel_invalid` (`boxe-controller`) | | Gauge: 1 while the IngressPolicy schema sentinel is missing or pruned: `boxe-ingress` refuses every request as `ingress_policy_untrusted` and the controller writes no IngressPolicy status, else 0 |
| `boxe_ingress_delivery_records_total` | `result`: `event`, `counted`, `ignored`, `malformed` | Records read from Envoy's delivery log (`boxe-ingress`) |
| `boxe_ingress_delivery_log_lag_bytes` | | Delivery log not yet turned into events |
| `boxe_ingress_delivery_open_streams` | | Delivered streams `boxe-node` holds open now |
| `boxe_ingress_delivery_handshake_failures_total` | | TLS handshakes refused on `boxe-node`'s delivery listener (not decisions) |
| `boxe_node_api_stale` | | Gauge: 1 while `boxe-node`'s view of the API is stale (the DNS relay answers `SERVFAIL` and delivery refuses), else 0 |
| `boxe_node_policy_narrowings_total` | | Narrowings of a Sandbox's Egress Policy `boxe-node` detected ([tunnel to gateway](tunnel-to-gateway.md#policy-narrowing-resets-tunnels)) |
| `boxe_node_tunnel_policy_resets_total` | `phase`: `narrowed`, `window` | Tunnels reset because their Sandbox's policy narrowed |

An Audit would-deny is counted in `boxe_decisions_total` as `decision="allow"`, `mode="Audit"`, with its deny reason.

## Example

```json
{"time":"2026-11-28T10:15:02.118Z","level":"INFO","msg":"boxe.decision","schema":1,"component":"egress-gateway","instance":"boxe-egress-7c9d-x2k4p","stage":"request","decision":"allow","reason":"rule_matched","mode":"Enforce","verdict":"Inspect","sandbox":{"spiffe_id":"spiffe://boxe.local/ns/research/sandbox/alice-1","namespace":"research","name":"alice-1","sandbox_name":"coding-dcxp8","sandbox_uid":"7307c1a2-5d0e-4b8e-9a51-0c8f2f6d1e01","pod_uid":"7d32a9b4-1f6c-4e2a-8b3d-2a6c9e0f4b12","claim_uid":"c1a1e5f0-3b7d-4c2e-9f8a-5d6b7c8d9e03"},"policy":{"namespace":"research","name":"coding-agent"},"rule":{"index":4,"type":"https","host":"pypi.org"},"tunnel_id":"t-5f0c2a","request_id":"r-91be44","destination":{"authority":"151.101.0.223:443","host":"pypi.org","port":443,"sni":"pypi.org","transport":"tls"},"request":{"method":"GET","path":"/simple/requests/","query_present":false}}
```
