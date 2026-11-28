# Tunnel to gateway

The connection from a Sandbox's Tunnel on the node to the Egress Gateway: one mTLS HTTP/2 CONNECT stream per Guest TCP connection, authenticated by the Sandbox Certificate. Substrate's `docs/guides/network-egress.md` is the model; P0.6 proved the gateway side on stock Envoy v1.39.5.

| Side | Who | Role |
|---|---|---|
| Client | Tunnel in `boxe-node` (P1.7) | Accepts redirected Guest connections ([node listeners](node-listeners.md)) and opens a CONNECT stream for each |
| Server | `boxe-egress` (P1.9): Envoy listener `egress`, `ext_proc` in egress mode | Verifies the certificate and the live Sandbox, answers the CONNECT, then classifies and polices the bytes inside |

Only TCP goes through the tunnel. DNS is answered on the node by the relay.

## Transport

| Item | Value |
|---|---|
| Address | Egress gateway address, default `boxe-egress.boxe-system.svc:8443` |
| TLS | 1.3 only |
| ALPN | Client offers `h2` only. Server's egress listener speaks HTTP/2 only (`codec_type: HTTP2`); HTTP/1.1 CONNECT is not part of the contract |
| SNI | The host part of the gateway address. Informational: neither side authorises on it |
| Server certificate | `boxe-egress`'s [component certificate](component-certificate.md). The Tunnel verifies the chain against the component trust bundle and requires the SPIFFE ID `spiffe://<td>/ns/<install-ns>/sa/boxe-egress` (`boxe-node -egress-gateway-id` replaces this ID only to point the Tunnel at a test gateway) |
| Client certificate | The Sandbox's current [Sandbox Certificate](sandbox-certificate.md) chain. Required: the listener sets `require_client_certificate` and trusts only the Sandbox identity trust bundle. No other CA, in particular not the component CA |

A TLS failure (no client certificate, a chain that does not verify, expired, wrong server identity, ALPN other than `h2`) ends the connection with a TLS alert and no HTTP exchange. The Tunnel resets the Guest connections waiting on it.

## Connections and streams

- An HTTP/2 connection carries the streams of **one Sandbox under one certificate**. The Tunnel keys its connections by (Sandbox UID, pod UID, certificate serial) and never puts another Sandbox's stream, or a stream under another certificate, on a connection. In Go this means one HTTP/2 client per (registration, certificate), not one shared transport with `GetClientCertificate`: a shared transport pools by authority and would mix Sandboxes.
- One stream per Guest TCP connection. When a connection reaches the server's `SETTINGS_MAX_CONCURRENT_STREAMS` (100 in P0.6), the Tunnel opens another connection for the same key.
- After renewal, new streams go on connections made with the new certificate; older connections take no new streams and are closed when their last stream ends.

## The CONNECT request

One HTTP/2 request per stream:

| Pseudo-header | Value |
|---|---|
| `:method` | `CONNECT` |
| `:authority` | The Guest's original destination from `SO_ORIGINAL_DST`, as `<IPv4 dotted quad>:<port>`, for example `203.0.113.10:443` |
| `:scheme`, `:path`, `:protocol` | Absent (classic CONNECT, RFC 9113 §8.5, not extended CONNECT) |

The Tunnel sends no other headers. The gateway ignores any it receives and never uses them for identity or routing.

The Tunnel waits for the response before forwarding any Guest bytes; the Guest's early bytes wait in the socket buffer. If no response arrives within 10 seconds, the Tunnel resets the stream and the Guest connection.

## What the gateway verifies, on every CONNECT

In this order; the first failure decides. Envoy does step 1 in the handshake; the `ext_proc` does the rest on the CONNECT's request headers, before any response.

| # | Check | Refusal |
|---|---|---|
| 1 | TLS: chain to the Sandbox identity trust bundle, within validity | TLS alert |
| 2 | Request: `:method` is `CONNECT`, no `:protocol` or `:path`, `:authority` is IPv4 `a.b.c.d:port` (canonical dotted quad) with port 1–65535. `:scheme` is not checked: Envoy fills it in before the `ext_proc` sees the headers, and its HTTP/2 codec refuses a client CONNECT carrying one | `400`, `connect_malformed` |
| 3 | Certificate: the [validity rules](sandbox-certificate.md#validity-rules-for-a-verifier), and the leaf has not expired at the time of this CONNECT (a long-lived connection can outlive it) | `403`, `certificate_invalid` |
| 4 | The gateway's watch caches of Sandboxes and pods are synced and not failing | `503`, `identity_state_unknown` |
| 5 | A Sandbox `namespace/sandboxName` from the extension exists | `403`, `sandbox_not_found` |
| 6 | Its UID equals `sandboxUID` | `403`, `sandbox_uid_mismatch` |
| 7 | A pod `namespace/sandboxName` exists | `403`, `pod_not_found` |
| 8 | Its UID equals `podUID` | `403`, `pod_uid_mismatch` |
| 9 | The pod's `deletionTimestamp` is unset | `403`, `pod_not_active` |
| 10 | The [binding](sandbox-binding.md) of that pod and Sandbox is `Claimed` or `Direct` | `Unclaimed`: `403`, `sandbox_not_claimed`; `NotSandbox`: `403`, `sandbox_not_found`; `Ambiguous`: `403`, `binding_ambiguous` |
| 11 | The binding's `claimName` and `claimUID` equal the extension's (both empty for `Direct`) | `403`, `claim_mismatch` |
| 12 | The Sandbox's effective Egress Policy can be determined | `503`, `policy_unknown` |
| 13 | At least one Egress Policy selects the Sandbox's `selectionLabels` | `403`, `no_egress_policy` |

There is no cache of verification results beyond the watch caches: steps 3–13 run for every CONNECT, including every CONNECT on an already-verified connection. A certificate of a deleted, re-created or resumed-elsewhere Sandbox therefore stops working as soon as the watch delivers the change.

The full leaf certificate reaches the `ext_proc` through Envoy, not just its URI SAN (P0.6 exposed only `connection.uri_san_peer_certificate`, which lacks the UIDs): a `set_filter_state` entry `dev.boxe.peer_cert` from `%DOWNSTREAM_PEER_CERT%` (URL-encoded PEM) before the `ext_proc` filter, read as attribute `filter_state['dev.boxe.peer_cert']` (P1.9). It carries only Envoy-verified data. Envoy has no formatter for the whole chain, so the `ext_proc` sees the leaf alone; the chain, intermediates included, is step 1.

### Refusal responses

A refusal is a final response on the stream: the status above, header `boxe-deny-reason: <reason>`, and an empty body, followed by end of stream. The gateway opens no upstream connection and emits one [decision event](decision-event.md) (stage `connect`). If the `ext_proc` itself is unreachable or times out, Envoy answers `503` with no `boxe-deny-reason` (`failure_mode_allow: false`, `status_on_error: 503`), and its access log emits the decision event with reason `extproc_unavailable`.

The Tunnel treats every response other than `200` the same way: it resets the Guest connection (TCP RST) and logs the status and reason with the Sandbox's identity. It does not retry: the Guest sees a refused connection and may retry itself.

### Success

`:status 200`, no body framing; from then on DATA frames carry the Guest's bytes in both directions. On success the `ext_proc` returns, as dynamic metadata for Envoy:

- the **verified identity key**: `<spiffeID> <sandboxUID> <podUID>`, which Envoy stores as hashable, `TRANSITIVE` filter state `dev.boxe.identity`;
- the **policy key** of the Sandbox's effective policy, stored as `dev.boxe.policy` and used for chain selection (P0.6);
- the **dialed port** (from `:authority`), stored as `envoy.upstream.dynamic_port` and, hashable and `TRANSITIVE`, as `dev.boxe.connect.port` (the server-name table is per port);
- the **authenticated Sandbox** as the decision event's `sandbox` object in JSON, stored as `dev.boxe.sandbox`, for the events of the later stages.

The `ext_proc` emits one [decision event](decision-event.md) for the accepted CONNECT (stage `connect`, reason `connect_accepted`).

`dev.boxe.connect.authority` holds `:authority`, and `dev.boxe.tunnel_id` Envoy's stream ID of the CONNECT (the `tunnel_id` of the decision events; any `x-request-id` the client sent is removed first), both hashable and `TRANSITIVE`.

## Connection-pool key (the P0.6 trap)

Envoy pools connections to its internal listener and keeps the filter state of the tunnel that opened each one. Every filter-state value that affects routing or identity must be in that pool key, that is hashable and shared `TRANSITIVE`: `dev.boxe.identity`, `dev.boxe.policy`, `dev.boxe.connect.authority`, `dev.boxe.connect.port`, `dev.boxe.sandbox`. P1.9 also puts `dev.boxe.tunnel_id` in it, which is unique per CONNECT, so no internal connection is ever shared between tunnels. The identity value must include the UIDs, not only the SPIFFE ID: a re-created claim of the same name has the same SPIFFE ID, and its tunnels must not ride an internal connection opened under the old Sandbox's state. Anything added later that influences routing, identity or credentials (phase 2 and 3) joins the key the same way.

## Inside the tunnel

After `200` the gateway, not the Tunnel, decides what the bytes may do (architecture section 5 steps 4–7). The contract points both sides rely on:

- The gateway takes the destination host from the TLS server name or the HTTP `Host`, polices it, and dials that **hostname** at the CONNECT's port. It never dials the IP in `:authority`, and never treats the IP as evidence of the name.
- A connection or request refused inside the tunnel ends the stream: an HTTP `403` on inspected or cleartext HTTP requests (to the Guest, as the inner HTTP response), or closing the stream for TLS refused at the ClientHello and for unknown protocols. Each refusal emits one decision event.
- Stream end maps to TCP: the gateway's `END_STREAM` becomes a half-close (`shutdown(SHUT_WR)`) towards the Guest, and the Guest's FIN becomes `END_STREAM`. `RST_STREAM` in either direction becomes a TCP reset on the other side, and a Guest reset becomes `RST_STREAM` (`CANCEL`).
- Policy changes apply to new CONNECTs and new requests; an authorised passthrough connection lasts for that connection.

## Certificate lifecycle on the Tunnel

| Event | Tunnel behaviour |
|---|---|
| Registration with identity, no certificate yet | Accept and reset Guest connections |
| Certificate issued | Start opening tunnels |
| `refresh_after` reached | Renew with a new key ([identity service](identity-service.md#what-the-client-does-with-the-result)); open tunnels are unaffected |
| Renewal succeeded | New streams on new connections; old connections drain |
| Renewal refused with a final reason | Stop new tunnels, reset all open ones, discard key and certificate |
| `not_after` reached without renewal | Stop new tunnels: new Guest connections are reset. Open tunnels are left alone ([identity service](identity-service.md#what-the-client-does-with-the-result)); the gateway checks expiry on every CONNECT |
| Registration removed (pod gone, identity lost, new pod UID on the interface) | Close the listener, reset all open tunnels, discard key and certificate |
| Gateway unreachable, TLS fails, or the connection drops | Reset the affected Guest connections. New Guest connections try a new gateway connection each time; there is no queueing |

## Timeouts

Decision Q39. One idle limit applies to a tunnel, on the CONNECT stream:

| Timer | Value | Effect |
|---|---|---|
| CONNECT stream idle | 1 hour by default, set per install (`stream_idle_timeout` on the `egress_connect` listener in `deploy/boxe/boxe-egress.yaml`) | A tunnel with no bytes in either direction for this long is reset; the Tunnel resets the Guest connection. Bytes in either direction restart the timer |
| Overall tunnel duration | none | A busy tunnel is never cut for its age. Certificate expiry stops new tunnels only (see the certificate lifecycle above) |
| Inner legs (inspected, cleartext) | none | Bounded by the CONNECT stream's idle limit |
| HTTP/2 connection with no tunnels | 30 seconds | Closes an unused connection from a Tunnel; never a quiet tunnel |
| Gateway-internal connection with no tunnel | 30 seconds | Same, for the connection to the internal listener |

Guests that hold connections idle for longer than the limit see a TCP reset and must reconnect, as with any NAT or proxy.

