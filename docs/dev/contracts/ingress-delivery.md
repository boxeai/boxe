---
title: Ingress delivery
weight: 14
description: The mTLS HTTP/2 CONNECT from the Ingress Gateway to boxe-node, and what the node verifies before it dials a Sandbox's port.
---

# Ingress delivery

The connection from the Ingress Gateway to `boxe-node` on a Sandbox's node, and from there to the Sandbox's port: one mTLS HTTP/2 CONNECT stream per forwarded Caller request (see [ingress gateway](ingress-gateway.md)), authenticated by the gateway's component certificate. It is the only way a new connection reaches a Sandbox ([node listeners](node-listeners.md#ingress-delivery-mark)).

| Side | Who | Role |
|---|---|---|
| Client | `boxe-ingress`: Envoy, after its `ext_proc` (`boxe-ingress-extproc run`) allowed the Caller | Opens a CONNECT naming the target Sandbox and port, on the node the Sandbox's pod runs on |
| Server | Ingress delivery in `boxe-node` (`internal/delivery`) | Verifies the gateway and the target against its own node's live objects, dials the pod's port from a marked socket bound to the pod's interface, splices the stream |

The gateway decides who may reach what; the node decides only whether the named Sandbox is a live, bound Sandbox on this node and the port one it declares. The node never reads the bytes inside the stream, so Caller identity headers and everything else of the Caller's protocol are the gateway's business.

## Why HTTP/2 CONNECT

The same shape as the [tunnel to the egress gateway](tunnel-to-gateway.md), in the other direction, for the same reasons:

- **Any TCP protocol.** A CONNECT stream carries bytes, so HTTP/1.1, HTTP/2, server-sent events, WebSocket upgrades (the upgraded stream is the one CONNECT of its handshake) and anything else the Guest serves pass unchanged; the node needs no HTTP parser and has nothing to strip or rewrite.
- **One connection, many streams.** The gateway keeps a few long-lived mTLS connections per node and multiplexes forwarded requests on them, with per-stream flow control; each stream is its own decision.
- **Envoy is the client with no code.** The HTTP connection manager routes an allowed request to an internal listener whose `tcp_proxy` (`tunneling_config` with `propagate_response_headers`) opens a classic CONNECT; `hostname` and `headers_to_add` are formatter strings that take the `ext_proc`'s dynamic metadata. The node's address comes from the `ext_proc` as `envoy.upstream.dynamic_host` through a dynamic forward proxy cluster, and the node is verified by its exact SPIFFE ID. The response headers, `boxe-delivery-id` included, are readable in that `tcp_proxy`'s access log as `%FILTER_STATE(envoy.tcp_proxy.propagate_response_headers:TYPED)%`.
- **Identity on the request, not the connection.** The target is named per stream, so one gateway connection serves every Sandbox on the node, and nothing about one stream can leak into another.

An HTTP reverse proxy on the node would parse, and could rewrite, Caller traffic, and needs special cases for upgrades and streaming; a per-Sandbox port on the node would repeat the Tunnel's port allocation for no gain and still need the identity check.

## Transport

| Item | Value |
|---|---|
| Address | The node's address (`status.hostIP`), port `9444` (`boxe-node -ingress-delivery-listen`, default `$HOST_IP:9444`). Must be outside the listener port range, whose input rule drops everything new not from a Sandbox (`boxe-node` refuses to start otherwise). The gateway finds the node from the Sandbox's pod (`spec.nodeName`, then the Node's `InternalIP`) |
| TLS | 1.3 only |
| ALPN | Client offers `h2`. The server offers only `h2` and fails the handshake on any other outcome, including no ALPN |
| Server certificate | `boxe-node`'s [component certificate](component-certificate.md), `spiffe://<td>/ns/<install-ns>/sa/boxe-node`. The gateway verifies the chain against the component trust bundle and that exact SPIFFE ID; component certificates carry no DNS name, so SNI is informational |
| Client certificate | Required. Must chain to the component trust bundle, with `clientAuth`, and carry exactly the SPIFFE ID `spiffe://<td>/ns/<install-ns>/sa/boxe-ingress` (`boxe-node -ingress-gateway-id` replaces it only for tests). No other component, no Sandbox Certificate, no other CA |
| Handshake timeout | 10 seconds |
| Idle connection | Closed by the node after 5 minutes with no streams |
| Concurrent streams | 1000 per connection (`SETTINGS_MAX_CONCURRENT_STREAMS`) |

Until `boxe-node` has loaded its own component certificate every handshake fails. A TLS failure ends the connection with an alert and no HTTP exchange; it is not a decision and emits no decision event, only `boxe_ingress_delivery_handshake_failures_total` on `boxe-node`'s `/metrics` and a rate-limited warning in its log.

## The CONNECT request

One HTTP/2 request per forwarded Caller request. The gateway sends exactly one HTTP/1.1 request inside it (its internal connection carries one request and is keyed by the request ID), so a stream never carries a second request or a second Caller:

| Field | Value |
|---|---|
| `:method` | `CONNECT` |
| `:authority` | `<podUID>:<port>`: the target pod's `metadata.uid` in canonical form (lower-case UUID) and the Sandbox port, decimal 1–65535 without leading zeros. The pod UID, not an address: the node dials the address it knows for that pod, never one the gateway sends |
| `:scheme`, `:path`, `:protocol` | Absent (classic CONNECT, RFC 9113 §8.5) |
| `boxe-sandbox-namespace` | The Sandbox's namespace (a DNS-1123 label). Exactly once |
| `boxe-sandbox-name` | The agent-sandbox Sandbox object's `metadata.name` (a DNS-1123 subdomain; for a claimed Sandbox, the generated name, not the claim's). Exactly once |
| `boxe-sandbox-uid` | That Sandbox's `metadata.uid` in canonical form. Exactly once |

The gateway takes all four values from its own watch of Sandboxes and pods, never from the Caller. Other request headers are ignored and never used for identity or routing.

## What the node verifies, on every CONNECT

In this order; the first failure decides. Step 1 is the handshake; the rest run on every stream, including every stream on an already verified connection, against `boxe-node`'s own informer caches (pods field-selected to this node, Sandbox metadata) and its registrations ([node listeners](node-listeners.md#registration)). Nothing is cached beyond those.

| # | Check | Refusal |
|---|---|---|
| 1 | TLS: client chain to the component trust bundle, within validity, `clientAuth`, SPIFFE ID exactly the Ingress Gateway's; ALPN `h2` | TLS alert |
| 2 | Request: `:method` `CONNECT`, HTTP/2, no `:protocol` or `:path`, `:authority` as above, the three headers each present once and well-formed | `400`, `delivery_malformed` |
| 3 | The pod and Sandbox caches are synced and their watches not failing (a failed watch counts as failing until an informer event follows it, or for 60 seconds), and `boxe-node`'s view of the API is not stale (every watch established and the node's own Node read successfully within the last 30 seconds) | `503`, `identity_state_unknown` |
| 4 | A pod `namespace/name` exists in this node's cache and its `spec.nodeName` is this node | `403`, `pod_not_on_node` |
| 5 | Its UID equals `:authority`'s pod UID | `403`, `pod_uid_mismatch` |
| 6 | A Sandbox `namespace/name` exists | `403`, `sandbox_not_found` |
| 7 | Its UID equals `boxe-sandbox-uid` | `403`, `sandbox_uid_mismatch` |
| 8 | The [binding](sandbox-binding.md) of that pod and Sandbox is `active` (`deletionTimestamp` unset, phase `Pending` or `Running`) | `403`, `pod_not_active` |
| 9 | The binding is `Claimed` or `Direct` | `Unclaimed`: `403`, `sandbox_not_claimed`; `NotSandbox`: `403`, `sandbox_not_found`; `Ambiguous`: `403`, `binding_ambiguous` |
| 10 | A registration exists for the pod UID, with the binding's pod IP (IPv4) and the same SPIFFE ID, Sandbox UID and claim UID: the node has resolved its interface and its rules are installed | `503`, `sandbox_not_registered` |
| 11 | The port is declared as a TCP `containerPort` of one of the pod's containers (`spec.containers[].ports`; init and ephemeral containers do not count) | `403`, `port_not_exposed` |
| 12 | A TCP connection to the registration's pod IP and the port, from a socket with `SO_MARK` `0x0b0e` bound to the registration's interface (`SO_BINDTODEVICE`), opens within 10 seconds | `502`, `sandbox_unreachable` |

Step 11 keeps the set of reachable ports in the hands of whoever writes the pod template, never a claimer, so a claim cannot open a port. For a boxe Sandbox, `boxe-controller` renders the pod from the Sandbox and its `SandboxClass`, and the declared ports are exactly the Sandbox's own `spec.ports` (at most 16; a `SandboxClass` has no ports). For a hand-written template they are the template's. The gateway's own port check uses the same function, `sandboxport.Exposes`, so the two agree.

Only after step 12 does the node answer. A Sandbox whose registration goes, or changes its pod IP or identity, between the checks and the dial is refused with `sandbox_not_registered` and the new connection reset.

### Refusal responses

A refusal is a final response on the stream: the status above, header `boxe-deny-reason: <reason>`, header `boxe-delivery-id: <id>`, an empty body, then end of stream. No connection to the Sandbox is attempted except at step 12. Each refusal emits one [decision event](decision-event.md) (stage `delivery`). The gateway does not retry a refusal on the node (`max_connect_attempts: 1`); it answers its Caller `502` with `boxe-deny-reason: delivery_failed` for every refusal and for a node it cannot reach, and records the node's status and `delivery_id` in its own event.

### Success

`:status 200` with `boxe-delivery-id`, no body framing; from then on DATA frames carry the bytes between the Caller and the Guest. The node emits one decision event (`delivery_accepted`) when it answers.

The Guest sees a TCP connection from the node's address. It learns who the Caller is only from what the gateway puts inside the stream: the `boxe-caller` header ([ingress gateway](ingress-gateway.md#what-the-guest-receives)).

## Stream ends

| Event | Effect |
|---|---|
| Gateway `END_STREAM` | Half-close towards the Guest (`shutdown(SHUT_WR)`); bytes from the Guest still flow back |
| Gateway `RST_STREAM`, or its connection drops | TCP reset towards the Guest |
| Guest FIN | `END_STREAM` towards the gateway. The stream is then complete: if the gateway is still sending, the node follows with `RST_STREAM(NO_ERROR)` (RFC 9113 §8.1), and stops forwarding to the Guest. A Guest that half-closes and keeps reading is not supported (the Go HTTP/2 server cannot end a response while still reading the request); an HTTP server that sends its response and closes is unaffected |
| Guest reset or read error | `RST_STREAM` towards the gateway |
| Registration removed (Sandbox deleted, pod gone, identity lost) or replaced with another pod IP or identity | Every connection delivered under it is reset, both sides |
| `boxe-node` stops | Every delivered connection is reset |

There is no idle limit on a stream at the node. The Ingress Gateway owns the one idle limit: **3600 s** with no bytes in either direction, set on both of its legs, the Caller-facing `stream_idle_timeout` and the delivery leg's `tcp_proxy` `idle_timeout` (`deploy/charts/boxe/envoy/boxe-ingress/envoy.yaml`, per install; change both together). Past it the gateway resets the stream, which the node sees as `RST_STREAM` and turns into a TCP reset towards the Guest. `boxe-node` reports the streams it holds open as the gauge `boxe_ingress_delivery_open_streams` on its `/metrics`.

## Decision events

Every CONNECT that passed the handshake is one decision and has exactly one event, stage `delivery`, component `ingress-delivery`, written by the `boxe-node` that decided it. See [decision event](decision-event.md) for the fields and reasons. The node does not know the Caller (the gateway does); its event names the gateway (`peer.spiffe_id`), the target, and `delivery_id`, which the gateway logs from the response header to join its own ingress decision with the node's.
