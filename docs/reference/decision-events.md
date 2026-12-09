---
title: Decision events
weight: 9
description: Structured JSON decision log schema, stages, reasons, HTTP statuses, event budget, and Prometheus metrics.
---

# Decision events

Every enforcement decision (allow or deny) writes one UTF-8 JSON line with `"msg":"boxe.decision"` and `"schema":1` to stdout. No header value, query string, body, credential, token, or key is ever logged (credentials appear by URI only).

## Sources and stages

| `component` | Pod / container | Stages |
|---|---|---|
| `egress-gateway` | `boxe-egress` (`extproc`; Envoy emits `extproc_unavailable` and select `body_too_large`/`ingress_unavailable`) | `connect` (tunnel CONNECT), `connection` (TLS SNI verdict), `request` (HTTP request) |
| `dns-relay` | `boxe-node` | `dns` (DNS query) |
| `ingress-delivery` | `boxe-node` | `delivery` (CONNECT to Sandbox port) |
| `ingress-gateway` | `boxe-ingress` (`extproc`; Envoy emits `extproc_unavailable`) | `ingress` (Caller HTTP request) |

Read across all replicas (`kubectl logs deploy/...` reads only one pod). Guests/Callers also see `boxe-deny-reason` in HTTP responses (except masked `403 not_allowed` ingress refusals — correlate via `x-request-id` ↔ `request_id`).

Example (`request` allow with injected credential):

```json
{"time":"2026-11-28T10:15:02.118Z","level":"INFO","msg":"boxe.decision","schema":1,
 "component":"egress-gateway","instance":"boxe-egress-7c9d5b6f4-x2k4p",
 "stage":"request","decision":"allow","reason":"rule_matched","mode":"Enforce",
 "sandbox":{"spiffe_id":"spiffe://boxe.local/ns/research/sandbox/agent-1","namespace":"research","name":"agent-1",
            "sandbox_name":"agent-1","sandbox_uid":"...","pod_uid":"...","claim_uid":"..."},
 "verdict":"Inspect","policy":{"namespace":"research","name":"model-api"},
 "rule":{"index":0,"type":"https","host":"api.anthropic.com"},
 "tunnel_id":"...","request_id":"...",
 "destination":{"authority":"160.79.104.10:443","host":"api.anthropic.com","port":443,"sni":"api.anthropic.com","transport":"tls"},
 "request":{"method":"POST","path":"/v1/messages","query_present":false},
 "credential":{"type":"replaceHeaders","headers":{"x-api-key":{"credential_uri":"boxe-secret://k8s.boxe.dev/research/model-api/key","provider":"k8s.boxe.dev","injected":true}},"injected":true}}
```

## Schema fields

Keys are `snake_case`; empty fields are omitted. Untrusted strings (`destination.host`, `request.path`, `dns.qname`, `peer.uri_san`) are sanitized (invalid UTF-8 → U+FFFD; hosts ≤253 B, paths ≤2048 B with `request.path_truncated: true`).

| Group | Fields |
|---|---|
| Core (always) | `time` (RFC 3339 UTC ms), `level` (`INFO`), `msg` (`boxe.decision`), `schema` (`1`), `component`, `instance`, `stage`, `decision` (`allow`/`deny`), `reason`, `mode` (`Enforce`/`Audit`), `would_deny` (`true` on Audit would-deny requests) |
| Identity | `sandbox.{spiffe_id,namespace,name,sandbox_name,sandbox_uid,pod_uid,claim_uid}`, `node`; unverified refusals use `peer.{uri_san,cert_sha256}` or `target.{namespace,sandbox_name,sandbox_uid,pod_uid}` (never `sandbox`); `delivery` logs `peer.spiffe_id` |
| Policy / rule | `verdict` (`Inspect`/`Passthrough`/`Deny`), `policy.{namespace,name,rejected}`, `rule.{index,type,host}` (egress/DNS) or `rule.{index,from_index,kind}` (ingress) |
| Correlation | `tunnel_id`, `request_id`, `delivery_id`, `delivery_status` |
| Destination / HTTP / DNS | `destination.{authority,host,port,sni,transport}`, `request.{method,path,path_truncated,query_present,upgrade}`, `dns.{qname,qtype,qclass,transport,rcode}` |
| Caller (`ingress`) | `caller.{kind,spiffe_id,namespace,sandbox_name,sandbox_uid,pod_uid,issuer,subject,username}` |
| Credential (`request` allow/effect) | `credential.{type,injected,cached,failure,credential_uri,provider,body,header,audience,headers.<name>.{credential_uri,provider,audience,expiration_seconds,injected,cached}}` |

## Reasons

### `egress-gateway` (`connect`, `connection`, `request`)

- **`connect`:** `connect_accepted` (allow); denies: `connect_malformed` (400), `certificate_invalid`, `sandbox_not_found`, `sandbox_uid_mismatch`, `pod_not_found`, `pod_uid_mismatch`, `pod_not_active`, `sandbox_not_claimed`, `binding_ambiguous`, `claim_mismatch`, `no_egress_policy` (403); `identity_state_unknown`, `policy_unknown`, `extproc_unavailable` (503).
- **`connection` (TLS):** `rule_matched` (allow); denies (connection closed): `not_covered`, `policy_rejected`, `sni_missing`, `protocol_unsupported`, `policy_unknown`.
- **`request`:** `rule_matched` (allow); denies:
  - `403`: `request_malformed`, `policy_unknown`, `host_sni_mismatch`, `not_covered`, `policy_rejected`, `route_not_matched` (or Audit `would_deny`), `path_not_canonical` (or Audit `would_deny`), `credential_refused`, `ingress_host_invalid`, `ingress_token_required`
  - `400`: `sigv4_invalid` · `413`: `body_too_large` · `429`: `ingress_rate_limited` (`Retry-After: 10`) · `500`: `credential_provider_unknown` · `503`: `credential_unavailable`, `ingress_unavailable`, `extproc_unavailable`.

### `dns-relay` (`dns`)

`name_covered` (allow, forwards upstream); denies: `name_not_covered` / `no_egress_policy` / `policy_rejected` (`NXDOMAIN`), `policy_unknown` (`SERVFAIL`), `query_refused` (`REFUSED`), `query_malformed` (`FORMERR`).

### `ingress-gateway` (`ingress`) and `ingress-delivery` (`delivery`)

Pre-admission refusals marked `*` return masked `403 not_allowed` on the wire (exact reason logged; creators see exact reasons):
- **`ingress`:** `rule_matched` (allow); `302` (`login_required`, `login_callback`, `session_started`); `400` (`request_malformed`); `401` (`caller_unauthenticated`, `caller_ambiguous`, `certificate_invalid`, `token_invalid`, `token_expired`, `token_wrong_audience`, `login_failed`, `session_invalid`, `session_expired`, `person_token_invalid`, `person_token_expired`, `person_token_wrong_audience`); `404` (`host_unknown`); `421` (`host_sni_mismatch`); `403` (`caller_sandbox_not_found`, `caller_sandbox_uid_mismatch`, `caller_sandbox_no_identity`, `port_not_exposed`, and masked`*`: `sandbox_not_found`, `sandbox_not_claimed`, `binding_ambiguous`, `pod_not_active`, `no_ingress_policy`, `caller_not_allowed`, `ingress_policy_invalid`, `ingress_policy_untrusted`); `503` (`token_keys_unavailable`, `oidc_unavailable`, `identity_state_unknown`, `policy_unknown`, `sandbox_unreachable`, `extproc_unavailable`). Delivery failure after allow returns `502 delivery_failed`.
- **`delivery`:** `delivery_accepted` (200); `400` (`delivery_malformed`); `403` (`pod_not_on_node`, `pod_uid_mismatch`, `sandbox_not_found`, `sandbox_uid_mismatch`, `pod_not_active`, `sandbox_not_claimed`, `binding_ambiguous`, `port_not_exposed`); `502` (`sandbox_unreachable`); `503` (`identity_state_unknown`, `sandbox_not_registered`).

### Credential failures

Set on `credential.failure` only for gateway-side `resignAwsSigV4` and `sandboxToken` refusals: `SIGV4_*` (`NO_AUTHORIZATION`, `SIGV4A`, `ALGORITHM`, `MALFORMED_AUTHORIZATION`, `STREAMING_SIGNED`, `PAYLOAD_HASH`, `PRESIGNED`, `HEADER`, `PATH`, `HOST_MISMATCH`, `INVALID`), `BODY_TOO_LARGE`, `HEADER_TOO_LARGE`, `SANDBOX_IDENTITY_MISSING`, `TOKEN_IDENTITY_MISMATCH`, `MINTER_ERROR`, `PROVIDER_NOT_CONFIGURED`, or a `boxe-identity` error reason.

## Event budget

Each producer enforces a per-Sandbox token bucket (`--event-rate` default `100`/s, `--event-burst` default `1000`; `0` disables). Over-budget decisions are still enforced and counted in metrics, with a `"msg":"boxe.decision.suppressed"` summary written every `--event-summary-interval` (`10s`) containing counts by `(stage, decision, reason)`. Envoy-emitted events bypass the budget.

## Metrics

All metric labels use bounded enums (never hosts, paths, or Sandbox names). Endpoints: `:9091/metrics` (`boxe-extproc`, `boxe-ingress-extproc`, `boxe-controller`, `boxe-identity`), `:9092/metrics` (`boxe-ingress` `certs`), `:9465/metrics` (`boxe-node`), `:15021/stats/prometheus` (Envoy).

| Group | Metrics |
|---|---|
| Decisions (all enforcers) | `boxe_decisions_total{component,stage,decision,reason,verdict,mode}`, `boxe_decision_events_suppressed_total{component,stage,decision,reason}`, `boxe_decision_event_summaries_total{component}`, `boxe_decision_event_write_errors_total{component}` |
| `boxe-egress` | `boxe_egress_api_stale`, `boxe_egress_connection_records_total{result}`, `boxe_egress_connection_log_lag_bytes`, `boxe_egress_connection_rule_unrecovered_total`, `boxe_credential_fetches_total{result}`, `boxe_credential_fetch_duration_seconds{outcome}`, `boxe_egress_ingress_hosts_total{result}`, `boxe_egress_ingress_limiter_sandboxes` |
| `boxe-ingress` | `boxe_ingress_api_stale`, `boxe_ingress_delivery_records_total{result}`, `boxe_ingress_delivery_log_lag_bytes`, `boxe_ingress_token_keys`, `boxe_ingress_token_key_fetch_errors_total`, `boxe_ingress_certs_{mints_total,cache_hits_total,refusals_total{reason},live_leaves,max_leaves,new_name_rate}` |
| `boxe-node` | `boxe_node_api_stale`, `boxe_node_table_owned`, `boxe_node_pod_interface_bypasses`, `boxe_node_quarantined_interfaces`, `boxe_node_policy_narrowings_total`, `boxe_node_tunnel_policy_resets_total{phase}`, `boxe_ingress_delivery_{handshake_failures_total,open_streams}` |
| `boxe-controller` & `boxe-identity` | `boxe_egress_policies{state,reason,mode}`, `boxe_ingress_policies{state,reason}`, `boxe_egress_policy_{crd_schema_outdated,schema_sentinel_invalid,status_writes_total,status_syncs_total}`, `boxe_ingress_policy_{schema_sentinel_invalid,status_writes_total,status_syncs_total}`, `boxe_sandbox_reconciles_total{result}`, `boxe_identity_token_ready{component}` |

Alerts and runbooks: [Operations](../guides/operations.md).
