# Credential Provider: `FetchCredential`

| Side | Who |
|---|---|
| Server | A Credential Provider: `boxe-credprovider-k8s` (P2.3); `boxe-credprovider-aws` adds its own reference kind (P3.3) |
| Client | `boxe-egress`'s `ext_proc`, for a request that matched a rule with a credential (P2.4) |
| Definition | [`api/proto/boxe/credprovider/v1/credprovider.proto`](../../api/proto/boxe/credprovider/v1/credprovider.proto), service `boxe.credprovider.v1.CredentialProviderService` |
| Code | `internal/credprovider`: the checks, the refusal statuses, `HTTPStatus` for the gateway |

The gateway never reads a secret store. It sends the provider the rule's secret reference and the Sandbox's SPIFFE ID; the provider decides whether to answer. Every failure denies the request.

## Transport

- gRPC over TLS 1.3. `boxe-credprovider-k8s` listens at `boxe-credprovider-k8s.boxe-system.svc:9443`.
- Both sides present [component certificates](component-certificate.md) and verify the peer against the component trust bundle. The server requires a client certificate; a handshake without one, or with one that does not chain, fails before any RPC (the client sees `UNAVAILABLE` from its own stack).
- The handshake admits any component certificate in the trust domain; which caller may fetch is decided by check 1, so a wrong caller gets `CALLER_NOT_EGRESS_GATEWAY` rather than an opaque handshake failure. Nothing is read from any store before check 1 passes.
- A NetworkPolicy admits the gRPC port only from `boxe-system` pods labelled `boxe.dev/credential-client: "true"`, which only `boxe-egress` carries (D55). It is a second layer: without NetworkPolicy enforcement, check 1 alone keeps every other caller out.
- The client accepts the server only if its SPIFFE ID is exactly `spiffe://<td>/ns/<install-ns>/sa/boxe-credprovider-k8s`.
- Client deadline: 4 seconds per call (P2.4, D53), inside the inner `ext_proc`'s 5-second message timeout. The server bounds its own store read at 3 seconds inside that, so a slow API server shows as `DEPENDENCY_TIMEOUT`.

## Request

| Field | Type | Rules |
|---|---|---|
| `reference` | `CredentialReference` | Required, exactly one kind set |
| `reference.secret_key.namespace` | string | DNS-1123 label. The namespace of the Egress Policy whose rule names the Secret |
| `reference.secret_key.name` | string | DNS-1123 subdomain. The rule's `secretRef.name` |
| `reference.secret_key.key` | string | A valid Secret data key. The rule's `secretRef.key` |
| `sandbox_spiffe_id` | string | Required. The SPIFFE ID of the verified Sandbox Certificate on the connection the request came in on, never anything the Guest sent: `spiffe://<td>/ns/<ns>/sandbox/<claim>` or `spiffe://<td>/ns/<ns>/direct/<name>` |

## Response

| Field | Type | Meaning |
|---|---|---|
| `value` | bytes | The Secret key's bytes, unmodified. 1 to 16384 bytes of printable ASCII (0x20 to 0x7E), no leading or trailing space |

`value` is marked `debug_redact`, but protobuf-go does not redact it when a message is formatted, so neither side may log, print or wrap a request's response. The gateway uses `value` only to build the outgoing header.

## Checks, in order

The server stops at the first failure. Checks 1 to 4 read nothing, so neither a wrong caller nor a request across the Team boundary causes a Secret read.

| # | Check | On failure |
|---|---|---|
| 1 | The caller's verified leaf has exactly one URI SAN, equal to `spiffe://<td>/ns/<install-ns>/sa/boxe-egress` | `UNAUTHENTICATED`, `CALLER_NOT_EGRESS_GATEWAY` |
| 2 | `reference` is set with a kind; the kind is `secret_key`; its fields are well-formed | no reference or no kind, bad field: `INVALID_ARGUMENT`, `REQUEST_INVALID`; another kind: `INVALID_ARGUMENT`, `REFERENCE_UNSUPPORTED` |
| 3 | `sandbox_spiffe_id` is a Sandbox SPIFFE ID in the provider's trust domain | `INVALID_ARGUMENT`, `SANDBOX_ID_INVALID` |
| 4 | `reference.secret_key.namespace` equals the namespace in `sandbox_spiffe_id` | `PERMISSION_DENIED`, `NAMESPACE_MISMATCH` |
| 5 | GET the Secret from the API server (not a cache) | not found: `NOT_FOUND`, `SECRET_NOT_FOUND`; timeout: `DEADLINE_EXCEEDED`, `DEPENDENCY_TIMEOUT`; any other error, including the provider's own access refused: `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE` |
| 6 | The Secret carries label `boxe.dev/credential: "true"` | `PERMISSION_DENIED`, `SECRET_NOT_ENABLED` |
| 7 | The Secret's `data` has the key | `NOT_FOUND`, `KEY_NOT_FOUND` |
| 8 | The value is non-empty | `FAILED_PRECONDITION`, `VALUE_EMPTY` |
| 9 | The value is at most 16384 bytes | `FAILED_PRECONDITION`, `VALUE_TOO_LARGE` |
| 10 | The value is printable ASCII with no leading or trailing space: no control character of any kind (so no tab, CR, LF or trailing newline), nothing above 0x7E | `FAILED_PRECONDITION`, `VALUE_INVALID` |

Check 6 is why writing an Egress Policy does not by itself give access to every Secret in the namespace: a Secret's owner opts it in by labelling it, which needs write access to the Secret ([decision](../decisions/P2.3.md)). A value is never trimmed or repaired: a Secret created with `echo` and a trailing newline is refused, not served shortened.

The provider keeps no copy of any Secret. Each call is one GET, so a rotated Secret is served from the next call on, and a deleted one is refused. The gateway must not cache a value for longer than it caches policy.

## Errors

Every refusal is a gRPC status with the code above, a message safe to log (it names the reference, never the value, and never names an offending byte or its position), and exactly one `google.rpc.ErrorInfo` detail with:

- `domain`: `credprovider.boxe.dev`
- `reason`: the `FailureReason` value name from the proto, for example `KEY_NOT_FOUND`
- `metadata`: `namespace`, `name` and `key` from the request's reference (empty strings when it had none), and nothing else

Each failure has a distinct `reason`. The code alone tells the gateway what to answer the Guest; the reason is for the decision event and the log.

| Code | Reasons | Gateway answers the Guest |
|---|---|---|
| `INVALID_ARGUMENT` | `REQUEST_INVALID`, `SANDBOX_ID_INVALID`, `REFERENCE_UNSUPPORTED` | 403 |
| `PERMISSION_DENIED` | `NAMESPACE_MISMATCH`, `SECRET_NOT_ENABLED` | 403 |
| `NOT_FOUND` | `SECRET_NOT_FOUND`, `KEY_NOT_FOUND` | 403 |
| `FAILED_PRECONDITION` | `VALUE_EMPTY`, `VALUE_INVALID`, `VALUE_TOO_LARGE` | 403 |
| `UNAUTHENTICATED` | `CALLER_NOT_EGRESS_GATEWAY` (a deployment fault) | 503 |
| `UNAVAILABLE` | `DEPENDENCY_UNAVAILABLE`, and transport failures | 503 |
| `DEADLINE_EXCEEDED` | `DEPENDENCY_TIMEOUT`, and the client's own deadline | 503 |
| anything else, or no status | — | 503 |

`credprovider.HTTPStatus(err)` implements this table. In every row the request is not forwarded. The gateway does not retry within one request; the Guest may retry.

## RBAC

`boxe-credprovider-k8s` has `get` on `secrets` cluster-wide, and nothing else: no `list` or `watch`, which would return every Secret's data, and no other resource. Teams are namespaces created after install and RBAC cannot narrow by label, so the grant cannot be smaller; the provider's own checks 4 and 6 narrow it. No other boxe service account can read a Secret outside the install namespace, and those in it read only their own CA Secret by name (`internal/credprovider/rbac_test.go`, `test/e2e/credprovider_test.go`). In particular `boxe-egress` has no Secret access at all.

## Notes

- A caller other than the Egress Gateway gets `UNAUTHENTICATED`, not the `PERMISSION_DENIED` the identity service uses for `CALLER_NOT_NODE_AGENT`. This is deliberate: the gateway maps by code alone, and a refused gateway is a deployment fault (503), not a policy denial (403). The identity service is unchanged.
- The gateway does not cache `value` by default. Any cache it adds is memory-only, keyed by the full reference plus the Sandbox namespace, holds successes only and lives no longer than the policy cache. As built in P2.4 it has none: every injected request is one call.
- The gateway calls only for a request that the policy allowed, whose allowing rule has a credential and that carries the credential's header; it re-checks a served value with the same rules (`CheckValue`) before writing it, and answers `credential_refused` (403) or `credential_unavailable` (503) by `HTTPStatus`, with the `reason` in the decision event's `credential.failure` ([decision event](decision-event.md)).
