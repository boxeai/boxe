# Credential Provider: `FetchCredential` and `FetchAWSCredentials`

| Side | Who |
|---|---|
| Server | A Credential Provider: `boxe-credprovider-k8s` serves `FetchCredential` (P2.3); `boxe-credprovider-aws` serves `FetchAWSCredentials` (P3.3, [below](#fetchawscredentials)) |
| Client | `boxe-egress`'s `ext_proc`, for a request that matched a rule with a `header` or `awsSigV4` credential (P2.4, P3.4). A `sandboxToken` credential (P4.6) calls no provider: the gateway mints from `boxe-identity` itself ([sandbox token](sandbox-token.md#the-egress-gateway-as-client-p46)) |
| Definition | [`api/proto/boxe/credprovider/v1/credprovider.proto`](../../api/proto/boxe/credprovider/v1/credprovider.proto), service `boxe.credprovider.v1.CredentialProviderService` |
| Code | `internal/credprovider`: the checks, the refusal statuses, `HTTPStatus` for the gateway; `k8s.go`, `aws.go` (with `sts.go`) for the two providers |

Each provider serves one RPC. Called with the other, it runs the caller check and then refuses every request with `INVALID_ARGUMENT` / `REFERENCE_UNSUPPORTED`, reading nothing.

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
| `PERMISSION_DENIED` | `NAMESPACE_MISMATCH`, `SECRET_NOT_ENABLED`, and for AWS `SANDBOX_MISMATCH`, `ROLE_DENIED` | 403 |
| `NOT_FOUND` | `SECRET_NOT_FOUND`, `KEY_NOT_FOUND` | 403 |
| `FAILED_PRECONDITION` | `VALUE_EMPTY`, `VALUE_INVALID`, `VALUE_TOO_LARGE`, and for AWS `SANDBOX_NOT_ELIGIBLE`, `SESSION_NAME_INVALID` | 403 |
| `UNAUTHENTICATED` | `CALLER_NOT_EGRESS_GATEWAY` (a deployment fault) | 503 |
| `UNAVAILABLE` | `DEPENDENCY_UNAVAILABLE`, and transport failures | 503 |
| `DEADLINE_EXCEEDED` | `DEPENDENCY_TIMEOUT`, and the client's own deadline | 503 |
| anything else, or no status | — | 503 |

`credprovider.HTTPStatus(err)` implements this table. In every row the request is not forwarded. The gateway does not retry within one request; the Guest may retry.

## RBAC

`boxe-credprovider-k8s` has `get` on `secrets` cluster-wide, and nothing else: no `list` or `watch`, which would return every Secret's data, and no other resource. Teams are namespaces created after install and RBAC cannot narrow by label, so the grant cannot be smaller; the provider's own checks 4 and 6 narrow it. No other boxe service account but `boxe-credprovider-aws` (same grant, for static AWS keys) can read a Secret outside the install namespace, and those in it read only their own CA Secret by name (`internal/credprovider/rbac_test.go`, `test/e2e/credprovider_test.go`). In particular `boxe-egress` has no Secret access at all.

## Notes

- A caller other than the Egress Gateway gets `UNAUTHENTICATED`, not the `PERMISSION_DENIED` the identity service uses for `CALLER_NOT_NODE_AGENT`. This is deliberate: the gateway maps by code alone, and a refused gateway is a deployment fault (503), not a policy denial (403). The identity service is unchanged.
- The gateway does not cache `value` by default. Any cache it adds is memory-only, keyed by the full reference plus the Sandbox namespace, holds successes only and lives no longer than the policy cache. As built in P2.4 it has none: every injected request is one call.
- The gateway calls only for a request that the policy allowed, whose allowing rule has a credential and that carries the credential's header; it re-checks a served value with the same rules (`CheckValue`) before writing it, and answers `credential_refused` (403) or `credential_unavailable` (503) by `HTTPStatus`, with the `reason` in the decision event's `credential.failure` ([decision event](decision-event.md)).

## FetchAWSCredentials

AWS credentials for one Sandbox, for the gateway to re-sign a SigV4 request with (P3.4). Served by `boxe-credprovider-aws` at `boxe-credprovider-aws.boxe-system.svc:9443`; the gateway accepts the server only as `spiffe://<td>/ns/<install-ns>/sa/boxe-credprovider-aws`. Transport, caller rule, client deadline and error shape are those of `FetchCredential` above, except the `ErrorInfo` metadata (below).

### Request

| Field | Type | Rules |
|---|---|---|
| `reference` | `CredentialReference` | Required; the kind is `aws_role` or `aws_static_key` |
| `reference.aws_role.role_arn` | string | `arn:<partition>:iam::<12 digits>:role/<path/name>`, at most 2048 characters, name at most 64. The rule's `credential.awsSigV4.roleArn` |
| `reference.aws_static_key.namespace` | string | DNS-1123 label. The namespace of the Egress Policy whose rule names the Secret |
| `reference.aws_static_key.name` | string | DNS-1123 subdomain. The rule's static-key `secretRef.name` |
| `sandbox_spiffe_id` | string | Required, as for `FetchCredential` |
| `sandbox_name` | string | Required for `aws_role`. DNS-1123 subdomain. The Sandbox's `metadata.name`, from the identity extension of the same verified Sandbox Certificate (not anything the Guest sent). Names the Sandbox to `MintSandboxToken` and is the STS `RoleSessionName` |
| `sandbox_uid` | string | Required for `aws_role`. 1 to 128 characters of `[A-Za-z0-9-]`. The Sandbox's `metadata.uid`, from the same extension. Keys the cache |

### Response

| Field | Type | Meaning |
|---|---|---|
| `access_key_id` | string | 1 to 128 of `[A-Za-z0-9_-]` (decision D37) |
| `secret_access_key` | string | Printable ASCII, as `FetchCredential`'s `value` |
| `session_token` | string | Role credentials only; empty for static keys |
| `expire_time` | Timestamp | Role credentials only: the expiry STS reported. Never within a minute of the answer. Unset for static keys |

All three strings are `debug_redact`; as for `value`, neither side may log, print or wrap a response. The provider's own type for them (`credprovider.AWSCredentials`) prints as `AWSCredentials{REDACTED}` in every format. A gateway that caches them must drop them before `expire_time` and no later than its policy cache, keyed by the full reference plus the Sandbox's SPIFFE ID and UID.

### Checks, in order

| # | Check | On failure |
|---|---|---|
| 1 | The caller is `boxe-egress`, as `FetchCredential`'s check 1 | `UNAUTHENTICATED`, `CALLER_NOT_EGRESS_GATEWAY` |
| 2 | `reference` has a kind; it is `aws_role` or `aws_static_key`; its fields are well-formed | `INVALID_ARGUMENT`, `REQUEST_INVALID`; `secret_key`: `INVALID_ARGUMENT`, `REFERENCE_UNSUPPORTED` |
| 3 | `sandbox_spiffe_id` is a Sandbox SPIFFE ID in the trust domain; for `aws_role`, `sandbox_name` and `sandbox_uid` are well-formed, and a Direct SPIFFE ID names `sandbox_name` | `INVALID_ARGUMENT`, `SANDBOX_ID_INVALID`; Direct name differs: `PERMISSION_DENIED`, `SANDBOX_MISMATCH` |

`aws_static_key` then runs `FetchCredential`'s checks 4 to 10 on the Secret: same namespace as the Sandbox (`NAMESPACE_MISMATCH`, before any read), one direct GET (`SECRET_NOT_FOUND`, `DEPENDENCY_TIMEOUT`, `DEPENDENCY_UNAVAILABLE`), label `boxe.dev/credential: "true"` (`SECRET_NOT_ENABLED`), keys `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` both present (`KEY_NOT_FOUND`), each value servable (`VALUE_EMPTY`, `VALUE_TOO_LARGE`, `VALUE_INVALID`), and the access key ID letters and digits only (`VALUE_INVALID`). Nothing is cached: a rotated Secret is served on the next call.

`aws_role` has no namespace rule and no label: the role's IAM trust policy, matched by STS against the token's `sub` (the Sandbox's SPIFFE ID), decides which Sandboxes may assume it. It continues:

| # | Check | On failure |
|---|---|---|
| 4 | The identity name (the last segment of `sandbox_spiffe_id`: the claim's name, or a Direct Sandbox's own name) is a valid `RoleSessionName` (2 to 64 of `[A-Za-z0-9+=,.@_-]`); never truncated (decision D36) | `FAILED_PRECONDITION`, `SESSION_NAME_INVALID` |
| 5 | Cache: an entry for (`sandbox_uid`, `role_arn`) obtained for this SPIFFE ID, namespace and name, with more than the refresh margin (5 minutes) left, is served. An entry for the same key under another SPIFFE ID or name is dropped | — |
| 6 | `MintSandboxToken` for (namespace, `sandbox_name`, `sandbox_uid`), audience `sts.amazonaws.com` (one string, D29), lifetime 10 minutes. `UNAVAILABLE` is retried twice within the call (200 ms, 600 ms) | `NOT_FOUND`, `ABORTED` (stale UID), `FAILED_PRECONDITION` (`POD_NOT_RUNNING`, not claimed, ambiguous): `FAILED_PRECONDITION`, `SANDBOX_NOT_ELIGIBLE`, never cached (D30); `NOT_FOUND` and `ABORTED` also drop every entry for the UID. `INVALID_ARGUMENT`: `REQUEST_INVALID`. `DEADLINE_EXCEEDED`: `DEPENDENCY_TIMEOUT`. Anything else (`PERMISSION_DENIED` for a provider that may not mint, `UNAVAILABLE` after the retries, `INTERNAL`): `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE` (D33) |
| 7 | The token's `identity` names exactly this SPIFFE ID, namespace, name and UID; otherwise the token is discarded and the UID's entries dropped | `PERMISSION_DENIED`, `SANDBOX_MISMATCH` |
| 8 | `AssumeRoleWithWebIdentity` at the configured STS endpoint: `RoleArn`, `RoleSessionName` = the identity name (D36; `sandbox_name` is used only for `MintSandboxToken`), the token, `DurationSeconds` (default 3600). Unsigned, no redirects followed | STS error `Throttling`, `IDPCommunicationError`, 429 or 5xx: `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE`; any other STS error (`AccessDenied`, `InvalidIdentityToken`, ...): `PERMISSION_DENIED`, `ROLE_DENIED`, with the STS code and message; transport: `DEPENDENCY_UNAVAILABLE`; timeout: `DEPENDENCY_TIMEOUT` |
| 9 | If STS returns `SubjectFromWebIdentityToken`, it equals the SPIFFE ID | `PERMISSION_DENIED`, `SANDBOX_MISMATCH` |
| 10 | The credentials are well-formed and valid for at least a minute | `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE` |

Then the credentials are cached (if they outlive the refresh margin) and served. Concurrent calls for the same Sandbox and role share one STS call. One fetch (steps 6 to 10) is bounded at 4 seconds, strictly below the gateway's credential-call deadline (at most 4.5 s inside its 5 s ext_proc timeout, decision D53), so the gateway sees the provider's own refusal rather than its own timeout.

Why (Sandbox UID, role) and not the name: a Sandbox deleted and re-created with the same name has the same SPIFFE ID but a new UID, so it misses its predecessor's entry and gets a token, and credentials, of its own. The old UID's entry is only ever served to a request carrying the old UID, which the gateway takes from the old Sandbox's own certificate; it lapses at the refresh margin, is dropped when the identity service reports the UID stale, and is swept every minute.

### Errors

As for `FetchCredential`, except that the `ErrorInfo` metadata is exactly `role_arn` (of an `aws_role` reference), `namespace` and `name` (of an `aws_static_key` reference), each empty when the request had none. A message names the reference, the Sandbox and the STS error code, never a credential or token.

### The gateway's side (P3.4)

- `boxe-extproc` calls only for a request an `awsSigV4` rule allowed and whose signature `internal/sigv4` parsed and checked against the host (a refusal there is 400 `sigv4_invalid`, no call), and, when the body must be buffered, whose `Content-Length` is within the cap (else 413, no call).
- It dials `--aws-credential-provider` and accepts only `spiffe://<td>/ns/<install-ns>/sa/boxe-credprovider-aws`. `sandbox_spiffe_id`, `sandbox_name` and `sandbox_uid` come from the tunnel's verified Sandbox Certificate (the CONNECT leg's identity, carried in Envoy filter state), never from the request (D35).
- Deadline `--aws-credential-timeout`, 4.5 s by default: strictly above the provider's 4 s fetch bound (`credprovider.AWSFetchBound`) and at most the 5 s inner `ext_proc` timeout less 500 ms (D53); `boxe-extproc` refuses to start otherwise.
- Cache: role credentials only, in memory, keyed by (role ARN, Sandbox SPIFFE ID, Sandbox UID), until `expire_time` minus 5 minutes; successes only; a 403 refusal drops the key's entry, and one about the Sandbox (`SANDBOX_NOT_ELIGIBLE`, `SANDBOX_MISMATCH`, `SANDBOX_ID_INVALID`, `SESSION_NAME_INVALID`) every entry of its UID (D38). Static keys are never cached, so a rotated or unlabelled Secret takes effect on the next request. The gateway re-checks served keys (`sigv4.Credentials.Validate`; refused as `VALUE_INVALID`).
- Refusals map by `HTTPStatus` exactly as for `FetchCredential` (403 `credential_refused`, 503 `credential_unavailable`), with the reason in `credential.failure`. The keys are used only to sign; they appear in no log, event, metric or response to the Guest (the session token goes upstream in `X-Amz-Security-Token`).

### Configuration

| Flag | Default | Meaning |
|---|---|---|
| `--sts-endpoint` | `https://sts.amazonaws.com` | STS endpoint, `https` only: a regional endpoint, or a simulator (P3.G) |
| `--sts-ca-file` | empty (system roots) | PEM roots that replace the system roots for the STS endpoint, re-read at most every minute; the hostname is checked |
| `--sts-duration` | `1h` | `DurationSeconds`, 15 minutes to 12 hours; the role's maximum session duration caps it |
| `--token-lifetime` | `10m` | The Sandbox Token's lifetime, 5 to 60 minutes |
| `--refresh-before` | `5m` | Cached role credentials with less than this left are refreshed on the next call |

Revocation bound (decision D38): a change to a role's trust policy that stops admitting a Sandbox takes effect at the provider's next refresh for that (Sandbox UID, role), at most `--sts-duration` minus `--refresh-before` after the last successful exchange (55 minutes by default); a shorter `--sts-duration` tightens it. A refresh that fails denies; credentials inside the refresh margin are never served while STS is failing.
| `--identity-addr` | `boxe-identity.<ns>.svc:9443` | The identity service |

### RBAC

`boxe-credprovider-aws` has `get` on `secrets` cluster-wide (static keys), and nothing else, for the same reason as `boxe-credprovider-k8s`. Role mode needs no Kubernetes access: it reads the Sandbox only through `MintSandboxToken`, which `boxe-identity` allows exactly `boxe-egress` and `boxe-credprovider-aws` to call.
