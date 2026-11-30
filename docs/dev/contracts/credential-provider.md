---
title: Credential Provider
weight: 10
description: FetchSecret and FetchAWSCredentials by Credential URI, the provider registry, the k8s provider's grant table, every check and the 403/503 mapping.
---

# Credential Provider

`FetchSecret` and `FetchAWSCredentials`: how the Egress Gateway gets a credential for one Sandbox from a Credential Provider.

| Side | Who |
|---|---|
| Server | A Credential Provider registered in the install's [provider registry](#the-provider-registry). Bundled: `boxe-credprovider-k8s`, registered as `k8s.boxe.dev`, serves `FetchSecret` and `FetchAWSCredentials` for static keys; `boxe-credprovider-aws`, registered as `aws.boxe.dev`, serves `FetchAWSCredentials` for roles ([below](#roles-boxe-credprovider-aws)). A third party's provider (Vault, a cloud secret manager) registers under its own name |
| Client | `boxe-egress`'s `ext_proc`, for a request that matched a rule whose `effects` carry a `credentialUri`: a `replaceHeaders` entry (`FetchSecret`) or `resignAwsSigV4` (`FetchAWSCredentials`). A `sandboxJwt` entry and the `sandboxToken` effect call no provider: the gateway mints from `boxe-identity` itself ([Sandbox Token](sandbox-token.md#the-egress-gateway-as-client)) |
| Definition | [`api/proto/boxe/credprovider/v1/credprovider.proto`](../../../api/proto/boxe/credprovider/v1/credprovider.proto), service `boxe.credprovider.v1.CredentialProviderService` |
| Code | `internal/credentialuri` (the URI grammar); `internal/credprovider`: the checks, the refusal statuses, `HTTPStatus` for the gateway, `k8s.go` and `grants.go` (the k8s provider and its grant table), `aws.go` (with `sts.go`); `internal/installsettings/providers.go` (the registry); `internal/egress/credential.go` (routing) |

The gateway never reads a secret store. It sends the provider the rule's Credential URI and the Sandbox's SPIFFE ID; the provider decides, by its own default-deny policy, whether to answer. Every failure denies the request.

## Shaped after Agent Substrate

The API mirrors Substrate's `substrate.credprovider.v1`: a request is a Credential URI and the verified caller's SPIFFE ID, the answer is opaque bytes marked `debug_redact`. A Substrate provider ports by renaming the package, `FetchSecret`'s `actor_spiffe_id` to `sandbox_spiffe_id`, and its scheme `ate-secret` to `boxe-secret`. boxe adds what Substrate leaves to each provider: exactly one `google.rpc.ErrorInfo` with a stable reason on every refusal, and fixed value checks.

## Credential URIs

`boxe-secret://<provider>/<path>`. The host names the provider; the provider alone interprets the path. The CRD schema and the compiler check the grammar (`internal/credentialuri`; `TestCredentialURIPattern` holds the CRD pattern to it):

- the scheme is `boxe-secret`;
- the host is a lower-case DNS-1123 subdomain;
- the path has at least two non-empty segments;
- no port, userinfo, query (not even an empty `?`), fragment, percent-encoding or trailing slash;
- each segment holds only RFC 3986 pchar characters without `%` (letters, digits and `-._~!$&'()*+,;=:@`), and is never `.` or `..` (stricter than Substrate);
- at most 4096 characters.

| Provider | URI | RPC |
|---|---|---|
| `k8s.boxe.dev` | `boxe-secret://k8s.boxe.dev/<namespace>/<secret>/<key>` | `FetchSecret` |
| `k8s.boxe.dev` | `boxe-secret://k8s.boxe.dev/<namespace>/<secret>` (static AWS keys, fixed keys `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`) | `FetchAWSCredentials` |
| `aws.boxe.dev` | `boxe-secret://aws.boxe.dev/role/<role ARN>` | `FetchAWSCredentials` |

A URI is a reference, not a secret: it is logged, put in decision events and in every refusal's `ErrorInfo`.

## The provider registry

The registry is key `credentialProviders` of ConfigMap `boxe-system/boxe-install` (required and immutable, [install settings](../../reference/install-settings.md)). `boxe-extproc` reads it through `--credential-providers=$(BOXE_CREDENTIAL_PROVIDERS)` and refuses to start without it or with an invalid one. A YAML list, each entry exactly:

| Field | Rules |
|---|---|
| `name` | The URI host the provider serves. Lower-case DNS-1123 subdomain, unique |
| `address` | `<DNS name>:<port>` the gateway dials |
| `spiffeId` | The SPIFFE ID the provider's server certificate must carry exactly. A component of the install namespace, `spiffe://<td>/ns/boxe-system/sa/<service account>`, in the install's trust domain, so that only cluster admins can run a pod that presents it |
| `rpcs` | `FetchSecret`, `FetchAWSCredentials` or both, each once |

`[]` registers none. The install's registry:

```yaml
credentialProviders: |
  - name: k8s.boxe.dev
    address: boxe-credprovider-k8s.boxe-system.svc:9443
    spiffeId: spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-k8s
    rpcs: [FetchSecret, FetchAWSCredentials]
  - name: aws.boxe.dev
    address: boxe-credprovider-aws.boxe-system.svc:9443
    spiffeId: spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-aws
    rpcs: [FetchAWSCredentials]
```

### Routing, at the gateway

For each URI the gateway takes the host and looks it up in the registry, before any call:

| Case | Guest gets | Decision event | Call |
|---|---|---|---|
| Host registered, RPC declared | the provider's answer | as below | one, to that provider |
| Host not registered (or the URI does not parse, which the compiler prevents) | 403 | reason `credential_provider_unknown`, `credential.failure` `PROVIDER_NOT_REGISTERED` | none |
| Host registered, RPC not in its `rpcs` (a `replaceHeaders` URI on `aws.boxe.dev`, say) | 403 | `credential_refused`, `PROVIDER_RPC_NOT_SERVED` | none |

A provider that is called with an RPC it does not serve still runs its caller check and refuses with `INVALID_ARGUMENT` / `REFERENCE_UNSUPPORTED`, reading nothing; so does a provider given a URI of another provider's host.

## Transport

- gRPC over TLS 1.3. Each provider listens at its registered address.
- Both sides present [component certificates](component-certificate.md) and verify the peer against the component trust bundle. The server requires a client certificate; a handshake without one, or with one that does not chain, fails before any RPC (the client sees `UNAVAILABLE` from its own stack).
- The handshake admits any component certificate in the trust domain; which caller may fetch is decided by check 1, so a wrong caller gets `CALLER_NOT_EGRESS_GATEWAY` rather than an opaque handshake failure. Nothing is read from any store before check 1 passes.
- A NetworkPolicy admits each bundled provider's gRPC port only from `boxe-system` pods labelled `boxe.dev/credential-client: "true"`, which only `boxe-egress` carries. It is a second layer: without NetworkPolicy enforcement, check 1 alone keeps every other caller out.
- The client accepts the server only if its SPIFFE ID is exactly the registry's `spiffeId` for that provider.
- Client deadline: `--credential-timeout`, 4 seconds by default, per `FetchSecret` call, inside the inner `ext_proc`'s 5-second message timeout; `--aws-credential-timeout`, 4.5 s, per `FetchAWSCredentials` call. Each must be at most the 5 s message timeout less 500 ms, and `boxe-extproc` refuses to start otherwise. The k8s provider bounds its own store read at 3 seconds inside that, so a slow API server shows as `DEPENDENCY_TIMEOUT`.

## FetchSecret

### Request

| Field | Type | Rules |
|---|---|---|
| `uri` | string | Required. The rule's `credentialUri`, exactly as written |
| `sandbox_spiffe_id` | string | Required. The SPIFFE ID of the verified Sandbox Certificate on the connection the request came in on, never anything the Guest sent: `spiffe://<td>/ns/<ns>/sandbox/<claim>` or `spiffe://<td>/ns/<ns>/direct/<name>` |

### Response

| Field | Type | Meaning |
|---|---|---|
| `opaque_bytes` | bytes | The credential, unmodified. 1 to 16384 bytes of printable ASCII (0x20 to 0x7E), no leading or trailing space |

`opaque_bytes` is marked `debug_redact`, but protobuf-go does not redact it when a message is formatted, so neither side may log, print or wrap a request's response. The gateway uses it only to build the outgoing header.

### Checks of `boxe-credprovider-k8s`, in order

The server stops at the first failure. Checks 1 to 4 read nothing, so neither a wrong caller nor an ungranted namespace causes a Secret read.

| # | Check | On failure |
|---|---|---|
| 1 | The caller's verified leaf has exactly one URI SAN, equal to `spiffe://<td>/ns/<install-ns>/sa/boxe-egress` | `UNAUTHENTICATED`, `CALLER_NOT_EGRESS_GATEWAY` |
| 2 | `uri` is set and parses as a Credential URI; its host is `k8s.boxe.dev`; its path is `<namespace>/<secret>/<key>`: a DNS-1123 label, a DNS-1123 subdomain, a valid Secret key | missing, malformed, wrong shape: `INVALID_ARGUMENT`, `REQUEST_INVALID`; another provider's host: `INVALID_ARGUMENT`, `REFERENCE_UNSUPPORTED` |
| 3 | `sandbox_spiffe_id` is a Sandbox SPIFFE ID in the provider's trust domain | `INVALID_ARGUMENT`, `SANDBOX_ID_INVALID` |
| 4 | The [grant table](#the-grant-table) is loaded, and lets the Sandbox's namespace read Secrets in the URI's namespace | not loaded yet: `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE`; not granted: `PERMISSION_DENIED`, `NAMESPACE_NOT_GRANTED` |
| 5 | GET the Secret from the API server (not a cache) | not found: `NOT_FOUND`, `SECRET_NOT_FOUND`; timeout: `DEADLINE_EXCEEDED`, `DEPENDENCY_TIMEOUT`; any other error, including the provider's own access refused: `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE` |
| 6 | The Secret carries label `boxe.dev/credential: "true"` | `PERMISSION_DENIED`, `SECRET_NOT_ENABLED` |
| 7 | The Secret's `data` has the key | `NOT_FOUND`, `KEY_NOT_FOUND` |
| 8 | The value is non-empty | `FAILED_PRECONDITION`, `VALUE_EMPTY` |
| 9 | The value is at most 16384 bytes | `FAILED_PRECONDITION`, `VALUE_TOO_LARGE` |
| 10 | The value is printable ASCII with no leading or trailing space: no control character of any kind (so no tab, CR, LF or trailing newline), nothing above 0x7E | `FAILED_PRECONDITION`, `VALUE_INVALID` |

Access to a Secret needs two things, from two people: a grant from an admin for the Sandbox's namespace (check 4), and the label on the Secret from its owner (check 6), which needs write access to the Secret. Writing an Egress Policy is not enough. A value is never trimmed or repaired: a Secret created with `echo` and a trailing newline is refused, not served shortened.

The provider keeps no copy of any Secret. Each call is one GET, so a rotated Secret is served from the next call on, and a deleted one is refused. The gateway never caches a value.

`FailureReason` value 5 (`NAMESPACE_MISMATCH`) is reserved in the proto and never sent.

### The grant table

ConfigMap `boxe-system/boxe-credprovider-k8s-grants` (`--grants-configmap`). One data key per Sandbox namespace; its value is a YAML list of the namespaces whose labelled Secrets that namespace's Sandboxes may read:

```yaml
data:
  team-a: |
    - team-a
    - shared-keys
```

- **Default deny.** A missing ConfigMap, a namespace with no key, and an empty list grant nothing, not even the Sandbox's own namespace.
- **Malformed entries grant nothing.** A key that is not a DNS-1123 label, or a value that is not a YAML list of DNS-1123 labels, grants nothing and is logged; every other entry stays in force, so a typo in one Team's grant never widens or revokes another's. `binaryData` is not read.
- **Live.** The provider watches the ConfigMap (an informer on that one object, by name) and applies every change without a restart; a deleted ConfigMap grants nothing from that moment. Until the first LIST is in, every fetch is refused as `DEPENDENCY_UNAVAILABLE` and `/readyz` fails. Each load is logged as `grant table loaded`, with the ConfigMap's `resource_version` and the grants (namespaces are not secrets).
- **Who can edit.** Only cluster admins: nothing in the install grants anyone write access to ConfigMaps in `boxe-system`. The provider has `get`, `list` and `watch` on that one ConfigMap by name (Role `boxe-credprovider-k8s-grants`), nothing more.
- **Not installed.** `deploy/boxe` does not ship the ConfigMap, so applying the manifests never resets an admin's grants (`TestGrantTableWritableByNoOne`).

How to grant and revoke: [credentials guide](../../guides/credentials.md).

## Errors

Every refusal is a gRPC status with the code above, a message safe to log (it names the URI, never the value, and never names an offending byte or its position), and exactly one `google.rpc.ErrorInfo` detail with:

- `domain`: `credprovider.boxe.dev`
- `reason`: the `FailureReason` value name from the proto, for example `KEY_NOT_FOUND`
- `metadata`: exactly `uri`, the request's URI (empty when it had none), and nothing else

Each failure has a distinct `reason`. The code alone tells the gateway what to answer the Guest; the reason is for the decision event and the log.

| Code | Reasons | Gateway answers the Guest |
|---|---|---|
| `INVALID_ARGUMENT` | `REQUEST_INVALID`, `SANDBOX_ID_INVALID`, `REFERENCE_UNSUPPORTED` | 403 |
| `PERMISSION_DENIED` | `NAMESPACE_NOT_GRANTED`, `SECRET_NOT_ENABLED`, and for AWS `SANDBOX_MISMATCH`, `ROLE_DENIED` | 403 |
| `NOT_FOUND` | `SECRET_NOT_FOUND`, `KEY_NOT_FOUND` | 403 |
| `FAILED_PRECONDITION` | `VALUE_EMPTY`, `VALUE_INVALID`, `VALUE_TOO_LARGE`, and for AWS `SANDBOX_NOT_ELIGIBLE`, `SESSION_NAME_INVALID` | 403 |
| `UNAUTHENTICATED` | `CALLER_NOT_EGRESS_GATEWAY` (a deployment fault) | 503 |
| `UNAVAILABLE` | `DEPENDENCY_UNAVAILABLE`, and transport failures | 503 |
| `DEADLINE_EXCEEDED` | `DEPENDENCY_TIMEOUT`, and the client's own deadline | 503 |
| anything else, or no status | — | 503 |

`credprovider.HTTPStatus(err)` implements this table. The gateway's own routing refusals come first ([Routing](#routing-at-the-gateway)): `PROVIDER_NOT_REGISTERED` answers 403 `credential_provider_unknown`, `PROVIDER_RPC_NOT_SERVED` 403 `credential_refused`. In every row the request is not forwarded. The gateway does not retry within one request; the Guest may retry.

## RBAC

`boxe-credprovider-k8s` has `get` on `secrets` cluster-wide, and `get`, `list`, `watch` on the grant table by name, and nothing else: no `list` or `watch` on Secrets, which would return every Secret's data. Teams are namespaces created after install and RBAC cannot narrow by label, so the Secret grant cannot be smaller; the provider's own checks 4 and 6 narrow it. It is the only boxe service account that can read a Secret outside the install namespace; those in it read only their own CA Secret by name (`internal/credprovider/rbac_test.go`, `test/e2e/credprovider_test.go`). In particular `boxe-egress` has no Secret access at all, and `boxe-credprovider-aws` has no Kubernetes RBAC and no service account token.

## The gateway's side

- The gateway calls only for a request that the policy allowed (never a would-deny one in Audit mode), and only for the `replaceHeaders` entries whose header the request carries. A request carrying one of the headers more than once is refused (`HEADER_REPEATED`) before any call. Entries are fetched in header order; the first failure refuses the request and the later ones are not fetched.
- It re-checks a served value with the same rules (`CheckValue`) before writing it, refuses the request if its headers, every value replaced, would pass Envoy's 60 KiB limit (`HEADER_TOO_LARGE`), and answers by `HTTPStatus`, with the `reason` in the decision event's `credential.failure` ([decision event](decision-event.md)).
- It does not cache a value: every injected request is one call per entry, so a rotated or unlabelled Secret, or a revoked grant, takes effect on the next request.
- A caller other than the Egress Gateway gets `UNAUTHENTICATED`, not the `PERMISSION_DENIED` the identity service uses for `CALLER_NOT_NODE_AGENT`. This is deliberate: the gateway maps by code alone, and a refused gateway is a deployment fault (503), not a policy denial (403).

## FetchAWSCredentials

AWS credentials for one Sandbox, for the gateway to re-sign a SigV4 request with. Transport, caller rule, client deadline and error shape are those of `FetchSecret` above.

### Request

| Field | Type | Rules |
|---|---|---|
| `uri` | string | Required. The rule's `resignAwsSigV4.credentialUri` |
| `sandbox_spiffe_id` | string | Required, as for `FetchSecret` |
| `sandbox_name` | string | Required for a role. DNS-1123 subdomain. The Sandbox's `metadata.name`, from the identity extension of the same verified Sandbox Certificate (not anything the Guest sent). Names the Sandbox to `MintSandboxToken` |
| `sandbox_uid` | string | Required for a role. 1 to 128 characters of `[A-Za-z0-9-]`. The Sandbox's `metadata.uid`, from the same extension. Keys the cache |

### Response

| Field | Type | Meaning |
|---|---|---|
| `access_key_id` | string | 1 to 128 of `[A-Za-z0-9_-]` |
| `secret_access_key` | string | Printable ASCII, as `FetchSecret`'s value |
| `session_token` | string | Role credentials only; empty for static keys |
| `expire_time` | Timestamp | Role credentials only: the expiry STS reported. Never within a minute of the answer. Unset for static keys |

All three strings are `debug_redact`; as for `FetchSecret`, neither side may log, print or wrap a response. The providers' own type for them (`credprovider.AWSCredentials`) prints as `AWSCredentials{REDACTED}` in every format.

### Static keys: `boxe-credprovider-k8s`

For `boxe-secret://k8s.boxe.dev/<namespace>/<secret>`, the k8s provider runs `FetchSecret`'s checks 1 to 6 with the path `<namespace>/<secret>` (a three-segment URI is `REQUEST_INVALID` here): caller, URI, Sandbox ID, grant table (`NAMESPACE_NOT_GRANTED` before any read), one direct GET, label. Then the keys `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` must both be present (`KEY_NOT_FOUND`), each value servable (`VALUE_EMPTY`, `VALUE_TOO_LARGE`, `VALUE_INVALID`), and the access key ID letters, digits, `_` and `-` only (`VALUE_INVALID`). The key names are fixed: a URI names a Secret, never a key. Nothing is cached: a rotated Secret is served on the next call. `sandbox_name` and `sandbox_uid` are not used.

### Roles: `boxe-credprovider-aws`

For `boxe-secret://aws.boxe.dev/role/<role ARN>`. No grant table and no label: the role's IAM trust policy, matched by STS against the token's `sub` (the Sandbox's SPIFFE ID), decides which Sandboxes may assume it. `FetchSecret` is refused after the caller check as `REFERENCE_UNSUPPORTED`.

| # | Check | On failure |
|---|---|---|
| 1 | The caller is `boxe-egress`, as `FetchSecret`'s check 1 | `UNAUTHENTICATED`, `CALLER_NOT_EGRESS_GATEWAY` |
| 2 | `uri` parses; its host is `aws.boxe.dev`; its path is `role/` followed by `arn:<partition>:iam::<12 digits>:role/<path/name>`, at most 2048 characters, the name at most 64 | missing, malformed, not a role ARN: `INVALID_ARGUMENT`, `REQUEST_INVALID`; another provider's host: `INVALID_ARGUMENT`, `REFERENCE_UNSUPPORTED` |
| 3 | `sandbox_spiffe_id` is a Sandbox SPIFFE ID in the trust domain; `sandbox_name` and `sandbox_uid` are well-formed, and a Direct SPIFFE ID names `sandbox_name` | `INVALID_ARGUMENT`, `SANDBOX_ID_INVALID`; Direct name differs: `PERMISSION_DENIED`, `SANDBOX_MISMATCH` |
| 4 | The identity name (the last segment of `sandbox_spiffe_id`: the claim's name, or a Direct Sandbox's own name) is a valid `RoleSessionName` (2 to 64 of `[A-Za-z0-9+=,.@_-]`); never truncated | `FAILED_PRECONDITION`, `SESSION_NAME_INVALID` |
| 5 | Cache: an entry for (`sandbox_uid`, role ARN) obtained for this SPIFFE ID, namespace and name, with more than the refresh margin (5 minutes) left, is served. An entry for the same key under another SPIFFE ID or name is dropped | — |
| 6 | `MintSandboxToken` for (namespace, `sandbox_name`, `sandbox_uid`), audience `sts.amazonaws.com` (one string), lifetime 10 minutes. `UNAVAILABLE` is retried twice within the call (200 ms, 600 ms) | `NOT_FOUND`, `ABORTED` (stale UID), `FAILED_PRECONDITION` (`POD_NOT_RUNNING`, not claimed, ambiguous): `FAILED_PRECONDITION`, `SANDBOX_NOT_ELIGIBLE`, never cached; `NOT_FOUND` and `ABORTED` also drop every entry for the UID. `INVALID_ARGUMENT`: `REQUEST_INVALID`. `DEADLINE_EXCEEDED`: `DEPENDENCY_TIMEOUT`. Anything else (`PERMISSION_DENIED` for a provider that may not mint, `UNAVAILABLE` after the retries, `INTERNAL`): `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE` |
| 7 | The token's `identity` names exactly this SPIFFE ID, namespace, name and UID; otherwise the token is discarded and the UID's entries dropped | `PERMISSION_DENIED`, `SANDBOX_MISMATCH` |
| 8 | `AssumeRoleWithWebIdentity` at the configured STS endpoint: `RoleArn`, `RoleSessionName` = the identity name (`sandbox_name` is used only for `MintSandboxToken`), the token, `DurationSeconds` (default 3600). Unsigned, no redirects followed | STS error `IDPCommunicationError`, `Throttling`, `ThrottlingException`, `RequestLimitExceeded`, `ServiceUnavailable`, `InternalFailure`, `InternalError`, 429 or 5xx: `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE`; any other STS error (`AccessDenied`, `InvalidIdentityToken`, ...): `PERMISSION_DENIED`, `ROLE_DENIED`, with the STS code and message; transport: `DEPENDENCY_UNAVAILABLE`; timeout: `DEPENDENCY_TIMEOUT` |
| 9 | If STS returns `SubjectFromWebIdentityToken`, it equals the SPIFFE ID | `PERMISSION_DENIED`, `SANDBOX_MISMATCH` |
| 10 | The credentials are well-formed and valid for at least a minute | `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE` |

Then the credentials are cached (if they outlive the refresh margin) and served. Concurrent calls for the same Sandbox and role share one STS call. One fetch (steps 6 to 10) is bounded at 4 seconds (`credprovider.AWSFetchBound`), strictly below the gateway's credential-call deadline, so the gateway sees the provider's own refusal rather than its own timeout.

Why (Sandbox UID, role) and not the name: a Sandbox deleted and re-created with the same name has the same SPIFFE ID but a new UID, so it misses its predecessor's entry and gets a token, and credentials, of its own. The old UID's entry is only ever served to a request carrying the old UID, which the gateway takes from the old Sandbox's own certificate; it lapses at the refresh margin, is dropped when the identity service reports the UID stale, and is swept every minute.

A message names the URI, the Sandbox and the STS error code, never a credential or token.

### The gateway's side

- `boxe-extproc` calls only for a request a `resignAwsSigV4` rule allowed and whose signature `internal/sigv4` parsed and checked against the host (a refusal there is 400 `sigv4_invalid`, no call), and, when the body must be buffered, whose `Content-Length` is within the cap (else 413, no call). The URI is then routed as above: an unregistered host or a provider without `FetchAWSCredentials` is refused without a call.
- It dials the provider the URI's host names and accepts only the registry's `spiffeId`. `sandbox_spiffe_id`, `sandbox_name` and `sandbox_uid` come from the tunnel's verified Sandbox Certificate (the CONNECT leg's identity, carried in Envoy filter state), never from the request.
- Deadline `--aws-credential-timeout`, 4.5 s by default: strictly above the `aws` provider's 4 s fetch bound and at most the 5 s inner `ext_proc` timeout less 500 ms; `boxe-extproc` refuses to start otherwise.
- Cache: only credentials with an `expire_time` (roles), in memory, keyed by (URI, Sandbox SPIFFE ID, Sandbox UID), until `expire_time` minus 5 minutes; successes only; a 403 refusal drops the key's entry, and one about the Sandbox (`SANDBOX_NOT_ELIGIBLE`, `SANDBOX_MISMATCH`, `SANDBOX_ID_INVALID`, `SESSION_NAME_INVALID`) every entry of its UID. Static keys have no `expire_time` and are never cached, so a rotated or unlabelled Secret, or a revoked grant, takes effect on the next request. The gateway re-checks served keys (`sigv4.Credentials.Validate`; refused as `VALUE_INVALID`).
- Refusals map by `HTTPStatus` (403 `credential_refused`, 503 `credential_unavailable`), with the reason in `credential.failure`. The keys are used only to sign; they appear in no log, event, metric or response to the Guest (the session token goes upstream in `X-Amz-Security-Token`).

### Configuration of `boxe-credprovider-aws`

| Flag | Default | Meaning |
|---|---|---|
| `--sts-endpoint` | `https://sts.amazonaws.com` | STS endpoint, `https` only: a regional endpoint, or a simulator |
| `--sts-ca-file` | empty (system roots) | PEM roots that replace the system roots for the STS endpoint, re-read at most every minute; the hostname is checked |
| `--sts-duration` | `1h` | `DurationSeconds`, 15 minutes to 12 hours; STS refuses a value above the role's maximum session duration (`ROLE_DENIED`) |
| `--token-lifetime` | `10m` | The Sandbox Token's lifetime, 5 to 60 minutes |
| `--refresh-before` | `5m` | Cached role credentials with less than this left are refreshed on the next call |
| `--identity-addr` | `boxe-identity.<ns>.svc:9443` | The identity service |

Revocation bound: a change to a role's trust policy that stops admitting a Sandbox takes effect at the provider's next refresh for that (Sandbox UID, role), at most `--sts-duration` minus the larger of `--refresh-before` and the gateway's own 5-minute margin after the last successful exchange (55 minutes by default; the gateway also caches role credentials per URI, SPIFFE ID and Sandbox UID until 5 minutes before expiry); a shorter `--sts-duration` tightens it. A refresh that fails denies; credentials inside the refresh margin are never served while STS is failing.

### RBAC

`boxe-credprovider-aws` needs no Kubernetes access: it reads the Sandbox only through `MintSandboxToken`, which `boxe-identity` allows exactly `boxe-egress` and `boxe-credprovider-aws` to call. It has no ClusterRole and `automountServiceAccountToken: false`; its service account exists for its component certificate.
