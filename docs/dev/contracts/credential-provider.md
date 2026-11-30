---
title: Credential Provider
weight: 10
description: FetchSecret and FetchAWSCredentials by Credential URI, the CredentialProvider registry, the k8s provider's CredentialGrants, every check and the 403/500/503 mapping.
---

# Credential Provider

`FetchSecret` and `FetchAWSCredentials`: how the Egress Gateway gets a credential for one Sandbox from a Credential Provider.

| Side | Who |
|---|---|
| Server | A Credential Provider registered by a [CredentialProvider](#the-provider-registry). Bundled: `boxe-credprovider-k8s`, registered as `k8s.boxe.dev`, serves `FetchSecret` and `FetchAWSCredentials` for static keys; `boxe-credprovider-aws`, registered as `aws.boxe.dev`, serves `FetchAWSCredentials` for roles ([below](#roles-boxe-credprovider-aws)). A third party's provider (Vault, a cloud secret manager) registers under its own name |
| Client | `boxe-egress`'s `ext_proc`, for a request that matched a rule whose `effects` carry a `credentialUri`: a `replaceHeaders` entry (`FetchSecret`) or `resignAwsSigV4` (`FetchAWSCredentials`). A `sandboxJwt` entry and the `sandboxToken` effect call no provider: the gateway mints from `boxe-identity` itself ([Sandbox Token](sandbox-token.md#the-egress-gateway-as-client)) |
| Definition | [`api/proto/boxe/credprovider/v1/credprovider.proto`](../../../api/proto/boxe/credprovider/v1/credprovider.proto), service `boxe.credprovider.v1.CredentialProviderService` |
| Code | `internal/credentialuri` (the URI grammar); `internal/credprovider`: the checks, the refusal statuses, `HTTPStatus` for the gateway, `k8s.go` and `grants.go` (the k8s provider and its grant table), `registry.go` (decoding and validating both kinds), `aws.go` (with `sts.go`); `internal/egress/registry.go` (the gateway's live registry) and `credential.go` (routing); `internal/credentialstatus` (their `Accepted` condition) |

The gateway never reads a secret store. It sends the provider the rule's Credential URI and the Sandbox's SPIFFE ID; the provider decides, by its own default-deny policy, whether to answer. Every failure denies the request.

## Shaped after Agent Substrate

The API and its behaviour are Substrate's `substrate.credprovider.v1`: a request is a Credential URI and the verified caller's SPIFFE ID, the answer is opaque bytes marked `debug_redact`, a refusal is a plain gRPC status code, and the gateway maps the code to the Guest's status and cleans the value the same way. A Substrate provider ports by renaming the package, `FetchSecret`'s `actor_spiffe_id` to `sandbox_spiffe_id`, and its scheme `ate-secret` to `boxe-secret`. boxe adds `FetchAWSCredentials`, for SigV4 re-signing.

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

A URI is a reference, not a secret: it is logged and put in decision events.

## The provider registry

The registry is the cluster's `CredentialProvider` objects (`credentialproviders.boxe.samueltorres.github.io`, cluster-scoped; API type in `api/v1alpha1/credential_types.go`). Nothing in the install lets anyone but cluster admins write them. Each registers one provider under its name:

| Field | Rules |
|---|---|
| `metadata.name` | The URI host the provider serves. A DNS-1123 subdomain (the API server enforces it for every name) |
| `spec.address` | `<DNS name>:<port>` the gateway dials, port 1 to 65535 without leading zeros |
| `spec.serviceAccount` | The provider's service account in the install namespace. The gateway accepts the server only with the component SPIFFE ID `spiffe://<td>/ns/boxe-system/sa/<serviceAccount>`, so only cluster admins can run a pod that presents it |
| `spec.rpcs` | `FetchSecret`, `FetchAWSCredentials` or both, each once |

Every field is required. The install's registrations, in `deploy/boxe/credential-providers.yaml`:

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: CredentialProvider
metadata: {name: k8s.boxe.dev}
spec:
  address: boxe-credprovider-k8s.boxe-system.svc:9443
  serviceAccount: boxe-credprovider-k8s
  rpcs: [FetchSecret, FetchAWSCredentials]
---
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: CredentialProvider
metadata: {name: aws.boxe.dev}
spec:
  address: boxe-credprovider-aws.boxe-system.svc:9443
  serviceAccount: boxe-credprovider-aws
  rpcs: [FetchAWSCredentials]
```

At the gateway:

- **Watched live.** `boxe-extproc` lists and watches CredentialProviders (an informer; ClusterRole `boxe-egress` has `list` and `watch` on them). Each change rebuilds the registry. A connection is reused while the address and service account stay the same; a replaced or removed one is closed 30 seconds later.
- **Validated by the gateway.** Each object is decoded strictly (`credprovider.DecodeProvider`: a field this build does not know refuses it) and checked with the schema's rules (`credprovider.ValidateProvider`). One that fails is not registered and is logged as `CredentialProvider refused`; its URIs get 500 `credential_provider_unknown`.
- **Fail closed until listed.** Until the first LIST is in, every credential is refused with 503 `credential_unavailable` and `/readyz` fails. After it, a watch error keeps the last registry while the informer lists again.
- **Status.** `boxe-controller` writes the `Accepted` condition from the same functions (`internal/credentialstatus`): `True` with reason `Accepted` and a message naming the address, the pinned SPIFFE ID and the RPCs, or `False` with reason `Invalid` and the problem. It reports; neither the gateway nor the provider reads it.

### Routing, at the gateway

For each URI the gateway takes the host and looks it up in the registry, before any call:

| Case | Guest gets | Decision reason | Call |
|---|---|---|---|
| Registry not listed yet | 503 | `credential_unavailable` | none |
| Host registered, RPC declared | the provider's answer | as below | one, to that provider |
| Host not registered (or the URI does not parse, which the compiler prevents) | 500 | `credential_provider_unknown` | none |
| Host registered, RPC not in its `rpcs` (a `replaceHeaders` URI on `aws.boxe.dev`, say) | 500 | `credential_provider_unknown` | none |

As in Substrate, a URI that no configured provider serves is a configuration fault (500), not a fact about the Sandbox. A provider that is called with an RPC it does not serve still runs its caller check and refuses with `INVALID_ARGUMENT`, reading nothing; so does a provider given a URI of another provider's host.

## Transport

- gRPC over TLS 1.3. Each provider listens at its registered address.
- Both sides present [component certificates](component-certificate.md) and verify the peer against the component trust bundle. The server requires a client certificate; a handshake without one, or with one that does not chain, fails before any RPC (the client sees `UNAVAILABLE` from its own stack).
- The handshake admits any component certificate in the trust domain; which caller may fetch is decided by check 1, so a wrong caller gets `UNAUTHENTICATED` rather than an opaque handshake failure. Nothing is read from any store before check 1 passes.
- A NetworkPolicy admits each bundled provider's gRPC port only from `boxe-system` pods labelled `boxe.dev/credential-client: "true"`, which only `boxe-egress` carries. It is a second layer: without NetworkPolicy enforcement, check 1 alone keeps every other caller out.
- The client accepts the server only if its SPIFFE ID is exactly `spiffe://<td>/ns/boxe-system/sa/<spec.serviceAccount>` of that provider's CredentialProvider. A handshake with any other identity fails before any RPC (`UNAVAILABLE`, so 503).
- Client deadline: `--credential-timeout`, 4 seconds by default, per `FetchSecret` call, inside the inner `ext_proc`'s 5-second message timeout; `--aws-credential-timeout`, 4.5 s, per `FetchAWSCredentials` call. Each must be at most the 5 s message timeout less 500 ms, and `boxe-extproc` refuses to start otherwise. The k8s provider bounds its own store read at 3 seconds inside that, so a slow API server shows as the provider's `DEADLINE_EXCEEDED`.

## FetchSecret

### Request

| Field | Type | Rules |
|---|---|---|
| `uri` | string | Required. The rule's `credentialUri`, exactly as written |
| `sandbox_spiffe_id` | string | Required. The SPIFFE ID of the verified Sandbox Certificate on the connection the request came in on, never anything the Guest sent: `spiffe://<td>/ns/<ns>/sandbox/<claim>` or `spiffe://<td>/ns/<ns>/direct/<name>` |

### Response

| Field | Type | Meaning |
|---|---|---|
| `opaque_bytes` | bytes | The credential, unmodified. The gateway trims trailing CR and LF, then refuses an empty value or one holding a control character ([The gateway's side](#the-gateways-side)) |

`opaque_bytes` is marked `debug_redact`, but protobuf-go does not redact it when a message is formatted, so neither side may log, print or wrap a request's response. The gateway uses it only to build the outgoing header.

### Checks of `boxe-credprovider-k8s`, in order

The server stops at the first failure. Checks 1 to 4 read nothing, so neither a wrong caller nor an ungranted namespace causes a Secret read.

| # | Check | On failure |
|---|---|---|
| 1 | The caller's verified leaf has exactly one URI SAN, equal to `spiffe://<td>/ns/<install-ns>/sa/boxe-egress` | `UNAUTHENTICATED` |
| 2 | `uri` is set and parses as a Credential URI; its host is `k8s.boxe.dev`; its path is `<namespace>/<secret>/<key>`: a DNS-1123 label, a DNS-1123 subdomain, a valid Secret key | `INVALID_ARGUMENT` |
| 3 | `sandbox_spiffe_id` is a Sandbox SPIFFE ID in the provider's trust domain | `INVALID_ARGUMENT` |
| 4 | The [grant table](#the-grant-table) is listed, and lets the Sandbox's namespace read Secrets in the URI's namespace | not listed yet: `UNAVAILABLE`; not granted: `PERMISSION_DENIED` |
| 5 | GET the Secret from the API server (not a cache) | not found, or the provider's own access refused: `PERMISSION_DENIED`; timeout: `DEADLINE_EXCEEDED`; any other error: `UNAVAILABLE` |
| 6 | The Secret's `data` has the key | `NOT_FOUND` |

The value is served as stored; the gateway cleans and checks it. A missing Secret is `PERMISSION_DENIED`, as an ungranted one is, so a Sandbox cannot learn which Secrets exist in a granted namespace. Writing an Egress Policy is not enough to reach a Secret: the grant comes from a cluster admin.

The provider keeps no copy of any Secret. Each call is one GET, so a rotated Secret is served from the next call on, and a deleted one is refused. The gateway never caches a value.

### The grant table

The cluster's `CredentialGrant` objects (`credentialgrants.boxe.samueltorres.github.io`, cluster-scoped). Each lets the Sandboxes of one namespace read every Secret of the namespaces it lists:

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: CredentialGrant
metadata: {name: team-a}
spec:
  sandboxNamespace: team-a
  secretNamespaces: [team-a, shared-keys]
```

| Field | Rules |
|---|---|
| `spec.sandboxNamespace` | A DNS-1123 label |
| `spec.secretNamespaces` | 1 to 64 DNS-1123 labels, each once |

- **Default deny, grants add up.** Namespace A may read Secrets in B when any valid CredentialGrant has `sandboxNamespace` A and lists B. With none for A, nothing is granted, not even A's own namespace.
- **Invalid objects grant nothing.** Each is decoded strictly and checked (`credprovider.DecodeGrant`, `ValidateGrant`); one that fails grants nothing and is logged as `CredentialGrant refused; it grants nothing`. Every other grant stays in force, so a mistake in one never widens or revokes another's.
- **Live.** The provider lists and watches CredentialGrants (an informer) and applies every change without a restart. Until the first LIST is in, every fetch is refused as `UNAVAILABLE` and `/readyz` fails; after it, a watch error keeps the last table while the informer lists again. Each load is logged as `grant table loaded`, with `event` (`synced`, `add`, `update`, `delete`), the changed `grant` and its `resource_version`, every loaded grant's resource version (`versions`) and the table (`grants`; namespaces are not secrets).
- **Who can write.** Only cluster admins: nothing in the install grants anyone a write. The provider's ClusterRole has `get`, `list` and `watch` on `credentialgrants`, nothing more; `boxe-controller` may read them and patch their status (`internal/credprovider/rbac_test.go`).
- **Status.** `boxe-controller` writes `Accepted`, as for CredentialProviders.
- **Not installed.** `deploy/boxe` ships no CredentialGrant, so applying the manifests never resets an admin's grants.

How to grant and revoke: [credentials guide](../../guides/credentials.md).

## Errors

Every refusal is a gRPC status with a code and a message safe to log: it names the URI and the Sandbox, never the value. There is no error detail. The gateway answers the Guest by the code alone, as Substrate does:

| Code | Gateway answers the Guest |
|---|---|
| `NOT_FOUND`, `PERMISSION_DENIED` | 403 `credential_refused`: retrying cannot succeed |
| `UNAVAILABLE`, `DEADLINE_EXCEEDED` (and transport failures, and the client's own deadline) | 503 `credential_unavailable`: retryable |
| anything else (`INVALID_ARGUMENT`, `FAILED_PRECONDITION`, `UNAUTHENTICATED`, `INTERNAL`, ...) | 403 `credential_refused` |

`credprovider.HTTPStatus(err)` implements this table. The gateway's own routing refusals come first ([Routing](#routing-at-the-gateway)): no provider for the URI answers 500 `credential_provider_unknown`. In every row the request is not forwarded. The gateway does not retry within one request; the Guest may retry. The gateway logs each refusal with the gRPC code and the provider's message (`grpc_code`, `detail`), the URI and the header, at error level for 500 and 503.

## RBAC

`boxe-credprovider-k8s` has `get` on `secrets` cluster-wide, and `get`, `list`, `watch` on `credentialgrants`, and nothing else: no `list` or `watch` on Secrets, which would return every Secret's data. Teams are namespaces created after install, so the Secret grant cannot be smaller; the provider's own check 4 narrows it. It is the only boxe service account that can read a Secret outside the install namespace; those in it read only their own CA Secret by name (`internal/credprovider/rbac_test.go`, `test/e2e/credprovider_test.go`). In particular `boxe-egress` has no Secret access at all, and `boxe-credprovider-aws` has no Kubernetes RBAC and no service account token.

## The gateway's side

- The gateway calls only for a request that the policy allowed (never a would-deny one in Audit mode), and only for the `replaceHeaders` entries whose header the request carries. Entries are fetched in header order; the first failure refuses the request and the later ones are not fetched.
- It cleans a served value as Substrate's gateway does (`egress.SanitizeSecret`): trailing CR and LF are trimmed; a value that is then empty, or holds any other control character (below 0x20, or 0x7F), refuses the request with 503 `credential_unavailable`.
- It overwrites the header with the prefix and the value: every value the Guest sent for that header is replaced, so a header sent twice leaves the gateway once.
- It does not cache a value: every injected request is one call per entry, so a rotated Secret, or a revoked grant, takes effect on the next request.
- A caller other than the Egress Gateway gets `UNAUTHENTICATED`, which the gateway answers 403 like any other refusal; the provider and the gateway both log it.

## FetchAWSCredentials

AWS credentials for one Sandbox, for the gateway to re-sign a SigV4 request with. Transport, caller rule, client deadline and status codes are those of `FetchSecret` above.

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
| `secret_access_key` | string | Non-empty printable ASCII |
| `session_token` | string | Role credentials only; empty for static keys |
| `expire_time` | Timestamp | Role credentials only: the expiry STS reported. Never within a minute of the answer. Unset for static keys |

All three strings are `debug_redact`; as for `FetchSecret`, neither side may log, print or wrap a response. The providers' own type for them (`credprovider.AWSCredentials`) prints as `AWSCredentials{REDACTED}` in every format.

### Static keys: `boxe-credprovider-k8s`

For `boxe-secret://k8s.boxe.dev/<namespace>/<secret>`, the k8s provider runs `FetchSecret`'s checks 1 to 5 with the path `<namespace>/<secret>` (a three-segment URI is `INVALID_ARGUMENT` here): caller, URI, Sandbox ID, grants (`PERMISSION_DENIED` before any read), one direct GET. Then the keys `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` must both be present (`NOT_FOUND`), each value non-empty printable ASCII, and the access key ID letters, digits, `_` and `-` only (`FAILED_PRECONDITION`). The key names are fixed: a URI names a Secret, never a key. Nothing is cached: a rotated Secret is served on the next call. `sandbox_name` and `sandbox_uid` are not used.

### Roles: `boxe-credprovider-aws`

For `boxe-secret://aws.boxe.dev/role/<role ARN>`. No CredentialGrant: the role's IAM trust policy, matched by STS against the token's `sub` (the Sandbox's SPIFFE ID), decides which Sandboxes may assume it. `FetchSecret` is refused after the caller check as `INVALID_ARGUMENT`.

| # | Check | On failure |
|---|---|---|
| 1 | The caller is `boxe-egress`, as `FetchSecret`'s check 1 | `UNAUTHENTICATED` |
| 2 | `uri` parses; its host is `aws.boxe.dev`; its path is `role/` followed by `arn:<partition>:iam::<12 digits>:role/<path/name>`, at most 2048 characters, the name at most 64 | `INVALID_ARGUMENT` |
| 3 | `sandbox_spiffe_id` is a Sandbox SPIFFE ID in the trust domain; `sandbox_name` and `sandbox_uid` are well-formed, and a Direct SPIFFE ID names `sandbox_name` | `INVALID_ARGUMENT`; Direct name differs: `PERMISSION_DENIED` |
| 4 | The identity name (the last segment of `sandbox_spiffe_id`: the claim's name, or a Direct Sandbox's own name) is a valid `RoleSessionName` (2 to 64 of `[A-Za-z0-9+=,.@_-]`); never truncated | `FAILED_PRECONDITION` |
| 5 | Cache: an entry for (`sandbox_uid`, role ARN) obtained for this SPIFFE ID, namespace and name, with more than the refresh margin (5 minutes) left, is served. An entry for the same key under another SPIFFE ID or name is dropped | — |
| 6 | `MintSandboxToken` for (namespace, `sandbox_name`, `sandbox_uid`), audience `sts.amazonaws.com` (one string), lifetime 10 minutes. `UNAVAILABLE` is retried twice within the call (200 ms, 600 ms) | `NOT_FOUND`, `ABORTED` (stale UID), `FAILED_PRECONDITION` (`POD_NOT_RUNNING`, not claimed, ambiguous): `FAILED_PRECONDITION`, never cached; `NOT_FOUND` and `ABORTED` also drop every entry for the UID. `INVALID_ARGUMENT`: `INVALID_ARGUMENT`. `DEADLINE_EXCEEDED`: `DEADLINE_EXCEEDED`. Anything else (`PERMISSION_DENIED` for a provider that may not mint, `UNAVAILABLE` after the retries, `INTERNAL`): `UNAVAILABLE` |
| 7 | The token's `identity` names exactly this SPIFFE ID, namespace, name and UID; otherwise the token is discarded and the UID's entries dropped | `PERMISSION_DENIED` |
| 8 | `AssumeRoleWithWebIdentity` at the configured STS endpoint: `RoleArn`, `RoleSessionName` = the identity name (`sandbox_name` is used only for `MintSandboxToken`), the token, `DurationSeconds` (default 3600). Unsigned, no redirects followed | STS error `IDPCommunicationError`, `Throttling`, `ThrottlingException`, `RequestLimitExceeded`, `ServiceUnavailable`, `InternalFailure`, `InternalError`, 429 or 5xx: `UNAVAILABLE`; any other STS error (`AccessDenied`, `InvalidIdentityToken`, ...): `PERMISSION_DENIED`, with the STS code and message; transport: `UNAVAILABLE`; timeout: `DEADLINE_EXCEEDED` |
| 9 | If STS returns `SubjectFromWebIdentityToken`, it equals the SPIFFE ID | `PERMISSION_DENIED` |
| 10 | The credentials are well-formed and valid for at least a minute | `UNAVAILABLE` |

Then the credentials are cached (if they outlive the refresh margin) and served. Concurrent calls for the same Sandbox and role share one STS call. One fetch (steps 6 to 10) is bounded at 4 seconds (`credprovider.AWSFetchBound`), strictly below the gateway's credential-call deadline, so the gateway sees the provider's own refusal rather than its own timeout.

Why (Sandbox UID, role) and not the name: a Sandbox deleted and re-created with the same name has the same SPIFFE ID but a new UID, so it misses its predecessor's entry and gets a token, and credentials, of its own. The old UID's entry is only ever served to a request carrying the old UID, which the gateway takes from the old Sandbox's own certificate; it lapses at the refresh margin, is dropped when the identity service reports the UID stale, and is swept every minute.

A message names the URI, the Sandbox and the STS error code, never a credential or token.

### The gateway's side

- `boxe-extproc` calls only for a request a `resignAwsSigV4` rule allowed and whose signature `internal/sigv4` parsed and checked against the host (a refusal there is 400 `sigv4_invalid`, no call), and, when the body must be buffered, whose `Content-Length` is within the cap (else 413, no call). The URI is then routed as above: an unregistered host or a provider without `FetchAWSCredentials` is refused without a call.
- It dials the provider the URI's host names and accepts only its CredentialProvider's pinned SPIFFE ID. `sandbox_spiffe_id`, `sandbox_name` and `sandbox_uid` come from the tunnel's verified Sandbox Certificate (the CONNECT leg's identity, carried in Envoy filter state), never from the request.
- Deadline `--aws-credential-timeout`, 4.5 s by default: strictly above the `aws` provider's 4 s fetch bound and at most the 5 s inner `ext_proc` timeout less 500 ms; `boxe-extproc` refuses to start otherwise.
- Cache: only credentials with an `expire_time` (roles), in memory, keyed by (URI, Sandbox SPIFFE ID, Sandbox UID), until `expire_time` minus 5 minutes; successes only; a 403 refusal drops every entry of the Sandbox's UID. Static keys have no `expire_time` and are never cached, so a rotated Secret, or a revoked grant, takes effect on the next request. The gateway re-checks served keys (`sigv4.Credentials.Validate`); keys it cannot sign with are 503 `credential_unavailable`.
- Refusals map by `HTTPStatus` (403 `credential_refused`, 503 `credential_unavailable`), as for `FetchSecret`; the decision event carries no `credential.failure` for them. The keys are used only to sign; they appear in no log, event, metric or response to the Guest (the session token goes upstream in `X-Amz-Security-Token`).

### Configuration of `boxe-credprovider-aws`

| Flag | Default | Meaning |
|---|---|---|
| `--sts-endpoint` | `https://sts.amazonaws.com` | STS endpoint, `https` only: a regional endpoint, or a simulator |
| `--sts-ca-file` | empty (system roots) | PEM roots that replace the system roots for the STS endpoint, re-read at most every minute; the hostname is checked |
| `--sts-duration` | `1h` | `DurationSeconds`, 15 minutes to 12 hours; STS refuses a value above the role's maximum session duration (`PERMISSION_DENIED`) |
| `--token-lifetime` | `10m` | The Sandbox Token's lifetime, 5 to 60 minutes |
| `--refresh-before` | `5m` | Cached role credentials with less than this left are refreshed on the next call |
| `--identity-addr` | `boxe-identity.<ns>.svc:9443` | The identity service |

Revocation bound: a change to a role's trust policy that stops admitting a Sandbox takes effect at the provider's next refresh for that (Sandbox UID, role), at most `--sts-duration` minus the larger of `--refresh-before` and the gateway's own 5-minute margin after the last successful exchange (55 minutes by default; the gateway also caches role credentials per URI, SPIFFE ID and Sandbox UID until 5 minutes before expiry); a shorter `--sts-duration` tightens it. A refresh that fails denies; credentials inside the refresh margin are never served while STS is failing.

### RBAC

`boxe-credprovider-aws` needs no Kubernetes access: it reads the Sandbox only through `MintSandboxToken`, which `boxe-identity` allows exactly `boxe-egress` and `boxe-credprovider-aws` to call. It has no ClusterRole and `automountServiceAccountToken: false`; its service account exists for its component certificate.
