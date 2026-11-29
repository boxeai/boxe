# Phase 3: AWS

Outcome: AWS SDKs in the Guest work with placeholder keys; the gateway re-signs with short-lived credentials obtained for that Sandbox's role. Tested against a simulator in the cluster; real AWS is phase 6.

Read architecture sections 3 (Sandbox Tokens) and 6 (AWS SigV4).

## P3.1 Sandbox Tokens and the issuer

Deliver: `MintSandboxToken` on `boxe-identity` (RS256 with a `kid`: the simulator verifies only RS256); signing keys with rotation (add, activate, retire); the OIDC discovery document and JWKS served over HTTPS at a configurable issuer URL.

Done when:
- Tokens carry `iss`, `sub` (the Sandbox's SPIFFE ID), `aud` (from the request), `exp` within 5 to 60 minutes, and a claim with the Sandbox unique ID.
- Only the Egress Gateway and the `aws` provider identities can mint; a token for a Sandbox that is not claimed and running is refused.
- A standard OIDC library validates a token using only the issuer URL.
- Rotating keys keeps tokens signed by the previous key valid until they expire.

P3.1 follow-ups (D31, D33): state in `sandbox-token.md`'s known limitations that the retire wait assumes the server has loaded the activation (confirm via its `token key pool loaded` log); expose the token-side degraded state (missing key pool or issuer CA) as an error log and a metric without changing `/readyz`.

## P3.2 SigV4 signer library

Deliver: `internal/sigv4`, pure: parse a signed request's credential scope and signed headers; decide the body mode; re-sign a request with given credentials.

Done when tests cover:
- AWS's published SigV4 test vectors.
- Region and service taken from the credential scope and checked against the hostname (standard, dual-stack, FIPS, virtual-hosted S3); mismatch is an error.
- GET requests and query-API requests with repeated and unordered parameters.
- `x-amz-content-sha256` with a hash, with `UNSIGNED-PAYLOAD`, with `STREAMING-UNSIGNED-PAYLOAD-TRAILER`, and absent.
- `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` and SigV4A (`AWS4-ECDSA-P256-SHA256`) are rejected with a clear reason.
- The Guest's `Authorization`, `X-Amz-Security-Token` and `X-Amz-Date` are replaced, never merged.
- Round trip against real SDK output: requests produced by the Go, Python and JavaScript AWS SDKs with placeholder keys re-sign to what the same SDK produces with the real keys.

## P3.3 `aws` provider

Deliver: `cmd/boxe-credprovider-aws` with two modes: role (Sandbox Token with audience `sts.amazonaws.com`, then `AssumeRoleWithWebIdentity`, session name from the Sandbox) and static keys from a Secret for S3-compatible endpoints.

Done when:
- Role credentials are cached per (Sandbox unique ID, role) and refreshed before expiry.
- A re-created Sandbox with the same name never receives its predecessor's cached credentials.
- Static keys obey the same namespace rule as P2.3.
- The STS endpoint and its CA are configurable, for the simulator.

## P3.4 SigV4 effect in the gateway

From the phase 2 session (P2.4, decisions D52, D53, D55): the gateway's credential-call deadline for the aws provider is above the provider's own 4 s bound and at most 4.5 s; the aws provider ships the same NetworkPolicy as the `k8s` provider (port 9443 only from `boxe-system` pods labelled `boxe.dev/credential-client: "true"`, which `boxe-egress` carries), with its e2e test clients adapted; `credential.header` and `awsSigV4` are mutually exclusive per slot: a rule carries at most one, and a slot whose rules disagree is a Conflict, as in D50 (`Authorization` is *not* globally reserved, since header credentials are mostly `Authorization: Bearer`); `X-Amz-Date`, `X-Amz-Security-Token` and `X-Amz-Content-Sha256` are reserved from header credentials globally.

From P3.3: fill `sandbox_name` and `sandbox_uid` in `FetchAWSCredentials` from the Sandbox Certificate's extension, and cache credentials in the gateway for no longer than `expire_time` minus a margin. P3.G can reuse `test/e2e/awsprovider/sim.yaml` and its seeded-deployer bootstrap for Floci.

From decisions D9 and D10: map every `sigv4.Parse` error (including a raw `+` in the query) to 400 with the reason in the decision event; `credential.awsSigV4` carries an optional endpoint scope (region, service) for custom endpoints; rule docs and the sample template use regional S3 hostnames and set `AWS_REGION`.


Deliver: `credential.awsSigV4` (`roleArn`, or a static-key `secretRef`) in the API and the gateway; body buffering only for requests that need it, with a size cap; placeholder AWS variables set in the sample template.

Done when:
- Signing is the last mutation before the request leaves.
- Requests with a payload hash header stream without buffering; others are buffered up to the cap and rejected with 413 above it.
- `Expect: 100-continue` uploads complete.
- The temporary credentials appear in no log or response.

## P3.G Gate

Also (D33): assert a successful `MintSandboxToken` and a 200 from both issuer documents directly, not via readiness.
, against the simulator

Deliver: Floci (`floci/floci`, pinned by digest; see `docs/findings/P3.G-simulator.md` for the version and settings) in the kind cluster as the S3-compatible store and the STS. It serves the real AWS hostnames on a test-CA certificate, with cluster DNS for those names. Signature checks, S3 auth and IAM enforcement are on. Setup creates an admin key, registers the boxe issuer as an IAM OIDC provider, and creates the role (trust policy on `sub` and `aud`) and the buckets.

Done when `make e2e` shows, from a Guest using unmodified AWS SDKs and the AWS CLI with placeholder keys (never `test`/`test`, which Floci always accepts):
- S3 put, get, list, multipart upload of a file larger than the buffer cap, and delete succeed against the store, which accepts only keys it issued. Virtual-hosted addressing is used.
- A JSON-protocol call (DynamoDB) and a query-protocol call (STS `GetCallerIdentity`) succeed.
- A route rule limits a Sandbox to one bucket.
- The role flow: the `aws` provider calls `AssumeRoleWithWebIdentity` with a Sandbox Token, and the simulator accepts it after verifying it against the boxe issuer's JWKS. `GetCallerIdentity` from the Guest shows the role and the Sandbox's session name.
- Negative: a Sandbox whose SPIFFE ID the role's trust policy does not match gets no credentials, and its request is denied.
- The finding `docs/findings/P3.G.md` lists what the simulator cannot verify: AWS's own trust-policy evaluation and OIDC fetch rules, and the public issuer URL.
