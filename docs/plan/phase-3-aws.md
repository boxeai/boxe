# Phase 3: AWS

Outcome: AWS SDKs in the Guest work with placeholder keys; the gateway re-signs with short-lived credentials obtained for that Sandbox's role. Tested against a simulator in the cluster; real AWS is phase 6.

Read architecture sections 3 (Sandbox Tokens) and 6 (AWS SigV4).

## P3.1 Sandbox Tokens and the issuer

Deliver: `MintSandboxToken` on `boxe-identity`; signing keys with rotation (add, activate, retire); the OIDC discovery document and JWKS served over HTTPS at a configurable issuer URL.

Done when:
- Tokens carry `iss`, `sub` (the Sandbox's SPIFFE ID), `aud` (from the request), `exp` within 5 to 60 minutes, and a claim with the Sandbox unique ID.
- Only the Egress Gateway and the `aws` provider identities can mint; a token for a Sandbox that is not claimed and running is refused.
- A standard OIDC library validates a token using only the issuer URL.
- Rotating keys keeps tokens signed by the previous key valid until they expire.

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
- The STS endpoint is configurable, for the simulator.

## P3.4 SigV4 effect in the gateway

Deliver: `credential.awsSigV4` (`roleArn`, or a static-key `secretRef`) in the API and the gateway; body buffering only for requests that need it, with a size cap; placeholder AWS variables set in the sample template.

Done when:
- Signing is the last mutation before the request leaves.
- Requests with a payload hash header stream without buffering; others are buffered up to the cap and rejected with 413 above it.
- `Expect: 100-continue` uploads complete.
- The temporary credentials appear in no log or response.

## P3.G Gate, against the simulator

Deliver: an S3-compatible store and a simulated STS in the kind cluster.

Done when `make e2e` shows, from a Guest using unmodified AWS SDKs and the AWS CLI with placeholder keys:
- S3 put, get, list, multipart upload of a file larger than the buffer cap, and delete succeed against the store, which is configured to accept only the real keys.
- A JSON-protocol call (for example STS `GetCallerIdentity` or a DynamoDB-style API on the simulator) succeeds.
- A route rule limits a Sandbox to one bucket.
- The role flow calls the simulated STS with a token whose `sub` is the Sandbox's SPIFFE ID.
- The finding `docs/findings/P3.G.md` lists what the simulator cannot verify: token signature and trust-policy checks by AWS.
