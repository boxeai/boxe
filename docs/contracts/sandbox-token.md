# Sandbox Token: `MintSandboxToken` and the issuer

A short-lived JWT naming one Sandbox, minted for the Egress Gateway (to present to an outside party) and for the `aws` Credential Provider (to exchange with `AssumeRoleWithWebIdentity`), and the OIDC issuer that lets any relying party verify it. Never present in the Guest.

| Side | Who |
|---|---|
| Server | `boxe-identity` (P3.1): signs tokens, serves the discovery document and JWKS |
| Clients | `boxe-egress` (the `sandboxToken` effect, P4.6, and `replaceHeaders` entries with `sandboxJwt`, P5.9), `boxe-credprovider-aws` (P3.3) |
| Relying parties | AWS STS (phase 6), the phase 3 simulator Floci (P3.G), any OIDC verifier |
| Definition | [`api/proto/boxe/identity/v1/identity.proto`](../../api/proto/boxe/identity/v1/identity.proto), service `boxe.identity.v1.IdentityService`, RPC `MintSandboxToken` |
| Code | `internal/sandboxtoken` (token, keys, documents), `internal/identity/token.go` (RPC), `internal/identity/issuer.go` (HTTPS) |

## Transport

As for [`MintSandboxCertificate`](identity-service.md#transport): gRPC over TLS 1.3 at the identity service address, both sides presenting component certificates, the handshake admitting any component of the trust domain, and the client accepting the server only as `spiffe://<td>/ns/<install-ns>/sa/boxe-identity`. Which component may mint is decided by check 1. Client deadline: 10 seconds.

## Who may mint

Exactly these component SPIFFE IDs, fixed in code (not a flag, so configuration cannot widen it):

| Component | Service account | SPIFFE ID |
|---|---|---|
| Egress Gateway | `boxe-egress` | `spiffe://<td>/ns/<install-ns>/sa/boxe-egress` |
| `aws` Credential Provider | `boxe-credprovider-aws` | `spiffe://<td>/ns/<install-ns>/sa/boxe-credprovider-aws` |

`boxe-node` may not: it holds Sandbox Certificates for its node, and a token is not bound to a node. The two RPCs' caller sets are disjoint.

## Request

| Field | Type | Rules |
|---|---|---|
| `namespace` | string | Required. DNS-1123 label. The Sandbox's namespace |
| `sandbox_name` | string | Required. DNS-1123 subdomain. The Sandbox object's `metadata.name` (not the claim's name; equal to its pod's name) |
| `sandbox_uid` | string | Required. 1 to 128 characters of `[A-Za-z0-9-]`. The Sandbox's `metadata.uid` as the caller knows it, which the gateway takes from the Sandbox Certificate's identity extension. This is what keeps a re-created Sandbox of the same name from getting its predecessor's token |
| `audience` | string | Required. 1 to 256 bytes of printable ASCII (`0x21`–`0x7e`), no spaces. Becomes `aud` verbatim. `sts.amazonaws.com` for the `aws` provider; the policy rule's audience for the gateway |
| `expiration_seconds` | int64 | Required. 300 to 3600 inclusive. Becomes `exp - iat` |

## Response

| Field | Type | Meaning |
|---|---|---|
| `token` | string | The compact JWS. A bearer credential: never logged, never sent to the Guest |
| `identity` | `SandboxIdentity` | What the token names: `spiffe_id` (= `sub`), `namespace`, `sandbox_name`, `sandbox_uid`, `claim_name`, `claim_uid`, and `pod_uid`, the pod that was running when the token was minted (not a claim in the token) |
| `issued_at`, `expire_time` | Timestamp | Equal to `iat` and `exp` |
| `key_id` | string | The `kid` of the signing key |

The caller checks `identity.sandbox_uid` and `spiffe_id` against what it asked for before using the token, and discards it on any difference.

## Checks, in order

The server stops at the first failure.

| # | Check | On failure |
|---|---|---|
| 1 | The caller's verified leaf has exactly one URI SAN, a SPIFFE ID equal to one in [Who may mint](#who-may-mint) | `PERMISSION_DENIED`, `CALLER_NOT_TOKEN_MINTER` |
| 2 | Every request field is present and well-formed | `INVALID_ARGUMENT`, `REQUEST_INVALID` |
| 3 | GET the Sandbox `namespace/sandbox_name` from the API server (not a cache) | not found: `NOT_FOUND`, `SANDBOX_NOT_FOUND`; any other error: `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE` |
| 4 | The Sandbox's `metadata.uid` equals `sandbox_uid` | `ABORTED`, `SANDBOX_UID_MISMATCH` |
| 5 | GET the pod `namespace/sandbox_name` (not a cache) | not found (no pod, for example suspended): `NOT_FOUND`, `POD_NOT_FOUND`; any other error: `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE` |
| 6 | The pod has `status.phase` `Running` and no `deletionTimestamp`. Stricter than the binding's `active`, which also admits `Pending` | `FAILED_PRECONDITION`, `POD_NOT_RUNNING` |
| 7 | The [binding](sandbox-binding.md#algorithm) of the pod and Sandbox is `Claimed` or `Direct` | `NotSandbox` (the pod is not this Sandbox's: no Sandbox controller, or its owner UID is another Sandbox's): `NOT_FOUND`, `SANDBOX_NOT_FOUND`; `Unclaimed`: `FAILED_PRECONDITION`, `SANDBOX_NOT_CLAIMED`; `Ambiguous`: `FAILED_PRECONDITION`, `BINDING_AMBIGUOUS` |
| 8 | Sign with the active key, then verify the result against the published keys | no key pool loaded or no active key: `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE`; any other error, including a token that fails its own verification: `INTERNAL`, `SIGNING_FAILED` |

Everything in the token except `aud` and the lifetime comes from the live objects and the clock. The server keeps no state per Sandbox and caches nothing: each call reads both objects and signs a new token.

## Errors

The shape is the [identity service's](identity-service.md#errors): a gRPC status with the code above, a message safe to log, and exactly one `google.rpc.ErrorInfo` with `domain` `identity.boxe.dev`, `reason` the `FailureReason` value name, and `metadata` exactly `namespace` and `sandbox_name` from the request (never the live UIDs or the node).

| Code | Reasons | Client action |
|---|---|---|
| `INVALID_ARGUMENT` | `REQUEST_INVALID` | A client bug. Do not retry the same request |
| `PERMISSION_DENIED` | `CALLER_NOT_TOKEN_MINTER` | Misconfiguration. Retry with backoff; alert |
| `NOT_FOUND` | `SANDBOX_NOT_FOUND`, `POD_NOT_FOUND` | Deny the request that needed the token |
| `ABORTED` | `SANDBOX_UID_MISMATCH` | Final for this UID. The caller's view is stale: deny, drop any cached token or credential for the old UID |
| `FAILED_PRECONDITION` | `POD_NOT_RUNNING`, `SANDBOX_NOT_CLAIMED`, `BINDING_AMBIGUOUS` | Deny; ask again on a later request |
| `UNAVAILABLE` | `DEPENDENCY_UNAVAILABLE` (and transport failures) | Deny; retry with backoff |
| `INTERNAL` | `SIGNING_FAILED` | Deny; retry with backoff |
| anything else | — | Deny; retry with backoff |

Every refusal denies the outbound request that needed the token; nothing falls back to an unauthenticated call.

## The token

### Header

| Field | Value |
|---|---|
| `typ` | `JWT` |
| `alg` | `RS256`, always. The phase 3 simulator verifies only RS256 (`docs/findings/P3.G-simulator.md`), and AWS accepts it |
| `kid` | The signing key's ID: by default the unpadded base64url SHA-256 of the public key's PKIX DER. Opaque to verifiers; matches exactly one JWKS entry |

### Claims

| Claim | Value |
|---|---|
| `iss` | The issuer URL, see [Issuer](#issuer) |
| `sub` | The Sandbox's SPIFFE ID: `spiffe://<td>/ns/<namespace>/sandbox/<claim name>` (Claimed) or `spiffe://<td>/ns/<namespace>/direct/<Sandbox name>` (Direct), as in [sandbox binding](sandbox-binding.md#result). Shared by a re-created claim of the same name, deliberately, so IAM trust policies follow the name |
| `aud` | The request's `audience`, as a single JSON string (not an array) |
| `iat` | Issue time, Unix seconds |
| `nbf` | `iat - 60`, the clock-skew backdating the Sandbox Certificate also uses |
| `exp` | `iat + expiration_seconds`, so 5 to 60 minutes after `iat` |
| `jti` | 26 random base32 characters |
| `sandbox.boxe.dev` | Object: `namespace`, `sandboxName`, `sandboxUID` (the Sandbox's `metadata.uid`), and `claimName`, `claimUID` for a Claimed Sandbox (both absent for Direct). A relying party that must tell a re-created Sandbox from its predecessor binds to `sandboxUID` |

Nothing else. Example (Claimed):

```json
{"typ":"JWT","alg":"RS256","kid":"LXjvLo4JBHj39_WNcN9Okj3n4_XKzPlhYj9NmhqKtnA"}
{"iss":"https://boxe-identity-issuer.boxe-system.svc","sub":"spiffe://boxe.local/ns/research/sandbox/alice-1",
 "aud":"sts.amazonaws.com","exp":1795960800,"nbf":1795959840,"iat":1795959900,"jti":"MZ4RHTOXLJ6GSVNQ2YAKE7WB3C",
 "sandbox.boxe.dev":{"namespace":"research","sandboxName":"coding-dcxp8","sandboxUID":"7307c1a2-5d0e-4b8e-9a51-0c8f2f6d1e01",
  "claimName":"alice-1","claimUID":"c1a1e5f0-3b7d-4c2e-9f8a-5d6b7c8d9e03"}}
```

### Verifying

A relying party configured with the issuer URL and its expected audience:

1. Fetches `<issuer>/.well-known/openid-configuration` over HTTPS, verifying the server certificate, and checks `issuer` equals the configured URL.
2. Fetches `jwks_uri` over HTTPS and takes the key whose `kid` matches the header; checks the RS256 signature. On an unknown `kid` it refetches (rate-limited): a key is published before it signs.
3. Checks `iss`, `aud` (equal to its own), `nbf <= now < exp`.
4. Checks `sub` (and, if it must, `sandbox.boxe.dev.sandboxUID`) against its own policy, for AWS the role's trust-policy condition on `<issuer host>:sub`.

`internal/sandboxtoken.Verify` is boxe's own strict verifier (also used by the server on every token it signs): additionally it requires `typ` `JWT`, `exp - iat` within 5 to 60 minutes, and the Sandbox claim's required fields.

## Issuer

- The issuer URL is `https://<host>[:port]`, no path, query, fragment or trailing slash (`boxe-identity --issuer`). The token's `iss`, the discovery document's `issuer` and the `jwks_uri` prefix are that one string. Default, and the local value: `https://boxe-identity-issuer.boxe-system.svc`. In production it is the public URL (an S3 bucket behind CloudFront, architecture section 3) to which the two documents are copied; that publication is phase 6.
- `boxe-identity` serves, on a separate HTTPS port (`--issuer-listen`, default `:8443`; Service `boxe-identity-issuer`, port 443), `GET` and `HEAD` only:

| Path | Content |
|---|---|
| `/.well-known/openid-configuration` | `{"issuer", "jwks_uri": "<issuer>/openid/v1/jwks", "response_types_supported": ["id_token"], "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"], "claims_supported": ["iss","sub","aud","exp","nbf","iat","jti","sandbox.boxe.dev"]}` |
| `/openid/v1/jwks` | `{"keys": [...]}`: every key in the pool, active or not, sorted by `kid`; each `{"kty":"RSA","kid","use":"sig","alg":"RS256","n","e"}` |

  Both are `application/json` with `Cache-Control: public, max-age=60`, built from the current pool on every request. Until a pool is loaded both answer 503 (never an empty key set). Any other path is 404, any other method 405. No client authentication: the content is public.

### Serving certificate

The issuer is **not** served with the component certificate: relying parties verify an HTTPS issuer by DNS name, and component certificates carry only a SPIFFE URI (and are signed by a CA relying parties outside boxe have no reason to trust).

- A dedicated **issuer serving CA** (ECDSA P-256, a `localca` pool) lives in Secret `boxe-identity-issuer-ca` in the install namespace, created by `boxe-identity init`. It is separate from the component, Sandbox and MITM CAs.
- `boxe-identity` issues itself a serving leaf from it, in memory: fresh P-256 key (never written anywhere), DNS SANs from `--issuer-dns-names` (default: the issuer's host, `boxe-identity-issuer.<ns>.svc` and `.svc.cluster.local`), `serverAuth` only, `CA:FALSE`, valid 24 hours (capped at the root's expiry), re-issued at half its life and at once when the pool's active CA changes. TLS 1.2 or later. Until the CA pool loads, the handshake fails.
- The CA's roots are published as ClusterTrustBundle `boxe.dev:token-issuer:primary`, `signerName: boxe.dev/token-issuer` (only `boxe-identity` has `attest` on it). A pod that must reach the issuer mounts it:

```yaml
volumes:
- name: issuer-ca
  projected:
    sources:
    - clusterTrustBundle: {signerName: boxe.dev/token-issuer, labelSelector: {}, path: issuer-ca.pem}
```

  For Floci (P3.G): mount that volume and set `FLOCI_TLS_EXTRA_CA_PATH` to the file, for example `/certs/issuer/issuer-ca.pem`, plus `FLOCI_SECURITY_ALLOW_PRIVATE_JWT_TARGETS=true`, and register the OIDC provider with URL `https://boxe-identity-issuer.boxe-system.svc` and client ID `sts.amazonaws.com`.
- Rotation of the serving CA follows `localca`: add the new root, let the bundle propagate, activate, retire the old root after the last serving leaf it signed expired (24 hours).

## Signing keys and rotation

- The pool lives in Secret `boxe-identity-token-keys` (key `pool.json`) in the install namespace, created by `boxe-identity init` with one 4096-bit RSA key, active. `init` never overwrites an existing Secret. Private keys exist only there and in `boxe-identity`'s memory; never in the Guest, never in logs. Every key is RSA, at least 2048 bits, for RS256.
- `boxe-identity` watches the Secret (it may only read it); a change is used without a restart. A Secret that stops parsing keeps the last good pool.
- One key signs (`Active`). All keys are in the JWKS. Each key records `SignedUntil`, when it last stopped being active.
- Rotation is an operator action, from a kubeconfig that may update the Secret:

```
boxe-identity keys list     [--context kind-boxe]
boxe-identity keys add                         # published, not signing
boxe-identity keys activate --key-id <new>     # after relying parties refetched the JWKS (at least 60 s, its max-age)
boxe-identity keys retire   --key-id <old>     # refused until SignedUntil + 60 min + 60 s
boxe-identity keys retire   --key-id <old> --force   # compromised key: every token it signed stops verifying
```

- Tokens signed by the previous key stay valid until they expire, because its public key stays in the JWKS until `retire`, which refuses while any of its tokens could be unexpired. The active key cannot be retired.
- A key's `kid` never changes; a key that is retired and later re-added would be re-published under the same `kid`.

## The Egress Gateway as client (P4.6)

`boxe-egress` mints for `effects.sandboxToken` rules (audience the install's ingress audience, `boxe-ingress` by default; [ingress gateway](ingress-gateway.md#sandbox-callers-through-the-egress-gateway-p46)): `expiration_seconds` 900, a 4 s deadline (inside its inner `ext_proc`'s 5 s, D53, not the 10 s above), the Sandbox's namespace, name and UID from the tunnel's verified Sandbox Certificate. It checks the response's identity (`spiffe_id`, namespace, name, UID, claim UID) against what it asked and discards any other. It caches successes only, in memory, keyed by Sandbox UID, SPIFFE ID, claim UID and audience, until `expire_time` minus 2 minutes; `SANDBOX_UID_MISMATCH` and `SANDBOX_NOT_FOUND` drop every entry of the UID. It never presents the token anywhere but in `boxe-sandbox-token` to `boxe-ingress`.

### `sandboxJwt` (P5.9, D94)

A `replaceHeaders` entry may set `sandboxJwt: {audiences, expirationSeconds}` instead of a `credentialUri`. The gateway then puts the entry's prefix and a Sandbox Token for the calling Sandbox into the header, for any upstream that trusts the boxe issuer and verifies as [above](#verifying). No Credential Provider is involved.

- The mint is as for `sandboxToken`: the Sandbox's namespace, name and UID from the tunnel's verified Sandbox Certificate, the response's identity checked and any other discarded, the 4 s deadline. It is made only for a request that carries the entry's header (a request without it gets nothing, and nothing is minted).
- `audience` is the rule's one audience. `audiences` must list exactly one value: DECISION(P5.9), `MintSandboxToken` mints a single-string `aud` (D29), and a token valid for several relying parties widens what a leaked one is good for. `expiration_seconds` is the rule's `expirationSeconds`, 300 to 3600, with no default.
- The compiler refuses, case-insensitively, the install's ingress audience (reserved for `sandboxToken`, D65: an upstream holding such a token could present it to another Sandbox) and `sts.amazonaws.com` (the aws provider's, D29: an upstream holding such a token could assume, at AWS STS, every role whose trust policy admits the Sandbox). DECISION(P5.9) for the second.
- Cache: successes only, in memory, keyed by Sandbox UID, SPIFFE ID, claim UID, audience and lifetime. A token is reused until a third of its lifetime is left, as Substrate does, so the upstream always gets a token with at least that long to live (300 s of a 900 s lifetime). Concurrent requests that need the same token share one mint. Refusals are never cached; `SANDBOX_UID_MISMATCH` and `SANDBOX_NOT_FOUND` drop every entry of the UID.
- Refusals answer as for `sandboxToken`: 403 `credential_refused` when the Sandbox cannot have a token now, 503 `credential_unavailable` otherwise, with `boxe-identity`'s reason in `credential.headers.<h>.failure`.

**No change to `boxe-identity`.** `MintSandboxToken` already takes one audience of 1 to 256 printable characters and a lifetime of 300 to 3600 seconds, which is everything `sandboxJwt` needs; its checks, its callers and its limits are unchanged.

## Known limitations

- **No revocation.** A token is valid until `exp` (at most an hour) even if its Sandbox is deleted; the UID check stops new tokens, not old ones. Callers must not cache a token past the Sandbox's UID changing.
- **Bearer tokens.** Anyone holding one can present it to any relying party accepting its `aud`. The gateway attaches it only on requests matching a rule for that audience's hosts.
- **The issuer has no path**, so one issuer host per install.
- **The retire wait assumes the server has loaded the activation** (D31). `activate` records the previous key's `SignedUntil` as the time the CLI wrote the Secret, but `boxe-identity` keeps signing with the previous key until its informer delivers the change. `retire`'s wait (`SignedUntil + 60 min + 60 s`) is only safe if that delay is short, so the operator confirms that `boxe-identity` logged the new pool before counting it: the line `{"time":"…","level":"INFO","msg":"token key pool loaded","secret":"boxe-system/boxe-identity-token-keys","resourceVersion":"…","keys":[…],"active":"<new kid>",…}` with `active` equal to the new key, from every replica (`kubectl --context kind-boxe -n boxe-system logs deploy/boxe-identity | grep 'token key pool loaded'`). If it is missing, the server is still signing with the old key and the wait has not started.
- **The public JWKS copy is the operator's job** (phase 6). When the issuer is a public host the documents are copied to, the copy must contain the new key before `activate` (relying parties fetch the copy, not `boxe-identity`), and a key may be removed from the copy only after `retire` has succeeded in the Secret. Phase 6 must build that ordering into the publication, or tokens signed by a key missing from the copy fail to verify.
- **A token-side fault does not make `boxe-identity` unready** (D33). `/readyz` gates on the Sandbox CA only, so that a broken token key pool or issuer serving CA does not take certificate issuance out of the Service. The degraded state shows instead as an error log line, at most once a minute per component (`token key pool unusable: …` or `issuer serving CA unusable: …`, with `component` `key_pool` or `issuer_ca`), and as gauge `boxe_identity_token_ready{component="key_pool"|"issuer_ca"}` (1 usable, 0 not) on `--metrics-listen` (default `:9091`, `/metrics`). Alert on that gauge.
