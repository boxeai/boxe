---
title: Credential Providers
weight: 6
description: Credential URIs, credentialProviders registration, bundled providers (k8s.boxe.ai and aws.boxe.ai), and the gRPC provider API.
---

# Credential Providers

Credential Providers resolve a Credential URI (`boxe-secret://<provider>/<path>`) plus a verified Sandbox SPIFFE ID into a real credential for `boxe-egress` under default-deny policy. For step-by-step setup, see [Give a Sandbox credentials](../guides/credentials.md).

| Provider | Component | RPCs | Decides by |
|---|---|---|---|
| `k8s.boxe.ai` | `boxe-credprovider-k8s` | `FetchSecret`, `FetchAWSCredentials` (static keys) | Admin ConfigMap `boxe-credprovider-k8s-namespace-policy` |
| `aws.boxe.ai` | `boxe-credprovider-aws` | `FetchAWSCredentials` (STS role) | IAM role trust policy on Sandbox Token `sub` + `aud` |

## Credential URIs, status mapping, timeouts, and caching

- **URI grammar:** `boxe-secret://<dns-subdomain>/<seg1>/<seg2>[/...]`, ≤4096 chars, RFC 3986 `pchar` without `%`, no port/userinfo/query/fragment/trailing slash/`.`/`..`.
- **Status mapping (Agent Substrate convention):**
  - Unselected provider host → `500 credential_provider_unknown` (no call).
  - `UNAVAILABLE` / `DEADLINE_EXCEEDED` / transport error / empty or control-char value after trimming trailing CR/LF → `503 credential_unavailable` (retryable).
  - `PERMISSION_DENIED`, `NOT_FOUND`, `INVALID_ARGUMENT`, or any other code → `403 credential_refused`.
  - Gateway logs `credential not applied` (`grpc_code`, `detail`, URI — never values).
- **Timeouts:** Gateway `--credential-timeout` = `4s`, `--aws-credential-timeout` = `4.5s` (bounded below Envoy's 5 s ext_proc timeout); `boxe-credprovider-k8s` Secret GET = `3s`; `boxe-credprovider-aws` fetch = `4s`.
- **Caching:** `FetchSecret` and static AWS keys are **never cached** (rotations apply immediately). STS role credentials cache in memory (cap 10,000 entries) per `(Sandbox UID, role)` in both provider and gateway until 5 minutes before expiry (max 55 min staleness on trust-policy revocation at default 1 h session); failed refreshes fail closed and 403 evicts the UID's entries.

## Selecting providers: `credentialProviders`

Key `credentialProviders` in ConfigMap `boxe-system/boxe-install` (flag `--credential-providers` on `boxe-egress`, read at start; parse errors stop startup). Accepts a JSON object or array of `{enabled, name, address, serviceAccount}`:

- `enabled`: default `true`; `{"enabled":false}` disables all provider calls.
- `name`: lower-case DNS-1123 subdomain matching the URI host (unique).
- `address`: `<host>:<port>` (defaulted for bundled providers to `boxe-credprovider-{k8s,aws}.boxe-system.svc:9443`).
- `serviceAccount`: service account in `boxe-system` pinned via component SPIFFE ID `spiffe://<trustDomain>/ns/boxe-system/sa/<serviceAccount>` (defaulted for bundled providers).

## `k8s.boxe.ai`

- **URIs:** `boxe-secret://k8s.boxe.ai/<namespace>/<secret>/<key>` (`FetchSecret`) or `boxe-secret://k8s.boxe.ai/<namespace>/<secret>` (`FetchAWSCredentials`, reads `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY`; ignores `AWS_SESSION_TOKEN`).
- **Checks (in order, pre-read):** caller is `boxe-egress` (`UNAUTHENTICATED`) → URI/path valid (`INVALID_ARGUMENT`) → Sandbox SPIFFE ID valid (`INVALID_ARGUMENT`) → namespace policy allows (`PERMISSION_DENIED`) → GET Secret (missing/denied both return `PERMISSION_DENIED` to prevent existence probing) → key present (`NOT_FOUND`) → static key format (`FAILED_PRECONDITION`).
- **RBAC & network:** ClusterRole grants `get` on `secrets` only (no `list`/`watch`); a namespaced Role grants `get`, `list`, `watch` on ConfigMap `boxe-system/boxe-credprovider-k8s-namespace-policy` only; NetworkPolicy admits `:9443` only from `boxe-system` pods labelled `boxe.ai/credential-client: "true"`.
- **Key flags (`boxe credprovider-k8s`):** `--trust-domain`, `--listen` (`:9443`), `--health-listen` (`:8081`), `--namespace-policy-configmap` (`boxe-credprovider-k8s-namespace-policy`), `--cert-file`, `--key-file`, `--trust-bundle`, `--kubeconfig`.

### The namespace policy

Admin-only ConfigMap `boxe-system/boxe-credprovider-k8s-namespace-policy`, key `namespace-policy.yaml` (not shipped by install; watched live and parsed strictly — edits take effect without restarting the Deployment, and an invalid policy fails closed by denying all grants until fixed; default-deny):

```yaml
policies:
- namespace: research                     # Sandbox namespace
  allowedNamespaces: [research, shared]   # Secret namespaces readable
  secretSelector:                         # optional; omit for all Secrets in allowedNamespaces
    matchLabels: {team: research}         # matchLabels only (no matchExpressions)
```

Grants are additive across entries.

## `aws.boxe.ai`

- **URI:** `boxe-secret://aws.boxe.ai/role/<role ARN>` (`FetchAWSCredentials` only; ARN ≤2048 chars, role name ≤64 chars).
- **Flow:** Validates Sandbox name as STS `RoleSessionName` (2–64 of `[A-Za-z0-9+=,.@_-]`, never truncated) → calls `boxe-identity` `MintSandboxToken` (`aud: sts.amazonaws.com`, retried twice on `UNAVAILABLE`) → calls STS `AssumeRoleWithWebIdentity` (unsigned, no redirects/proxy) → verifies `SubjectFromWebIdentityToken` matches Sandbox SPIFFE ID and expiry >1 min.
- **IAM setup:** Register boxe's token issuer as an IAM OIDC provider (`sts.amazonaws.com`) and scope role trust policies on `<issuer>:aud` + `<issuer>:sub` (`spiffe://<trustDomain>/ns/<ns>/sandbox/*` or exact Sandbox SPIFFE ID — always end namespace prefixes with `/` because `*` matches `/`). Real AWS STS requires a publicly reachable HTTPS issuer URL; currently tested against Floci. Examples: [`examples/aws/`](../../examples/aws/).
- **RBAC & network:** Zero Kubernetes RBAC (`automountServiceAccountToken: false`); NetworkPolicy admits `:9443` only from `boxe.ai/credential-client: "true"`.

### `boxe-credprovider-aws` flags

| Flag | Default | Description |
|---|---|---|
| `--sts-endpoint` | `https://sts.amazonaws.com` | HTTPS STS URL (regional endpoint or simulator; no query/fragment). |
| `--sts-ca-file` | system roots | Optional PEM CA bundle for STS (re-read at most every minute). |
| `--sts-duration` | `1h` | STS session lifetime (15 m–12 h; must be ≤ role max session duration). |
| `--token-lifetime` | `10m` | Sandbox Token lifetime (5–60 m). |
| `--refresh-before` | `5m` | Refresh cached role creds when remaining lifetime falls below this. |
| `--identity-addr` | `boxe-identity.boxe-system.svc:9443` | `boxe-identity` gRPC endpoint (mTLS SPIFFE-pinned). |
| `--trust-domain`, `--listen`, `--health-listen`, `--cert-file`, `--key-file`, `--trust-bundle` | same as k8s provider | Standard component flags. |

## SigV4 at the gateway

On `resignAwsSigV4` rules (`boxe-egress`):
1. Validates the Guest's `AWS4-HMAC-SHA256` signature and checks its credential scope `(region, service)` against AWS hostname conventions (standard, FIPS, dual-stack, S3 virtual/path, VPC endpoints, global endpoints requiring `us-east-1`), or against `endpoint: {region, service}` for non-AWS hosts.
2. Streams body when `x-amz-content-sha256` carries a digest, `UNSIGNED-PAYLOAD`, or `STREAMING-UNSIGNED-PAYLOAD-TRAILER`; otherwise buffers up to `--sigv4-body-limit` (default `1048576` = 1 MiB; `413 body_too_large` above).
3. Refuses (`400 sigv4_invalid`, `credential.failure: SIGV4_*`) missing/malformed `Authorization`, SigV4A, chunk-signed uploads (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`), presigned URLs, raw `+` in query, or signed gateway-stripped headers (`x-request-id`). Refuses `403 HEADER_TOO_LARGE` if signed headers exceed Envoy's 60 KiB cap.

## The gRPC API

Source of truth: [`api/proto/boxe/credprovider/v1/credprovider.proto`](../../api/proto/boxe/credprovider/v1/credprovider.proto).

- **Transport:** gRPC over TLS 1.3 mTLS using `boxe.ai/component-identity` certificates. The server must verify client SPIFFE ID == `spiffe://<trustDomain>/ns/boxe-system/sa/boxe-egress` as its first check (returning `UNAUTHENTICATED` otherwise) and refuse unimplemented RPCs with `INVALID_ARGUMENT`.
- **`FetchSecret(uri, sandbox_spiffe_id)` → `(opaque_bytes)`** (`debug_redact`; never log responses).
- **`FetchAWSCredentials(uri, sandbox_spiffe_id, sandbox_name, sandbox_uid)` → `(access_key_id, secret_access_key, session_token, expire_time)`** (omit `expire_time` for static keys; never return credentials expiring within 1 min).
- **Porting an Agent Substrate provider:** Rename proto package to `boxe.credprovider.v1`, `actor_spiffe_id` → `sandbox_spiffe_id`, and scheme `ate-secret` → `boxe-secret`.
