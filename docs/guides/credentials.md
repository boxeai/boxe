---
title: Give a Sandbox credentials
weight: 3
description: Inject Kubernetes Secrets, AWS SigV4 role/static credentials, and Sandbox Tokens at the Egress Gateway without exposing them to the Guest.
---

# Give a Sandbox credentials

Guests hold only Placeholder values. On route-allowed requests, `boxe-egress` fetches real credentials from a Credential Provider via Credential URI (`boxe-secret://<provider>/<path>`) and injects or re-signs them in flight. Full details: [Credential Providers reference](../reference/credential-providers.md) and [EgressPolicy effects](../reference/egresspolicy.md#effects).

Bundled providers:

| Provider | URI | Serves |
|---|---|---|
| `k8s.boxe.dev` | `boxe-secret://k8s.boxe.dev/<namespace>/<secret>/<key>` | One Secret key for `replaceHeaders` |
| `k8s.boxe.dev` | `boxe-secret://k8s.boxe.dev/<namespace>/<secret>` | Static AWS keys (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`) for `resignAwsSigV4` |
| `aws.boxe.dev` | `boxe-secret://aws.boxe.dev/role/<role ARN>` | Temporary STS role credentials for `resignAwsSigV4` |

## Kubernetes Secrets in headers

1. **Create the Secret:**
   ```shell
   kubectl -n research create secret generic anthropic --from-literal=api-key="$ANTHROPIC_API_KEY"
   ```
   (Trailing CR/LF are trimmed by the gateway; empty values or remaining control characters fail closed with `503`.)

2. **Grant access as a cluster admin** via ConfigMap `boxe-system/boxe-credprovider-k8s-namespace-policy` (nothing is granted by default, not even a Sandbox's own namespace; optional `secretSelector.matchLabels` narrows which Secrets match), then restart `boxe-credprovider-k8s`:
   ```yaml
   apiVersion: v1
   kind: ConfigMap
   metadata: {name: boxe-credprovider-k8s-namespace-policy, namespace: boxe-system}
   data:
     namespace-policy.yaml: |
       policies:
       - namespace: research
         allowedNamespaces: [research, shared-keys]
   ```
   ```shell
   kubectl -n boxe-system rollout restart deployment/boxe-credprovider-k8s
   ```

3. **Reference it in `replaceHeaders`:**
   ```yaml
   effects:
     replaceHeaders:
     - header: x-api-key
       credentialUri: boxe-secret://k8s.boxe.dev/research/anthropic/api-key
   ```
   Common shapes: API key (`header: x-api-key`), Bearer token (`header: Authorization, prefix: "Bearer "`), HTTP Basic (`header: Authorization, prefix: "Basic "` with base64-encoded `<user>:<pass>` — see [`git-readonly.yaml`](../../examples/egress-policies/git-readonly.yaml)).

Key safety guarantees:
- The Guest must send the target header (with any Placeholder); otherwise nothing is fetched or injected.
- Denied requests, Audit would-denies, `TRACE`, and `CONNECT` never receive credentials.
- `k8s.boxe.dev` never caches Secrets (rotations/deletions apply on the next request).
- Every failure fails closed (`403 credential_refused`, `500 credential_provider_unknown`, or `503 credential_unavailable`).
- Restrict credential rules to narrow routes that never echo request headers back to the Guest.

## AWS SigV4

The Guest's AWS SDK signs requests using Placeholder env vars set on the class/Sandbox (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, `AWS_DEFAULT_REGION`, `AWS_STS_REGIONAL_ENDPOINTS=regional`, `AWS_EC2_METADATA_DISABLED=true`; boxe sets `AWS_CA_BUNDLE`). `boxe-egress` verifies the credential scope against the hostname, strips the Guest signature, and re-signs with real credentials.

### IAM role per namespace (`aws.boxe.dev`)

`boxe-credprovider-aws` exchanges a Sandbox Token (`aud: sts.amazonaws.com`) via `AssumeRoleWithWebIdentity` with the Sandbox name as session name (no k8s namespace policy needed — the IAM trust policy decides). Complete manifests live in [`examples/aws/`](../../examples/aws/):

1. **Register boxe's token issuer as an IAM OIDC provider** (`--client-id-list sts.amazonaws.com`). Note: real AWS STS requires the issuer URL to be publicly reachable over HTTPS; currently tested against the in-cluster Floci simulator.
2. **Create a role** whose trust policy checks both `aud: sts.amazonaws.com` and `sub` (e.g. `StringLike: spiffe://boxe.local/ns/research/sandbox/*`), and grant least-privilege IAM permissions (remember EgressPolicy routes ignore query strings like S3 `?acl`).
3. **Reference the role** in `resignAwsSigV4`:
   ```yaml
   - https:
       hosts: [research-data.s3.eu-west-1.amazonaws.com]
       effects:
         resignAwsSigV4:
           credentialUri: "boxe-secret://aws.boxe.dev/role/arn:aws:iam::123456789012:role/research-sandbox"
   ```

Role credentials are cached per `(Sandbox UID, role)` until 5 minutes before expiry (max 55 min staleness on trust-policy revocation with default 1 h sessions).

### Static keys & custom endpoints

For S3-compatible stores or simulators, use a `k8s.boxe.dev/<namespace>/<secret>` URI (Secret holding `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY`, never cached) and set `endpoint: {region, service}`:

```yaml
- https:
    hosts: [store.example.com]
    effects:
      resignAwsSigV4:
        credentialUri: boxe-secret://k8s.boxe.dev/research/store-keys
        endpoint: {region: us-east-1, service: s3}
```

Body handling: requests with `x-amz-content-sha256` (`<hash>`, `UNSIGNED-PAYLOAD`, or `STREAMING-UNSIGNED-PAYLOAD-TRAILER`) stream; unsigned bodies buffer up to 1 MiB (`413 body_too_large` above). Presigned URLs, SigV4A, chunk-signed uploads, and raw `+` in queries return `400 sigv4_invalid`.

## Sandbox Tokens for OIDC relying parties

To authenticate a calling Sandbox to your own OIDC-aware service without a shared secret, use `sandboxJwt` in `replaceHeaders` (one audience, `expirationSeconds` 300–3600; `sts.amazonaws.com` is refused):

```yaml
effects:
  replaceHeaders:
  - header: Authorization
    prefix: "Bearer "
    sandboxJwt: {audiences: ["https://tools.example.com"], expirationSeconds: 900}
```

The upstream verifies the RS256 JWT against `https://boxe-identity-issuer.boxe-system.svc` (trusting `ClusterTrustBundle` signer `boxe.dev/component-identity`), checking `iss`, `aud`, `exp`/`nbf`, and `sub` (the Sandbox's SPIFFE ID). Sandbox Tokens cannot be revoked before expiry.

## Add a custom Credential Provider

1. Implement `boxe.credprovider.v1.CredentialProviderService` ([`credprovider.proto`](../../api/proto/boxe/credprovider/v1/credprovider.proto); see [gRPC API reference](../reference/credential-providers.md#the-grpc-api)), accepting only caller `spiffe://<trust-domain>/ns/boxe-system/sa/boxe-egress` over TLS 1.3 mTLS with default-deny authorization.
2. Deploy it in `boxe-system` with its own service account, a cert-manager `Certificate` issued from `boxe-component-ca-intermediate` (URI `spiffe://<trust-domain>/ns/boxe-system/sa/<sa>`) projected alongside `ClusterTrustBundle` `boxe.dev/component-identity`, and a NetworkPolicy admitting port 9443 from `boxe.dev/credential-client: "true"` (see `deploy/charts/boxe/templates/boxe-credprovider-k8s.yaml`).
3. Register it in `boxe-install`'s `credentialProviders` setting (`{"name":"vault.example.com","address":"...","serviceAccount":"..."}`) and restart `boxe-egress`.
