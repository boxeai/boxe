---
title: Give a Sandbox credentials
weight: 3
description: Let a Sandbox use API keys, tokens and AWS roles that never enter its Guest, through credential URIs, the bundled Kubernetes and AWS providers, and Sandbox Tokens.
---

# Give a Sandbox credentials

A Guest never holds a real credential. It sends a Placeholder, a worthless value, where the credential belongs. The Egress Gateway, outside the VM, replaces it with the real one on the requests a rule allows, or re-signs the request for AWS. The real value exists only in the Egress Gateway's memory for that request and in the Credential Provider that served it.

This guide covers:

- [credential URIs](#credential-uris), how a rule names a credential;
- [a Kubernetes Secret](#a-kubernetes-secret-in-a-header) in a header: bearer tokens, API keys, Basic auth;
- [what can go wrong](#refusals) and [the limits](#limits) that keep the secret safe;
- [AWS](#aws-sigv4): IAM roles per Sandbox, and static keys for S3-compatible stores;
- [Sandbox Tokens](#a-sandbox-token-for-an-oidc-relying-party) for upstreams that accept OIDC tokens;
- [registering another Credential Provider](#register-another-credential-provider).

## Credential URIs

A rule names a credential by URI, never by Secret object:

```text
boxe-secret://<provider>/<path>
```

The host picks a Credential Provider registered with the install; that provider alone interprets the path and decides, by its own default-deny policy, whether the calling Sandbox may have the credential. The install registers two:

| Provider | URI | Serves |
|---|---|---|
| `k8s.boxe.dev` | `boxe-secret://k8s.boxe.dev/<namespace>/<secret>/<key>` | One key of a Kubernetes Secret, for a header |
| `k8s.boxe.dev` | `boxe-secret://k8s.boxe.dev/<namespace>/<secret>` | Static AWS keys from a Secret, for SigV4 re-signing |
| `aws.boxe.dev` | `boxe-secret://aws.boxe.dev/role/<role ARN>` | Temporary credentials for an IAM role, for SigV4 re-signing |

The grammar is checked when the policy is applied: scheme `boxe-secret`, a lower-case DNS host, at least two path segments, no port, query, fragment, percent-encoding, trailing slash, `.` or `..` segment, at most 4096 characters. A URI is a reference, not a secret: it appears in decision events and logs.

## A Kubernetes Secret in a header

The model API key of the [coding agent](egress.md) takes three steps, by two people.

**1. The Secret's owner creates and labels it.** The label is the owner's opt-in: an unlabelled Secret is never served.

```shell
kubectl -n research create secret generic anthropic --from-literal=api-key="$ANTHROPIC_API_KEY"
kubectl -n research label secret anthropic boxe.dev/credential=true
```

The value must be 1 to 16384 bytes of printable ASCII with no leading or trailing space. It is never trimmed: a value with a trailing newline (from `echo` or a file) is refused, not served shortened.

**2. A cluster admin grants the Sandbox's namespace.** The Credential Grant table is ConfigMap `boxe-system/boxe-credprovider-k8s-grants`: one data key per Sandbox namespace, whose value is a YAML list of the namespaces whose labelled Secrets that namespace's Sandboxes may read.

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: boxe-credprovider-k8s-grants
  namespace: boxe-system
data:
  research: |
    - research
    - shared-keys
  billing: "[billing]"
```

Nothing is granted by default, not even a Sandbox's own namespace. The install does not create the ConfigMap, so re-applying the install never resets grants. To grant, change or revoke one namespace without touching the others:

```shell
kubectl -n boxe-system create configmap boxe-credprovider-k8s-grants 2>/dev/null || true
kubectl -n boxe-system patch configmap boxe-credprovider-k8s-grants --type merge \
  -p '{"data":{"research":"[research]"}}'
kubectl -n boxe-system patch configmap boxe-credprovider-k8s-grants --type merge \
  -p '{"data":{"research":null}}'      # revoke
```

- The provider watches the ConfigMap: a change applies from the next request, without a restart. Deleting the ConfigMap revokes everything.
- A key that is not a namespace name, or a value that is not a YAML list of namespace names, grants nothing and is logged; the other entries stay in force.
- A grant is per namespace, not per Secret: every labelled Secret in a granted namespace is usable by every policy of the grantee. Keep organisation-wide keys in a namespace of their own (`shared-keys` above) and grant that.
- Only cluster admins can edit it: nothing in the install grants write access to ConfigMaps in `boxe-system`.

[`examples/model-agent/credential.yaml`](../../examples/model-agent/credential.yaml) holds both objects, the labelled Secret (with a Placeholder value to replace) and the grant of `research` to itself.

Two people therefore decide: the admin who grants the namespace, and the Secret's owner who labels it. Being allowed to write an Egress Policy reaches no Secret by itself.

**3. The policy names it.** A `replaceHeaders` entry replaces one header with an optional `prefix` followed by the credential:

```yaml
      effects:
        replaceHeaders:
        - header: x-api-key
          credentialUri: boxe-secret://k8s.boxe.dev/research/anthropic/api-key
```

Then the Guest sends the header with any Placeholder value:

```shell
curl https://api.anthropic.com/v1/messages -H 'x-api-key: placeholder' ...
```

The three common shapes:

| Upstream wants | Entry | Secret value |
|---|---|---|
| An API-key header | `{header: x-api-key, credentialUri: ...}` | the key |
| A bearer token | `{header: Authorization, prefix: "Bearer ", credentialUri: ...}` | the token |
| HTTP Basic | `{header: Authorization, prefix: "Basic ", credentialUri: ...}` | `base64("<user>:<password>")` |

For Basic, store the encoded pair, for example GitHub's Git endpoint, which takes user `x-access-token` and the token as password:

```shell
kubectl -n research create secret generic github-git \
  --from-literal=basic-auth="$(printf 'x-access-token:%s' "$GITHUB_TOKEN" | base64)"
kubectl -n research label secret github-git boxe.dev/credential=true
```

and make git send a Placeholder header: `git config --global http.https://github.com/.extraHeader "Authorization: Basic placeholder"`. [`git-readonly.yaml`](../../examples/egress-policies/git-readonly.yaml) is the full policy.

`replaceHeaders` takes 1 to 8 entries, each replacing its own header (named once, matched without regard to case). The provider reads the Secret on every call and the gateway keeps no copy, so a rotated, deleted or unlabelled Secret, or a revoked grant, takes effect on the next request.

## Refusals

Every credential failure denies the request; it is never forwarded without the credential. The Guest gets the status and a `boxe-deny-reason` header; the decision event's `credential.failure` has the precise reason.

| Guest gets | Reason | Common causes (`credential.failure`) |
|---|---|---|
| `403` | `credential_refused` | The namespace is not granted (`NAMESPACE_NOT_GRANTED`), the Secret is missing (`SECRET_NOT_FOUND`), unlabelled (`SECRET_NOT_ENABLED`), lacks the key (`KEY_NOT_FOUND`), or its value is empty, too large or not printable ASCII (`VALUE_EMPTY`, `VALUE_TOO_LARGE`, `VALUE_INVALID`); the header was sent twice (`HEADER_REPEATED`); the provider does not serve this kind of credential (`PROVIDER_RPC_NOT_SERVED`); an IAM role refused the Sandbox (`ROLE_DENIED`) |
| `403` | `credential_provider_unknown` | The URI's host is no provider registered in the install (`PROVIDER_NOT_REGISTERED`). No call is made |
| `503` | `credential_unavailable` | The provider is down, slow (4 s timeout, 4.5 s for AWS) or cannot read its store (`DEPENDENCY_UNAVAILABLE`, `DEPENDENCY_TIMEOUT`, `PROVIDER_ERROR`) |

The grant is checked before any Secret is read, so an ungranted namespace never causes a read. See [Operations](operations.md) for reading decision events.

## Limits

These keep the secret out of the Guest. Each is enforced by the gateway, not by convention.

- **The Guest must send the header.** An entry whose header the request does not carry is skipped, and nothing is fetched for it. The Guest's value is discarded unread.
- **A repeated header is refused.** A request carrying a replaced header more than once gets `403` (`HEADER_REPEATED`). A header Envoy already joined into one value reaches the gateway once and is replaced whole.
- **Framing and routing headers cannot carry a credential.** `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `Expect`, `TE`, `Proxy-Authorization` and the like, the gateway's own (`x-request-id`, `boxe-*`, `x-envoy-*`) and the SigV4 headers `X-Amz-Date`, `X-Amz-Security-Token` and `X-Amz-Content-Sha256` are refused when the policy is applied. `prefix` is at most 1024 bytes of printable ASCII, with no leading space. A request whose headers would pass 60 KiB once the credential is written is refused.
- **Only allowed requests get a credential.** The credential is the one of the rule that allowed the request, after routes. A denied request never causes a provider call, and Audit mode never injects one into a would-deny request.
- **`TRACE` and `CONNECT` never get a credential,** even on a rule whose routes are omitted, which otherwise allows any method.
- **Responses are not rewritten.** An allowed route whose response reflects request headers shows the secret to the Guest. Give credential rules routes that list only endpoints that do not reflect. `boxectl lint` warns (BX306) on a credential whose routes are omitted or reach every path below a `**`.
- **Cleartext needs consent.** An `http` rule accepts effects only with `allowCleartextCredential: true`, and only `replaceHeaders`: the credential then crosses the network without TLS from the gateway to the upstream. Lint warns (BX301).
- **One credential per host pattern and port.** Every rule naming the same host pattern, leg and port, across every policy selecting a Sandbox, must give the same effects or all none; otherwise the policies conflict and deny the host. See [Conflicts](egress.md#conflicts-and-rejected-policies).
- **The provider serves only the Egress Gateway.** It accepts only the gateway's component identity, and a NetworkPolicy admits only `boxe-system` pods labelled `boxe.dev/credential-client: "true"`. Either alone keeps other callers out.

Every allowed destination is also a channel out: a Guest that may send to a host can send data there, and an upstream that echoes a credential would show it.

## AWS SigV4

The Guest's AWS SDK signs each request with Placeholder keys. The Egress Gateway checks the signature's shape, strips it and re-signs the request with real credentials for that Sandbox, as the last step after every other header change. The Guest never talks to STS.

### The Guest's Placeholder keys

Set Placeholder keys and the region in the class's `env` (or the Sandbox's own `env`):

```yaml
  env:
  - {name: AWS_ACCESS_KEY_ID, value: AKIABOXEPLACEHOLDER}
  - {name: AWS_SECRET_ACCESS_KEY, value: boxe-placeholder-not-a-secret}
  - {name: AWS_REGION, value: eu-west-1}
  - {name: AWS_DEFAULT_REGION, value: eu-west-1}
  - {name: AWS_STS_REGIONAL_ENDPOINTS, value: regional}
  - {name: AWS_EC2_METADATA_DISABLED, value: "true"}
```

boxe already sets `AWS_CA_BUNDLE` to the Sandbox's trust bundle.

### A role per Team

The bundled `aws.boxe.dev` provider exchanges the Sandbox's own Sandbox Token for role credentials with `AssumeRoleWithWebIdentity`. There is no Credential Grant and no label: the role's trust policy, evaluated by STS against the token's `sub` (the Sandbox's SPIFFE ID), decides which Sandboxes may assume it.

**Once per install, register the boxe token issuer as an IAM OIDC provider**, with audience `sts.amazonaws.com`:

```shell
aws iam create-open-id-connect-provider \
  --url https://<issuer host> --client-id-list sts.amazonaws.com
```

STS fetches the issuer's discovery document and keys itself. The install serves the issuer in-cluster, at `https://boxe-identity-issuer.boxe-system.svc`, with its own serving CA (ClusterTrustBundle signer `boxe.dev/token-issuer`), so an STS endpoint must be able to reach that URL and trust that CA. The role flow is tested end to end against the Floci AWS simulator on kind, which verifies the Sandbox Token against boxe's keys and evaluates the trust policy's `sub`; it is not tested against AWS itself. [Credential Providers](../reference/credential-providers.md#aws-setup) has the full setup, the trust policy's `sub` patterns and every refusal.

**Per Team, create a role** whose trust policy admits that Team's Sandboxes by SPIFFE ID, `spiffe://<trust-domain>/ns/<namespace>/sandbox/<name>`:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/<issuer host>"},
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {"<issuer host>:aud": "sts.amazonaws.com"},
      "StringLike": {"<issuer host>:sub": "spiffe://boxe.local/ns/research/sandbox/*"}
    }
  }]
}
```

This is the shape of IRSA, with a Sandbox in place of a service account. A policy that names another Team's role gets nothing, because STS refuses the `sub`. The session name is the Sandbox's name, so CloudTrail shows which Sandbox acted. Give the role only the permissions the Team's Sandboxes need: routes cannot tell S3 subresources such as `?acl` apart, so IAM is where "read objects, never change the ACL" belongs.

**Name the role in a `resignAwsSigV4` rule:**

```yaml
  - https:
      hosts: [research-data.s3.eu-west-1.amazonaws.com]
      routes:
      - methods: [GET, HEAD, PUT, POST, DELETE]
      effects:
        resignAwsSigV4:
          credentialUri: "boxe-secret://aws.boxe.dev/role/arn:aws:iam::123456789012:role/research-sandbox"
```

The provider caches credentials per Sandbox UID and role until 5 minutes before they expire, so a re-created Sandbox of the same name never receives its predecessor's credentials. A trust-policy change that stops admitting a Sandbox reaches it at the next refresh: at most 55 minutes later with the default one-hour session. A failed refresh denies; credentials close to expiry are never served while STS is failing. [`s3-single-bucket.yaml`](../../examples/egress-policies/s3-single-bucket.yaml) and [`aws-role.yaml`](../../examples/egress-policies/aws-role.yaml) are complete policies (`aws-role.yaml` names no namespace: apply it with `-n research`).

### Hostnames and custom endpoints

The gateway reads the region and service from the credential scope of the Guest's signature and checks them against the hostname: standard, FIPS, dual-stack, S3 virtual-hosted and path-style, STS and VPC endpoints. Use regional hostnames (`bucket.s3.eu-west-1.amazonaws.com`, `sts.eu-west-1.amazonaws.com`) and set `AWS_REGION` to match. The global S3 endpoint `s3.amazonaws.com` accepts only `us-east-1`.

A host that is not an AWS endpoint name (an S3-compatible store, a simulator, a private DNS name) needs `endpoint`, the scope to expect. The Guest's scope must then equal it exactly, and the hostname is not checked against AWS's names:

```yaml
        resignAwsSigV4:
          credentialUri: boxe-secret://k8s.boxe.dev/research/store-keys
          endpoint: {region: us-east-1, service: s3}
```

### Request bodies

| Request | What the gateway does |
|---|---|
| Carries `x-amz-content-sha256` with a hash, `UNSIGNED-PAYLOAD` or `STREAMING-UNSIGNED-PAYLOAD-TRAILER` (S3; the JavaScript SDK sends a hash on every request) | Re-signs from the headers and streams the body |
| No hash header (most other services) | Buffers the body up to 1 MiB, hashes it and re-signs. A larger body gets `413 body_too_large` |
| Chunk-signed streaming upload (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`) | Refused |

### What is refused

A request the gateway cannot re-sign faithfully gets `400 sigv4_invalid`, with the precise reason in the decision event:

- presigned URLs made in the Guest;
- SigV4A (multi-region access points);
- chunk-signed streaming uploads;
- a region or service that does not belong to the hostname;
- a raw `+` in the query string.

### Static keys for an S3-compatible store

For a store without STS, a `k8s.boxe.dev` URI naming a Secret (no key segment) re-signs with fixed keys. The Secret holds exactly the keys `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, carries the label, and lives in a namespace granted to the Sandbox's, as for any k8s credential:

```shell
kubectl -n research create secret generic store-keys \
  --from-literal=AWS_ACCESS_KEY_ID="$KEY_ID" --from-literal=AWS_SECRET_ACCESS_KEY="$SECRET_KEY"
kubectl -n research label secret store-keys boxe.dev/credential=true
```

```yaml
  - https:
      hosts: [store.example.com]
      effects:
        resignAwsSigV4:
          credentialUri: boxe-secret://k8s.boxe.dev/research/store-keys
          endpoint: {region: us-east-1, service: s3}
```

Static keys are never cached: a rotated Secret is used from the next request.

## A Sandbox Token for an OIDC relying party

An upstream of your own that accepts OIDC tokens can authenticate the calling Sandbox instead of a shared key. A `replaceHeaders` entry with `sandboxJwt` puts a Sandbox Token naming the calling Sandbox in the header. No Credential Provider is involved; the gateway gets the token from `boxe-identity`.

```yaml
  - https:
      hosts: [tools.example.com]
      routes:
      - methods: [POST]
        paths: [/v1/run]
      effects:
        replaceHeaders:
        - header: Authorization
          prefix: "Bearer "
          sandboxJwt: {audiences: ["https://tools.example.com"], expirationSeconds: 900}
```

- `audiences` lists exactly one value; `expirationSeconds` is 300 to 3600, with no default. The install's ingress audience and `sts.amazonaws.com` are refused: a token for either would let the upstream act as the Sandbox towards another Sandbox or towards AWS.
- The gateway reuses a token until a third of its lifetime is left.
- As for any header credential, the Guest must send the header, and `TRACE` and `CONNECT` never get it. The Guest never sees the token.
- A `sandboxJwt` entry and a `credentialUri` entry can sit in one `replaceHeaders`, each replacing its own header.

The upstream verifies the token as any OIDC relying party: it fetches `<issuer>/.well-known/openid-configuration` and the JWKS over HTTPS, then checks the RS256 signature, `iss`, `aud` equal to its own audience, and `nbf <= now < exp`. `sub` is the Sandbox's SPIFFE ID; the claim `sandbox.boxe.dev` carries its namespace, name and UID. The issuer is served in-cluster at `https://boxe-identity-issuer.boxe-system.svc`, so the upstream must reach it and trust its serving CA, which pods get from ClusterTrustBundle signer `boxe.dev/token-issuer`:

```yaml
volumes:
- name: issuer-ca
  projected:
    sources:
    - clusterTrustBundle: {signerName: boxe.dev/token-issuer, labelSelector: {}, path: issuer-ca.pem}
```

A Sandbox Token cannot be revoked: it is valid until it expires, even if its Sandbox is deleted.

For calls to another Sandbox's port, use the `sandboxToken` effect instead; see [Ingress](ingress.md#other-sandboxes).

## Register another Credential Provider

A provider for another store (Vault, a cloud secret manager) plugs in without any gateway or API change. The registry is the `credentialProviders` key of ConfigMap `boxe-system/boxe-install`; the install's own entries are:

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

| Field | Rule |
|---|---|
| `name` | The URI host the provider serves: a lower-case DNS name, unique |
| `address` | `<DNS name>:<port>` the gateway dials |
| `spiffeId` | The SPIFFE ID the provider's server certificate must carry exactly: a component of `boxe-system`, `spiffe://<trust-domain>/ns/boxe-system/sa/<service account>`, so only cluster admins can run a pod that presents it |
| `rpcs` | `FetchSecret` (for `replaceHeaders`), `FetchAWSCredentials` (for `resignAwsSigV4`), or both |

To add one:

1. **Implement** `boxe.credprovider.v1.CredentialProviderService` ([`credprovider.proto`](../../api/proto/boxe/credprovider/v1/credprovider.proto)). Answer only the caller `spiffe://<trust-domain>/ns/boxe-system/sa/boxe-egress`; decide, before reading anything, whether the Sandbox in `sandbox_spiffe_id` may have the credential (default deny); serve 1 to 16384 bytes of printable ASCII and never trim; put exactly one `google.rpc.ErrorInfo` (domain `credprovider.boxe.dev`, a `FailureReason` name, metadata `{uri}`) on every refusal. The gateway answers 403 or 503 by the gRPC code. The [credential provider contract](../dev/contracts/credential-provider.md) has the full wire format.
2. **Run it in `boxe-system`** under its own service account, with a component certificate (a projected `podCertificate` volume with signer `boxe.dev/component-identity`, and that signer's ClusterTrustBundle to verify the gateway), serving gRPC over TLS 1.3 and requiring a client certificate. Add a NetworkPolicy that admits its port only from pods labelled `boxe.dev/credential-client: "true"`. `deploy/boxe/boxe-credprovider-k8s.yaml` shows all of it.
3. **Register it** by adding an entry to `credentialProviders`:

   ```yaml
       - name: vault.example.com
         address: vault-provider.boxe-system.svc:9443
         spiffeId: spiffe://boxe.local/ns/boxe-system/sa/vault-provider
         rpcs: [FetchSecret]
   ```

   `boxe-install` is immutable: delete and recreate it, then restart the boxe components, as [Install settings](../reference/install-settings.md#how-components-read-it) describes. `boxe-egress` reads the registry at start and refuses to start with an invalid one.
4. **Use it** in policies: `boxe-secret://vault.example.com/<your path>`. Until it is registered, requests get `403 credential_provider_unknown`; while it is unreachable, `503 credential_unavailable`. `boxectl lint` notes every URI of a non-bundled provider (BX308), since it cannot see the registry.

## Reference

- [Credential Providers](../reference/credential-providers.md): credential URIs, the registry, the `k8s.boxe.dev` and `aws.boxe.dev` providers (grant table, flags, every refusal), AWS IAM setup, SigV4 re-signing, and the gRPC API for writing a provider.
- [EgressPolicy API](../reference/egresspolicy.md#effects): `replaceHeaders`, `resignAwsSigV4`, `sandboxJwt` and `sandboxToken`, field by field.
- [Decision events](../reference/decision-events.md): the `credential` fields and every failure reason.
- [Install settings](../reference/install-settings.md#credential-provider-registry): `credentialProviders`, the grant table and the other `boxe-install` keys.
- [Security](../security.md): what protects credentials, and the residual risks.
