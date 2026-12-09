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
- [selecting another Credential Provider](#select-another-credential-provider).

## Credential URIs

A rule names a credential by URI, never by Secret object:

```text
boxe-secret://<provider>/<path>
```

The host picks a Credential Provider the install selects; that provider alone interprets the path and decides, by its own default-deny policy, whether the calling Sandbox may have the credential. The install selects two:

| Provider | URI | Serves |
|---|---|---|
| `k8s.boxe.dev` | `boxe-secret://k8s.boxe.dev/<namespace>/<secret>/<key>` | One key of a Kubernetes Secret, for a header |
| `k8s.boxe.dev` | `boxe-secret://k8s.boxe.dev/<namespace>/<secret>` | Static AWS keys from a Secret, for SigV4 re-signing |
| `aws.boxe.dev` | `boxe-secret://aws.boxe.dev/role/<role ARN>` | Temporary credentials for an IAM role, for SigV4 re-signing |

The grammar is checked when the policy is applied: scheme `boxe-secret`, a lower-case DNS host, at least two path segments, no port, query, fragment, percent-encoding, trailing slash, `.` or `..` segment, at most 4096 characters. A URI is a reference, not a secret: it appears in decision events and logs.

## A Kubernetes Secret in a header

The model API key of the [coding agent](egress.md) takes three steps.

**1. Create the Secret.**

```shell
kubectl -n research create secret generic anthropic --from-literal=api-key="$ANTHROPIC_API_KEY"
```

The gateway trims trailing CR and LF from the value, so a key saved from `echo` or a file works. It refuses a value that is then empty or still holds a control character.

**2. A cluster admin grants the Sandbox's namespace.** The k8s provider's namespace policy, as Agent Substrate's, is the ConfigMap `boxe-credprovider-k8s-namespace-policy` in `boxe-system`. Each policy lets the Sandboxes of one namespace read the Secrets of the namespaces it lists:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: boxe-credprovider-k8s-namespace-policy
  namespace: boxe-system
data:
  namespace-policy.yaml: |
    policies:
    - namespace: research
      allowedNamespaces: [research, shared-keys]
```

Nothing is granted by default, not even a Sandbox's own namespace. The install ships no namespace policy, so re-applying the install never resets it. The provider reads it once, at start, so restart it after every edit:

```shell
kubectl -n boxe-system edit configmap boxe-credprovider-k8s-namespace-policy   # or apply your file
kubectl -n boxe-system rollout restart deployment/boxe-credprovider-k8s
kubectl -n boxe-system logs deployment/boxe-credprovider-k8s | grep 'namespace policy loaded'
```

While the restarted pods come up, and for a short time after (until the CNI applies the provider's NetworkPolicy to them), some credential requests get `503 credential_unavailable`. That is the retryable fail-closed answer, not a refusal.

- Grants add up: a namespace may read a Secret any of its policies admits.
- A policy may narrow its grant with `secretSelector: {matchLabels: {...}}`: only Secrets carrying every one of those labels are served. Without one, a grant is per namespace: every Secret in a granted namespace is usable by every policy of the grantee. Keep organisation-wide keys in a namespace of their own (`shared-keys` above) and grant that, and keep Secrets no Sandbox should use out of granted namespaces.
- The file is parsed strictly: an unknown field or an invalid namespace or label stops the provider from starting, and every credential is then `503 credential_unavailable` until it is fixed. It never falls back to granting more.
- Only cluster admins can write ConfigMaps in `boxe-system`; no boxe component can.

[`examples/model-agent/credential.yaml`](../../examples/model-agent/credential.yaml) holds both objects, the Secret (with a Placeholder value to replace) and a namespace policy granting `research` to itself. Applying it replaces the whole policy: merge it into yours if you have one.

Being allowed to write an Egress Policy reaches no Secret by itself: a cluster admin's grant decides.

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
```

and make git send a Placeholder header: `git config --global http.https://github.com/.extraHeader "Authorization: Basic placeholder"`. [`git-readonly.yaml`](../../examples/egress-policies/git-readonly.yaml) is the full policy.

`replaceHeaders` takes 1 to 8 entries, each replacing its own header (named once, matched without regard to case). The provider reads the Secret on every call and the gateway keeps no copy, so a rotated or deleted Secret, or a revoked grant, takes effect on the next request.

## Refusals

Every credential failure denies the request; it is never forwarded without the credential. The Guest gets the status and a `boxe-deny-reason` header. The status comes from the provider's gRPC code, as in Agent Substrate:

| Guest gets | Reason | Causes |
|---|---|---|
| `403` | `credential_refused` | The provider answered `PERMISSION_DENIED` (the namespace is not granted, the Secret is missing, an IAM role refused the Sandbox), `NOT_FOUND` (the Secret lacks the key), or any other code |
| `500` | `credential_provider_unknown` | No selected provider serves the URI: its host is not in the install setting `credentialProviders`. No call is made |
| `503` | `credential_unavailable` | The provider answered `UNAVAILABLE` or `DEADLINE_EXCEEDED`: it is down, slow (4 s timeout, 4.5 s for AWS) or cannot read its store. Also a served value that is empty or holds a control character. Retrying can succeed |

The grant is checked before any Secret is read, so an ungranted namespace never causes a read. A missing Secret is refused like an ungranted one, so a Sandbox cannot probe which Secrets exist. The gateway logs the provider's code and message with the credential URI, never the value; see [Operations](operations.md).

## Limits

These keep the secret out of the Guest. Each is enforced by the gateway, not by convention.

- **The Guest must send the header.** An entry whose header the request does not carry is skipped, and nothing is fetched for it. The Guest's value is discarded unread.
- **Every value the Guest sent is replaced.** The gateway overwrites the header: a header sent more than once leaves the gateway once, with the credential.
- **Host and the gateway's own headers cannot carry a credential.** `header` is an HTTP field name; `Host`, `boxe-*` and `x-envoy-*` are refused when the policy is applied. `prefix` is any field value without control characters (tab is allowed), written verbatim.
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

The bundled `aws.boxe.dev` provider exchanges the Sandbox's own Sandbox Token for role credentials with `AssumeRoleWithWebIdentity`. There is no namespace policy: the role's trust policy, evaluated by STS against the token's `sub` (the Sandbox's SPIFFE ID), decides which Sandboxes may assume it.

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

For a store without STS, a `k8s.boxe.dev` URI naming a Secret (no key segment) re-signs with fixed keys. The Secret holds exactly the keys `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` and lives in a namespace granted to the Sandbox's, as for any k8s credential:

```shell
kubectl -n research create secret generic store-keys \
  --from-literal=AWS_ACCESS_KEY_ID="$KEY_ID" --from-literal=AWS_SECRET_ACCESS_KEY="$SECRET_KEY"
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

## Select another Credential Provider

A provider for another store (Vault, a cloud secret manager) plugs in without any gateway or API change. The Egress Gateway calls the providers the install setting `credentialProviders` selects, as Agent Substrate's `--credential-provider`: a JSON object or array of `{enabled, name, address, serviceAccount}`. The install selects the two bundled ones:

```yaml
credentialProviders: '[{"name":"k8s.boxe.dev"},{"name":"aws.boxe.dev"}]'
```

| Key | Rule |
|---|---|
| `enabled` | Default `true`; `{"enabled":false}` turns injection off |
| `name` | The URI host the provider serves: a lower-case DNS name |
| `address` | `<DNS name>:<port>` the gateway dials; defaulted for the bundled providers |
| `serviceAccount` | The provider's service account in `boxe-system`. The gateway accepts the server only with the component SPIFFE ID `spiffe://<trust-domain>/ns/boxe-system/sa/<serviceAccount>`, so only cluster admins can run a pod that presents it. Defaulted for the bundled providers |

To add one:

1. **Implement** `boxe.credprovider.v1.CredentialProviderService` ([`credprovider.proto`](../../api/proto/boxe/credprovider/v1/credprovider.proto)). Answer only the caller `spiffe://<trust-domain>/ns/boxe-system/sa/boxe-egress`; decide, before reading anything, whether the Sandbox in `sandbox_spiffe_id` may have the credential (default deny); refuse with `NOT_FOUND` or `PERMISSION_DENIED` when it cannot (the gateway answers 403), `UNAVAILABLE` or `DEADLINE_EXCEEDED` when your store cannot be read now (503). A Substrate provider ports by renaming the package, `actor_spiffe_id` to `sandbox_spiffe_id` and the scheme `ate-secret` to `boxe-secret`. The [Credential Providers reference](../reference/credential-providers.md#the-grpc-api) has the full wire format.
2. **Run it in `boxe-system`** under its own service account, with a component certificate (a projected `podCertificate` volume with signer `boxe.dev/component-identity`, and that signer's ClusterTrustBundle to verify the gateway), serving gRPC over TLS 1.3 and requiring a client certificate. Add a NetworkPolicy that admits its port only from pods labelled `boxe.dev/credential-client: "true"`. `deploy/charts/boxe/templates/boxe-credprovider-k8s.yaml` shows all of it.
3. **Select it** in `credentialProviders`, beside the bundled ones:

   ```yaml
   credentialProviders: '[{"name":"k8s.boxe.dev"},{"name":"aws.boxe.dev"},{"name":"vault.example.com","address":"vault-provider.boxe-system.svc:9443","serviceAccount":"vault-provider"}]'
   ```

   `boxe-install` is immutable: replace it as for any install setting ([install](../install.md)), and restart `boxe-egress`, which reads the setting at start. A value that does not parse stops the gateway from starting.
4. **Use it** in policies: `boxe-secret://vault.example.com/<your path>`. Until it is selected, requests get `500 credential_provider_unknown`; while it is unreachable, `503 credential_unavailable`. `boxectl lint` notes every URI of a non-bundled provider (BX308), since it cannot see the install's selection.

## Reference

- [Credential Providers](../reference/credential-providers.md): credential URIs, the `credentialProviders` setting and the namespace policy, the `k8s.boxe.dev` and `aws.boxe.dev` providers (flags, every refusal), AWS IAM setup, SigV4 re-signing, and the gRPC API for writing a provider.
- [EgressPolicy API](../reference/egresspolicy.md#effects): `replaceHeaders`, `resignAwsSigV4`, `sandboxJwt` and `sandboxToken`, field by field.
- [Decision events](../reference/decision-events.md): the `credential` fields.
- [Install settings](../reference/install-settings.md): the `boxe-install` keys, labels and flags.
- [Security](../security.md): what protects credentials, and the residual risks.
