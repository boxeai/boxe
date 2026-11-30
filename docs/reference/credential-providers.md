---
title: Credential Providers
weight: 5
description: Credential URIs, the CredentialProvider and CredentialGrant kinds, the bundled Kubernetes and AWS providers with their flags and every refusal, AWS IAM setup, SigV4 re-signing, and the gRPC API for writing your own provider.
---

# Credential Providers

A Credential Provider turns a Credential URI plus a Sandbox identity into a real credential for the Egress Gateway. The gateway never reads a secret store itself: for each request a rule allows and whose effect names a `credentialUri`, it sends the URI and the calling Sandbox's verified SPIFFE ID to the provider the URI names, and the provider decides, by its own default-deny policy, whether to answer. Every failure denies the request; it is never forwarded without its credential.

The install ships two providers:

| Provider name | Component | Serves | Decides by |
|---|---|---|---|
| `k8s.boxe.dev` | `boxe-credprovider-k8s` | One key of a Kubernetes Secret (`FetchSecret`), and static AWS keys from a Secret (`FetchAWSCredentials`) | A CredentialGrant and the Secret's `boxe.dev/credential: "true"` label, both required |
| `aws.boxe.dev` | `boxe-credprovider-aws` | Temporary credentials for an IAM role (`FetchAWSCredentials`) | The role's IAM trust policy, evaluated by AWS STS against the Sandbox Token's `sub` |

Any other store (Vault, a cloud secret manager) can be added as a provider of its own: see [Write your own provider](#write-your-own-provider).

## Example

A Team's API key in a header, and an IAM role for one S3 bucket:

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata:
  name: data-agent
  namespace: research
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/profile: data-agent}
  rules:
  - https:
      hosts: [api.anthropic.com]
      routes:
      - methods: [POST]
        paths: [/v1/messages]
      effects:
        replaceHeaders:
        - header: x-api-key
          credentialUri: boxe-secret://k8s.boxe.dev/research/anthropic/api-key
  - https:
      hosts: [research-data.s3.eu-west-1.amazonaws.com]
      effects:
        resignAwsSigV4:
          credentialUri: boxe-secret://aws.boxe.dev/role/arn:aws:iam::123456789012:role/research-sandbox
```

The first rule is served only when a CredentialGrant lets namespace `research` read Secrets in `research`, and Secret `research/anthropic` carries the label `boxe.dev/credential: "true"`. The second is served only when the trust policy of role `research-sandbox` admits the calling Sandbox's SPIFFE ID. [`examples/aws/`](../../examples/aws/) has the AWS side: the OIDC provider command, trust and permissions policies, and a SandboxClass with Placeholder keys.

## Overview

### Credential URIs

```text
boxe-secret://<provider>/<path>
```

The host names the provider; the provider alone interprets the path. The grammar is checked by the CRD schema when a policy is applied, and again by the Egress Gateway:

| Rule | Detail |
|---|---|
| Scheme | `boxe-secret` |
| Host | A lower-case DNS-1123 subdomain: the name of a registered provider |
| Path | At least two segments, none empty |
| Segment characters | Letters, digits and `-._~!$&'()*+,;=:@` (RFC 3986 `pchar` without `%`). A segment is never `.` or `..` |
| Refused | A port, userinfo, a query (even an empty `?`), a fragment, percent-encoding, a trailing slash |
| Length | At most 4096 characters |

The gateway checks only this grammar. Whether a path has the shape a provider wants is the provider's check: a URI the provider cannot parse is refused at request time with `403 credential_refused` (`REQUEST_INVALID`). For the bundled providers, `boxectl lint` reports a wrong shape before you apply the policy (BX307; see [`boxectl`](./boxectl.md)).

A URI is a reference, not a secret. It appears in decision events, logs and every refusal.

### How the gateway picks a provider

For every credential URI, before any call:

| Case | Guest gets | Decision event `reason` | `credential.failure` | Provider called |
|---|---|---|---|---|
| The gateway has not listed the CredentialProviders yet | 503 | `credential_unavailable` | `PROVIDER_REGISTRY_NOT_LOADED` | No |
| The host is a registered provider that lists the RPC the effect needs | The provider's answer | see [below](#403-or-503) | the provider's reason, on refusal | Once |
| The host has no valid CredentialProvider | 403 | `credential_provider_unknown` | `PROVIDER_NOT_REGISTERED` | No |
| The host is registered but does not list the RPC (a `replaceHeaders` URI on `aws.boxe.dev`, say) | 403 | `credential_refused` | `PROVIDER_RPC_NOT_SERVED` | No |

`replaceHeaders` with a `credentialUri` needs `FetchSecret`; `resignAwsSigV4` needs `FetchAWSCredentials`. `sandboxJwt` entries and the `sandboxToken` effect call no provider: the gateway gets the token from `boxe-identity` itself.

The gateway calls a provider only for a request the policy allowed, never for a request it denies, and never for an Audit would-deny. For `replaceHeaders` it calls only for entries whose header the request carries, in header order; the first failure refuses the request and later entries are not fetched.

### 403 or 503

The provider's gRPC status code alone decides what the Guest gets. The `FailureReason` in the error goes into the decision event's `credential.failure` and the log.

| gRPC code | Guest gets | Decision event `reason` | Meaning |
|---|---|---|---|
| `INVALID_ARGUMENT`, `PERMISSION_DENIED`, `NOT_FOUND`, `FAILED_PRECONDITION` | 403 | `credential_refused` | The credential cannot be served for this Sandbox. Retrying does not help until something changes |
| `UNAVAILABLE`, `DEADLINE_EXCEEDED`, `UNAUTHENTICATED`, any other code, a transport failure, the gateway's own deadline | 503 | `credential_unavailable` | The provider or its store is down, slow, or refused the gateway as caller (a deployment fault). Retry |

The request is not forwarded in either case. The gateway does not retry within one request; the Guest may.

The gateway also refuses on its own:

| `credential.failure` | Guest gets | When |
|---|---|---|
| `HEADER_REPEATED` | 403 `credential_refused` | The request carries a header of the `replaceHeaders` effect more than once. Checked before any call |
| `HEADER_TOO_LARGE` | 403 `credential_refused` | The request's headers would pass Envoy's 60 KiB limit once the credentials, or the new SigV4 signature and session token, are written |
| `VALUE_INVALID` (and the other value reasons) | 403 `credential_refused` | The gateway re-checks every served value with the same [value rules](#value-rules) as the k8s provider, and every served AWS key pair before signing |
| `PROVIDER_ERROR` | 503 `credential_unavailable` | The error carries no `FailureReason`: a transport failure or the gateway's deadline |
| `PROVIDER_NOT_CONFIGURED` | 503 `credential_unavailable` | The gateway runs with no provider client at all |
| `PROVIDER_REGISTRY_NOT_LOADED` | 503 `credential_unavailable` | The gateway's first list of CredentialProviders is not in yet. Checked before any call |
| `SANDBOX_IDENTITY_MISSING` | 503 `credential_unavailable` | A `resignAwsSigV4` request on a tunnel that carries no Sandbox identity |

See [Decision events](./decision-events.md#credential-failures) for every value of `credential.failure`.

### Timeouts

| Bound | Default | Set by | Rule |
|---|---|---|---|
| One `FetchSecret` call | 4 s | `boxe-egress` `--credential-timeout` | Positive and at most 4.5 s: the inner `ext_proc`'s 5 s message timeout less 500 ms, so the gateway, not Envoy, answers the Guest. `boxe-extproc` refuses to start otherwise |
| One `FetchAWSCredentials` call | 4.5 s | `boxe-egress` `--aws-credential-timeout` | As above, and strictly above the AWS provider's own 4 s bound, so the Guest gets the provider's reason rather than the gateway's timeout |
| One Secret read in `boxe-credprovider-k8s` | 3 s | fixed | A slow API server shows as `DEPENDENCY_TIMEOUT` |
| One role fetch in `boxe-credprovider-aws` (token, then STS) | 4 s | fixed | A slow STS or `boxe-identity` shows as `DEPENDENCY_TIMEOUT` |

### What is cached

| Credential | Gateway | Provider |
|---|---|---|
| `FetchSecret` values (`k8s.boxe.dev` and any other provider) | Never. Every injected request is one call per header | `boxe-credprovider-k8s`: never. Each call is one direct GET of the Secret |
| Static AWS keys (`k8s.boxe.dev/<namespace>/<secret>`) | Never: they carry no expiry | Never |
| IAM role credentials (`aws.boxe.dev`) | In memory, per (URI, Sandbox SPIFFE ID, Sandbox UID), until 5 minutes before `expire_time`. Successes only. A 403 refusal drops that entry; a refusal about the Sandbox (`SANDBOX_NOT_ELIGIBLE`, `SANDBOX_MISMATCH`, `SANDBOX_ID_INVALID`, `SESSION_NAME_INVALID`) drops every entry of the Sandbox UID | In memory, per (Sandbox UID, role ARN). See [Caching and refresh](#caching-and-refresh) |

So a rotated, deleted or unlabelled Secret, or a revoked grant, takes effect on the next request. Both caches hold at most 10000 entries; beyond that, new credentials are used but not cached. A Sandbox deleted and re-created under the same name has a new UID, so it never meets its predecessor's entries.

## CredentialProvider

`credentialproviders.boxe.samueltorres.github.io`, cluster-scoped, short name `credprovider`. One object registers one provider with the install: its name is the URI host it serves. The Egress Gateway calls only providers registered this way. The install ships two, in [`deploy/boxe/credential-providers.yaml`](../../deploy/boxe/credential-providers.yaml):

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

| Field | Type | Required | Description | Validation |
|---|---|---|---|---|
| `metadata.name` | string | yes | The URI host the provider serves. | A DNS-1123 subdomain, which the API server enforces; unique, as every name. |
| `spec` | object | yes | Where the provider listens, who it is and what it serves. | |
| `spec.address` | string | yes | Where the gateway dials the provider. | `<DNS name>:<port>`, port 1 to 65535 without leading zeros; at most 259 characters. |
| `spec.serviceAccount` | string | yes | The provider's service account in `boxe-system`. The gateway accepts the server only with the component SPIFFE ID `spiffe://<trustDomain>/ns/boxe-system/sa/<serviceAccount>`. | A DNS-1123 subdomain. There is no namespace field: a provider runs in the install namespace, where only cluster admins run workloads, so no Team can present its identity. |
| `spec.rpcs` | list of string | yes | The RPCs the provider serves. The gateway never calls it with another. | `FetchSecret`, `FetchAWSCredentials` or both, each once. |
| `status` | object | no | Written by `boxe-controller`. | |
| `status.observedGeneration` | integer | no | The generation the conditions describe. | |
| `status.conditions` | list | no | One condition, `Accepted`. | |

Every `spec` field is required, so no absence allows more, and unknown fields are refused. `Accepted` is `True` (reason `Accepted`) when the gateway uses the object, with a message naming the address, the pinned SPIFFE ID and the RPCs; `False` (reason `Invalid`) with the problem otherwise. It reports only: the gateway checks every object itself with the same rules.

- **Live.** `boxe-egress` watches CredentialProviders and applies each change without a restart. It dials each one over mTLS, keeps the connection while the address and service account stay the same, and closes a replaced or removed one 30 seconds later so calls on it can finish. Each change is logged as `credential provider` with `event` `register`, `update` or `remove`.
- **Invalid objects.** One that the gateway cannot decode, holds a field this build does not know, or breaks a rule above is not registered, and is logged as `CredentialProvider refused`; its URIs get `403 credential_provider_unknown`.
- **Not listed yet.** Until the gateway's first list of CredentialProviders is in, every credential is refused with `503 credential_unavailable` (`PROVIDER_REGISTRY_NOT_LOADED`), and its `/readyz` fails. A watch error after that keeps the last list while it lists again.
- **No provider.** With no CredentialProvider, every credential URI gets `403 credential_provider_unknown`.
- **Who may write.** Cluster admins only: nothing in the install grants anyone else a write. `boxe-egress` may list and watch them; `boxe-controller` may read them and patch their status.
- **Re-applying the install** resets `k8s.boxe.dev` and `aws.boxe.dev` to the shipped objects and leaves any other CredentialProvider alone.

## `k8s.boxe.dev`

`boxe-credprovider-k8s` serves Kubernetes Secrets. It is the only boxe component that can read a Team's Secrets.

### URI forms

| URI | RPC | Effect | Serves |
|---|---|---|---|
| `boxe-secret://k8s.boxe.dev/<namespace>/<secret>/<key>` | `FetchSecret` | `replaceHeaders` | The value of `<key>` in Secret `<namespace>/<secret>` |
| `boxe-secret://k8s.boxe.dev/<namespace>/<secret>` | `FetchAWSCredentials` | `resignAwsSigV4` | Static AWS keys: the values of keys `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` of Secret `<namespace>/<secret>` |

`<namespace>` is a DNS-1123 label, `<secret>` a DNS-1123 subdomain, `<key>` a valid Secret key. Any other number of segments, or a segment that breaks these rules, is refused as `REQUEST_INVALID`.

Static keys: the key names are fixed; a URI names a Secret, never a key. There is no session token: a key named `AWS_SESSION_TOKEN` in the Secret is ignored, and the gateway signs without `X-Amz-Security-Token` (it removes one the Guest sent). The access key ID must be 1 to 128 letters, digits, `_` or `-`; the secret access key follows the [value rules](#value-rules). Static keys suit S3-compatible stores; for AWS itself, prefer a role.

### Who may read a Secret

Both must hold, and the provider checks them in this order:

1. **A CredentialGrant** lets the Sandbox's namespace (from its SPIFFE ID) read Secrets in `<namespace>`. Checked before anything is read, so an ungranted namespace never causes a Secret read.
2. **The Secret carries the label `boxe.dev/credential: "true"`.** Its owner's opt-in.

So two people decide: a cluster admin, who grants the namespace, and the Secret's owner, who labels it. Being allowed to write an Egress Policy reaches no Secret, not even one in the policy's own namespace.

### CredentialGrant

`credentialgrants.boxe.samueltorres.github.io`, cluster-scoped, short name `credgrant`. Each object lets the Sandboxes of one namespace read the labelled Secrets of the namespaces it lists. The provider's grant table is all valid CredentialGrants together.

```yaml
# Sandboxes in research may read labelled Secrets in research and shared-keys.
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: CredentialGrant
metadata: {name: research}
spec:
  sandboxNamespace: research
  secretNamespaces: [research, shared-keys]
---
# Sandboxes in billing, only in billing.
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: CredentialGrant
metadata: {name: billing}
spec:
  sandboxNamespace: billing
  secretNamespaces: [billing]
```

| Field | Type | Required | Description | Validation |
|---|---|---|---|---|
| `metadata.name` | string | yes | Any name; it carries no meaning. | A DNS-1123 subdomain. |
| `spec` | object | yes | Who may read what. | |
| `spec.sandboxNamespace` | string | yes | The namespace whose Sandboxes are granted. | A DNS-1123 label. |
| `spec.secretNamespaces` | list of string | yes | The namespaces whose labelled Secrets they may read. Name the Sandbox namespace itself to grant its own Secrets. | 1 to 64 DNS-1123 labels, each once. No wildcard. |
| `status` | object | no | Written by `boxe-controller`. | |
| `status.observedGeneration` | integer | no | The generation the conditions describe. | |
| `status.conditions` | list | no | One condition, `Accepted`: `True` (reason `Accepted`) when the provider uses the grant, with a message saying what it grants; `False` (reason `Invalid`) otherwise. | |

| Rule | Detail |
|---|---|
| Default deny | The install ships no CredentialGrant. Without one for a namespace nothing is granted to it, not even its own Secrets. Re-applying the install manifests never touches a CredentialGrant. |
| Grants add up | Sandbox namespace A may read Secret namespace B when any valid CredentialGrant has `sandboxNamespace` A and lists B. Revoke by deleting or editing the object that grants it. |
| Per namespace, not per Secret | A grant covers every labelled Secret in the granted namespace, for every policy of the grantee. Keep organisation-wide keys in a namespace of their own and grant that. |
| Invalid objects | One that does not decode, holds a field this build does not know, or breaks a rule above grants nothing and is logged at error level as `CredentialGrant refused; it grants nothing`. Every other grant stays in force, so a mistake in one never widens or revokes another. |
| Live | The provider watches CredentialGrants and applies each change from the next request, without a restart. Each load is logged as `grant table loaded` with the `event`, the `grant` that changed and its `resource_version`, the `resource_version` of every grant loaded (`versions`) and the whole table (`grants`). |
| Not listed yet | Until the provider's first list of CredentialGrants is in, every fetch is refused as `DEPENDENCY_UNAVAILABLE` (503) and its `/readyz` fails. A watch error after that keeps the last table while it lists again. |
| Who may write | Cluster admins only: nothing in the install grants anyone else a write. The provider may get, list and watch them; `boxe-controller` may read them and patch their status. |

Grant and revoke:

```sh
kubectl apply -f - <<'YAML'
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: CredentialGrant
metadata: {name: research}
spec: {sandboxNamespace: research, secretNamespaces: [research, shared-keys]}
YAML
kubectl get credentialgrants                     # Sandboxes, Secrets, Accepted
kubectl delete credentialgrant research          # revoke
```

### The opt-in label

A Secret is served only when it carries the label `boxe.dev/credential` with the exact value `"true"`:

```sh
kubectl -n research create secret generic anthropic --from-literal=api-key="$ANTHROPIC_API_KEY"
kubectl -n research label secret anthropic boxe.dev/credential=true
```

Without it the provider refuses with `SECRET_NOT_ENABLED`, even in a granted namespace.

### Value rules

A served value, from `FetchSecret` or as the secret access key of static keys, must be:

- 1 to 16384 bytes (`VALUE_EMPTY`, `VALUE_TOO_LARGE`);
- printable ASCII, `0x20` to `0x7E`: no control character of any kind, so no tab, CR, LF or trailing newline, and nothing above `0x7E` (`VALUE_INVALID`);
- without a leading or trailing space, which an HTTP header would silently drop (`VALUE_INVALID`).

A value is never trimmed or repaired: a Secret created with `echo` and its trailing newline is refused, not served shortened. A refusal says what is wrong, never which byte or where.

### Not cached

The provider keeps no copy of any Secret: each call is one direct GET from the API server, and the gateway never caches the value. A rotated Secret is served from the next request; a deleted or unlabelled one is refused from the next request.

### Checks and refusals

In order; the first failure answers. Steps 1 to 4 read nothing.

| # | Check | Refusal (code, reason) |
|---|---|---|
| 1 | The caller is the Egress Gateway, `spiffe://<trustDomain>/ns/boxe-system/sa/boxe-egress` | `UNAUTHENTICATED`, `CALLER_NOT_EGRESS_GATEWAY` |
| 2 | `uri` is set and parses; its host is `k8s.boxe.dev`; its path has the RPC's shape | missing, malformed or wrong shape: `INVALID_ARGUMENT`, `REQUEST_INVALID`. Another provider's host: `INVALID_ARGUMENT`, `REFERENCE_UNSUPPORTED` |
| 3 | `sandbox_spiffe_id` is a Sandbox SPIFFE ID in the provider's trust domain | `INVALID_ARGUMENT`, `SANDBOX_ID_INVALID` |
| 4 | The CredentialGrants are listed, and one grants the Sandbox's namespace the URI's namespace | not listed yet: `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE`. Not granted: `PERMISSION_DENIED`, `NAMESPACE_NOT_GRANTED` |
| 5 | GET the Secret | not found: `NOT_FOUND`, `SECRET_NOT_FOUND`. Timed out: `DEADLINE_EXCEEDED`, `DEPENDENCY_TIMEOUT`. Any other error, including the provider's own access refused: `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE` |
| 6 | The Secret carries `boxe.dev/credential: "true"` | `PERMISSION_DENIED`, `SECRET_NOT_ENABLED` |
| 7 | The key exists (for static keys, both keys) | `NOT_FOUND`, `KEY_NOT_FOUND` |
| 8 | The value follows the [value rules](#value-rules); for static keys, the access key ID is 1 to 128 of `[A-Za-z0-9_-]` | `FAILED_PRECONDITION`, `VALUE_EMPTY`, `VALUE_TOO_LARGE` or `VALUE_INVALID` |

For static keys `sandbox_name` and `sandbox_uid` are not used.

### `boxe-credprovider-k8s` flags

`boxe-credprovider-k8s run`:

| Flag | Default | Manifest value | Description |
|---|---|---|---|
| `--namespace` | `$POD_NAMESPACE`, else `boxe-system` | `boxe-system` | The install namespace, of the Egress Gateway's SPIFFE ID. |
| `--trust-domain` | `boxe.local` | `boxe-install` `trustDomain` | The SPIFFE trust domain. |
| `--listen` | `:9443` | `:9443` | gRPC listen address. |
| `--health-listen` | `:8081` | `:8081` | Plain HTTP `/readyz`. Fails until the CredentialGrants are listed. |
| `--credential-bundle` | `/var/run/boxe-id/credentialbundle.pem` | same | The component certificate and key (a projected `podCertificate` volume). |
| `--trust-bundle` | `/var/run/boxe-id/ca.pem` | same | The component trust bundle (a projected ClusterTrustBundle). |
| `--kubeconfig` | empty: in-cluster | unset | A kubeconfig file, for running outside the cluster. |

### `boxe-credprovider-k8s` RBAC and network

From [`deploy/boxe/boxe-credprovider-k8s.yaml`](../../deploy/boxe/boxe-credprovider-k8s.yaml):

| Object | Grants |
|---|---|
| ClusterRole `boxe-credprovider-k8s` | `get` on `secrets`, cluster-wide. No `list` or `watch`, which would return every Secret's data. Teams are namespaces created after install, and RBAC cannot narrow by label, so this cannot be smaller; the CredentialGrants and the label narrow it. The same ClusterRole has `get`, `list`, `watch` on `credentialgrants`, nothing more. |
| NetworkPolicy `boxe-credprovider-k8s` | Admits the gRPC port 9443 only from pods in `boxe-system` labelled `boxe.dev/credential-client: "true"`, which only the `boxe-egress` pods carry. The health port 8081 stays open for the kubelet. |

The NetworkPolicy is a second layer: on a CNI that does not enforce NetworkPolicy, the caller check (step 1) alone keeps every other caller out. The Deployment runs two replicas.

## `aws.boxe.dev`

`boxe-credprovider-aws` gets temporary credentials for an IAM role on behalf of one Sandbox. No CredentialGrant and no label applies: the role's IAM trust policy decides which Sandboxes may assume it.

### URI form

```text
boxe-secret://aws.boxe.dev/role/<role ARN>
```

For `resignAwsSigV4` only; the provider serves only `FetchAWSCredentials`. The role ARN must be:

- `arn:<partition>:iam::<12 digits>:role/<path/name>`, where the partition is `aws` or `aws-` followed by lower-case letters (`aws-cn`, `aws-us-gov`), and each path segment and the name are made of `[A-Za-z0-9+=,.@_-]`;
- at most 2048 characters, with a role name (after the last `/`) of at most 64.

Anything else is `REQUEST_INVALID`.

### How it works

For each fetch that its cache cannot answer:

1. **Session name.** The session name is the Sandbox's identity name: the last segment of its SPIFFE ID, which is the Sandbox's name for a boxe Sandbox (`spiffe://<td>/ns/<namespace>/sandbox/<name>`), or the agent-sandbox Sandbox's name for one created directly (`.../direct/<name>`). It must be a valid STS `RoleSessionName`, 2 to 64 of `[A-Za-z0-9+=,.@_-]`; a longer name (or a one-character name) is refused with `SESSION_NAME_INVALID`, never truncated, since a truncated name could equal another Sandbox's. CloudTrail shows this name. Keep Sandbox names that use AWS at 64 characters or fewer.
2. **Sandbox Token.** It asks `boxe-identity` (`MintSandboxToken`) for a Sandbox Token for the Sandbox's namespace, name and UID, with audience `sts.amazonaws.com` (one string) and a lifetime of `--token-lifetime`. `boxe-identity` mints only for a Sandbox whose pod is running, and only for `boxe-egress` and `boxe-credprovider-aws`. An `UNAVAILABLE` answer is retried twice, after 200 ms and 600 ms. The provider checks that the token names exactly the Sandbox the gateway saw (SPIFFE ID, namespace, name, UID), else it discards it (`SANDBOX_MISMATCH`).
3. **STS.** It calls `AssumeRoleWithWebIdentity` at `--sts-endpoint` with the role ARN, the session name, the token and `DurationSeconds` = `--sts-duration`. The call is unsigned (the token authenticates it), never follows a redirect and uses no HTTP proxy. The token is dropped when the call returns.
4. **Check.** If STS reports `SubjectFromWebIdentityToken`, it must equal the Sandbox's SPIFFE ID (`SANDBOX_MISMATCH`). The credentials must be well-formed and valid for at least another minute (`DEPENDENCY_UNAVAILABLE`).

The Sandbox Token's claims, as STS sees them:

| Claim | Value |
|---|---|
| `iss` | The issuer URL, `https://boxe-identity-issuer.boxe-system.svc` by default (`boxe-identity --issuer`) |
| `sub` | The Sandbox's SPIFFE ID: `spiffe://<trustDomain>/ns/<namespace>/sandbox/<name>`, or `.../direct/<name>` for an agent-sandbox Sandbox created directly. A Sandbox re-created under the same name has the same `sub`, so trust policies follow the name |
| `aud` | `sts.amazonaws.com`, a single string |
| `exp`, `nbf`, `iat`, `jti` | Standard. The token is signed RS256 |

No other path gets a token for `sts.amazonaws.com` to anyone: a `sandboxJwt` entry naming that audience is refused when the policy is applied.

### AWS setup

The steps below are AWS's IRSA pattern with a Sandbox in place of a service account. [`examples/aws/`](../../examples/aws/) has every file.

#### 1. The issuer must be reachable by STS

STS verifies each Sandbox Token by fetching the issuer's discovery document (`<issuer>/.well-known/openid-configuration`) and its keys (`<issuer>/openid/v1/jwks`) over HTTPS. Today boxe serves the issuer in-cluster only, at `https://boxe-identity-issuer.boxe-system.svc`, with a serving certificate from its own CA (ClusterTrustBundle `boxe.dev:token-issuer:primary`, signer `boxe.dev/token-issuer`).

- **AWS STS cannot reach an in-cluster Service.** Using AWS itself needs the issuer at a URL AWS can reach over the internet, set as `boxe-identity --issuer` (and `--issuer-dns-names` for its serving certificate), with that URL exposed to the internet. The install does not ship a way to expose it, and this has not been tested.
- **The role flow is tested end to end against the Floci AWS simulator on kind**, which runs in the cluster, trusts the issuer's serving CA, verifies the token against boxe's keys and evaluates the trust policy's `aud` and `sub`. It is not tested against AWS.
- Changing `--issuer` changes every token's `iss`; the IAM OIDC provider URL must equal it exactly.

#### 2. Register the issuer as an IAM OIDC provider

Once per AWS account and issuer, with client ID (audience) `sts.amazonaws.com`:

```sh
aws iam create-open-id-connect-provider \
  --url https://<issuer host> \
  --client-id-list sts.amazonaws.com
```

The provider's ARN is `arn:aws:iam::<account>:oidc-provider/<issuer host>`. The trust policy's condition keys are `<issuer host>:aud` and `<issuer host>:sub`. See [`examples/aws/oidc-provider.sh`](../../examples/aws/oidc-provider.sh).

#### 3. Create a role with a trust policy

The trust policy admits Sandboxes by `sub`. It must check `aud` too, so that a token minted for another audience never assumes the role.

All the Sandboxes of one namespace (Team), [`trust-policy.json`](../../examples/aws/trust-policy.json):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/boxe-issuer.example.com"},
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {"boxe-issuer.example.com:aud": "sts.amazonaws.com"},
        "StringLike": {"boxe-issuer.example.com:sub": "spiffe://boxe.local/ns/research/sandbox/*"}
      }
    }
  ]
}
```

One Sandbox only, [`trust-policy-one-sandbox.json`](../../examples/aws/trust-policy-one-sandbox.json): use `StringEquals` on the whole SPIFFE ID:

```json
"Condition": {
  "StringEquals": {
    "boxe-issuer.example.com:aud": "sts.amazonaws.com",
    "boxe-issuer.example.com:sub": "spiffe://boxe.local/ns/research/sandbox/data-agent-1"
  }
}
```

| To admit | `sub` condition |
|---|---|
| Every boxe Sandbox in namespace `research` | `StringLike` `spiffe://<trustDomain>/ns/research/sandbox/*` |
| Also agent-sandbox Sandboxes created directly in `research` | `StringLike` `spiffe://<trustDomain>/ns/research/*` |
| One Sandbox, `data-agent-1` | `StringEquals` `spiffe://<trustDomain>/ns/research/sandbox/data-agent-1` |
| Several namespaces | `StringLike` with a list of patterns, one per namespace |

`*` in `StringLike` also matches `/`, so end a namespace pattern with `/`, as above: `ns/research*` would also admit `ns/research-other`. The trust domain is the install's `trustDomain` (`boxe.local` as shipped). A Sandbox deleted and re-created under the same name matches the same condition.

#### 4. Give the role its permissions

Give the role only what its Sandboxes need. Egress Policy routes cannot tell S3 subresources apart (`?acl`, `?policy` and `?delete` differ only in the query string), so IAM is where "read and write objects, never change the ACL" belongs. [`permissions-policy.json`](../../examples/aws/permissions-policy.json), objects of one bucket:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListTheBucket",
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::research-data"
    },
    {
      "Sid": "ReadWriteObjects",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::research-data/*"
    }
  ]
}
```

The role's maximum session duration must be at least `--sts-duration` (1 hour by default, which every role allows): STS refuses a longer `DurationSeconds` than the role permits, and the provider reports that as `ROLE_DENIED`.

#### 5. Name the role in a policy, and give the Guest Placeholder keys

```yaml
  - https:
      hosts: [research-data.s3.eu-west-1.amazonaws.com]
      effects:
        resignAwsSigV4:
          credentialUri: boxe-secret://aws.boxe.dev/role/arn:aws:iam::123456789012:role/research-sandbox
```

The Guest's AWS SDK must sign with something, so the class (or the Sandbox) sets Placeholder keys and the region. [`examples/aws/class.yaml`](../../examples/aws/class.yaml):

| Variable | Value | Why |
|---|---|---|
| `AWS_ACCESS_KEY_ID` | any Placeholder, for example `AKIABOXEPLACEHOLDER` | The SDK signs with it. Printable ASCII without `/`, `,`, `=`, `;` or spaces, at most 128 characters |
| `AWS_SECRET_ACCESS_KEY` | any Placeholder | Discarded with the signature |
| `AWS_REGION`, `AWS_DEFAULT_REGION` | the bucket's region, for example `eu-west-1` | The gateway checks the signature's region against the hostname; the SDK must sign for the regional endpoint |
| `AWS_STS_REGIONAL_ENDPOINTS` | `regional` | Older SDKs otherwise use the global STS endpoint |
| `AWS_EC2_METADATA_DISABLED` | `"true"` | Stops the SDK looking for instance credentials |

Do not set `AWS_CA_BUNDLE`: boxe sets it to the Sandbox's trust bundle, and a class may not. The Guest never talks to STS and never sees the role credentials.

### Caching and refresh

| Behaviour | Detail |
|---|---|
| Key | (Sandbox UID, role ARN). An entry also records the SPIFFE ID, namespace and name it was obtained for; a lookup that differs in any of them drops it. A re-created Sandbox (same name, new UID) never gets its predecessor's credentials. |
| Served from cache | While the credentials have more than `--refresh-before` (5 minutes) left. |
| Refresh | The first call inside the refresh margin fetches new credentials (a new token and a new STS call). Concurrent calls for the same Sandbox and role share one fetch. |
| Failed refresh | Denies. Credentials inside the refresh margin are never served while STS or `boxe-identity` is failing, because a refusal may mean the trust policy no longer admits the Sandbox. |
| Refusals | Never cached. `SANDBOX_NOT_ELIGIBLE` from a deleted Sandbox or a stale UID, and `SANDBOX_MISMATCH`, drop every entry of the UID. |
| Sweep | Lapsed entries are dropped every minute. At most 10000 entries per replica. |
| Replicas | One. Each replica caches on its own, so more replicas mean more STS calls, not wrong answers. |

The gateway caches the same credentials per (URI, SPIFFE ID, UID) until 5 minutes before they expire, independently of `--refresh-before`.

**How long a trust-policy change takes.** A change that stops admitting a Sandbox takes effect at the next STS call for that Sandbox and role: at most `--sts-duration` minus the larger margin of the two caches after the last successful call. With the defaults, 1 hour less 5 minutes: 55 minutes. A shorter `--sts-duration` tightens it. Permissions-policy changes apply at AWS on the next request, since they are evaluated per request. A Sandbox Token cannot be revoked; it only has to outlive the STS call (10 minutes by default).

If `--refresh-before` is at least `--sts-duration` less one minute, no credentials are ever cached and every request makes an STS call.

### `boxe-credprovider-aws` flags

`boxe-credprovider-aws run`:

| Flag | Default | Manifest value | Description |
|---|---|---|---|
| `--sts-endpoint` | `https://sts.amazonaws.com` | same | The STS endpoint. An `https` URL with a host and no query, fragment or userinfo. A regional endpoint (`https://sts.eu-west-1.amazonaws.com`) or a simulator. There is no separate region flag: the endpoint fixes the region. |
| `--sts-ca-file` | empty: the system roots | unset | A PEM bundle that replaces the system roots for the STS endpoint. Re-read at most every minute, so a rotated file needs no restart. The hostname is still verified. |
| `--sts-duration` | `1h` | unset | `DurationSeconds` asked of STS, 15 minutes to 12 hours. Must not exceed the role's maximum session duration, or STS refuses (`ROLE_DENIED`). |
| `--token-lifetime` | `10m` | unset | The Sandbox Token's lifetime, 5 to 60 minutes. It only has to outlive the STS call. |
| `--refresh-before` | `5m` | unset | Cached role credentials with less than this left are renewed on the next call. |
| `--identity-addr` | `boxe-identity.<namespace>.svc:9443` | `boxe-identity.boxe-system.svc:9443` | The `boxe-identity` gRPC address. Dialled over mTLS and accepted only as `spiffe://<trustDomain>/ns/<namespace>/sa/boxe-identity`. |
| `--namespace` | `$POD_NAMESPACE`, else `boxe-system` | `boxe-system` | The install namespace: of the Egress Gateway's and `boxe-identity`'s SPIFFE IDs. |
| `--trust-domain` | `boxe.local` | `boxe-install` `trustDomain` | The SPIFFE trust domain. |
| `--listen` | `:9443` | `:9443` | gRPC listen address. |
| `--health-listen` | `:8081` | `:8081` | Plain HTTP `/readyz`, always ready once serving. |
| `--credential-bundle` | `/var/run/boxe-id/credentialbundle.pem` | same | The component certificate and key. |
| `--trust-bundle` | `/var/run/boxe-id/ca.pem` | same | The component trust bundle. |

The STS client gives up on a dial or TLS handshake after 3 s and on response headers after 4 s, within the 4 s fetch bound.

### `aws.boxe.dev` refusals

| Reason | gRPC code | Guest gets | Meaning |
|---|---|---|---|
| `CALLER_NOT_EGRESS_GATEWAY` | `UNAUTHENTICATED` | 503 | The caller is not `boxe-egress`: a deployment fault. |
| `REQUEST_INVALID` | `INVALID_ARGUMENT` | 403 | The URI is missing, malformed or not `role/<role ARN>`; or `boxe-identity` refused the token request as invalid. |
| `REFERENCE_UNSUPPORTED` | `INVALID_ARGUMENT` | 403 | The URI names another provider, or the call is `FetchSecret`, which this provider does not serve. |
| `SANDBOX_ID_INVALID` | `INVALID_ARGUMENT` | 403 | `sandbox_spiffe_id` is not a Sandbox SPIFFE ID in the trust domain, `sandbox_name` is not a DNS-1123 subdomain, or `sandbox_uid` is not 1 to 128 of `[A-Za-z0-9-]`. |
| `SANDBOX_MISMATCH` | `PERMISSION_DENIED` | 403 | The Sandbox `boxe-identity` (or STS) knows is not the one the gateway saw: for a directly created Sandbox, `sandbox_name` differs from its SPIFFE ID; the minted token names another identity; or STS reports another subject. |
| `SESSION_NAME_INVALID` | `FAILED_PRECONDITION` | 403 | The Sandbox's identity name is not a valid `RoleSessionName` (2 to 64 of `[A-Za-z0-9+=,.@_-]`). Use a shorter Sandbox name. |
| `SANDBOX_NOT_ELIGIBLE` | `FAILED_PRECONDITION` | 403 | `boxe-identity` refused a token for this Sandbox: not found, UID stale, pod not running, not claimed. Never cached: asked again on the next request. |
| `ROLE_DENIED` | `PERMISSION_DENIED` | 403 | STS refused `AssumeRoleWithWebIdentity`: the trust policy does not admit this `sub` or `aud`, the role or the OIDC provider does not exist, the token was rejected, or `DurationSeconds` exceeds the role's maximum session duration. The provider's log has the STS error code and message. |
| `DEPENDENCY_UNAVAILABLE` | `UNAVAILABLE` | 503 | STS throttled or failed (`Throttling`, `ThrottlingException`, `RequestLimitExceeded`, `IDPCommunicationError`, `ServiceUnavailable`, `InternalFailure`, `InternalError`, HTTP 429 or 5xx), could not be reached, or returned malformed credentials or credentials valid for under a minute; or `boxe-identity` is unavailable (after the retries) or refused this provider as a minter. |
| `DEPENDENCY_TIMEOUT` | `DEADLINE_EXCEEDED` | 503 | STS or `boxe-identity` did not answer within the 4 s bound. |

`IDPCommunicationError` usually means STS could not fetch the issuer's discovery document or keys: see [step 1](#1-the-issuer-must-be-reachable-by-sts).

### `boxe-credprovider-aws` RBAC and network

From [`deploy/boxe/boxe-credprovider-aws.yaml`](../../deploy/boxe/boxe-credprovider-aws.yaml):

- **No Kubernetes access.** No Role or ClusterRole, and `automountServiceAccountToken: false`. Its service account exists only for its component certificate, which is also what `boxe-identity` checks before minting. It reads no Secret: static keys are `k8s.boxe.dev`'s.
- **NetworkPolicy `boxe-credprovider-aws`** admits port 9443 only from `boxe-system` pods labelled `boxe.dev/credential-client: "true"` (the `boxe-egress` pods), as for the k8s provider. The caller check stands on its own without it.
- It needs outbound HTTPS to the STS endpoint and gRPC to `boxe-identity`.

## SigV4 at the gateway

A `resignAwsSigV4` rule makes the gateway re-sign the AWS Signature Version 4 requests it allows. The Guest's SDK signs with Placeholder keys; the gateway checks that signature's shape, strips it and signs again with the provider's credentials, as its last change to the request. Fields: [EgressPolicy `resignAwsSigV4`](./egresspolicy.md#effect-fields).

| Topic | Behaviour |
|---|---|
| Order | Parse and check the Guest's signature (400 on any refusal); refuse a body over the limit when `Content-Length` says so (413); get credentials (gateway cache, then the provider); sign. No provider call for a request refused before. |
| Region and service | Taken from the credential scope of the Guest's own signature, never from configuration, and checked against the hostname: standard, FIPS and dual-stack endpoints, S3 virtual-hosted and path-style, access points, S3 Control, VPC interface endpoints, and the global endpoints (`sts.amazonaws.com`, `iam.amazonaws.com`, `s3.amazonaws.com`, ...), which accept only `us-east-1`. Use regional hostnames and set `AWS_REGION` to match. |
| `endpoint` | For a host that is not an AWS endpoint name (an S3-compatible store, a simulator, a private DNS name): the Guest's scope must equal `endpoint.region` and `endpoint.service` exactly, and the hostname is not checked. |
| Signed headers | The Guest's set, plus `host` and `x-amz-date` always, and `x-amz-security-token` when the credentials have a session token. Hop-by-hop headers are never signed. A Guest that signed `x-request-id` or `boxe-sandbox-token`, which the gateway removes, is refused. |
| Written | `Authorization`, `X-Amz-Date`, and `X-Amz-Security-Token` for role credentials (removed for static keys). The body is never changed. |
| Body: payload hash header | `x-amz-content-sha256` with a hex digest, `UNSIGNED-PAYLOAD` or `STREAMING-UNSIGNED-PAYLOAD-TRAILER`: signed from the header, the body streams unread. |
| Body: no hash header | A request without a body is signed with the empty hash. A request with one is buffered whole, up to `--sigv4-body-limit`, hashed and signed. |
| `--sigv4-body-limit` | On `boxe-egress` `extproc`. Default and manifest value `1048576` (1 MiB); 1 KiB to 64 MiB. Envoy's inner listener buffers at most 1 MiB per connection (`per_connection_buffer_limit_bytes` in the manifest), so raising the flag needs that raised too. |
| `400 sigv4_invalid` | No `Authorization` header; SigV4A; an algorithm other than `AWS4-HMAC-SHA256`; a malformed `Authorization`; a chunk-signed streaming upload (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD` and variants); an invalid `x-amz-content-sha256`; a presigned URL; a missing, repeated or malformed signed header; a bad request target, including a raw `+` in the query; a scope that does not match the host. `credential.failure` names which (`SIGV4_*`). |
| `413 body_too_large` | A body to buffer over the limit. Written by the gateway when `Content-Length` says so, by Envoy otherwise. |
| `403 credential_refused` (`HEADER_TOO_LARGE`) | The signed headers, with the session token, would pass Envoy's 60 KiB limit. |

## The gRPC API

Definition: [`api/proto/boxe/credprovider/v1/credprovider.proto`](../../api/proto/boxe/credprovider/v1/credprovider.proto), package `boxe.credprovider.v1`.

```proto
service CredentialProviderService {
  rpc FetchSecret(FetchSecretRequest) returns (FetchSecretResponse);
  rpc FetchAWSCredentials(FetchAWSCredentialsRequest) returns (FetchAWSCredentialsResponse);
}
```

| RPC | Called for | Returns |
|---|---|---|
| `FetchSecret` | A `replaceHeaders` entry with a `credentialUri` | The credential bytes, written after the entry's `prefix` |
| `FetchAWSCredentials` | A `resignAwsSigV4` effect | AWS keys, and for temporary credentials a session token and expiry |

A provider serves the RPCs its CredentialProvider lists. Called with another, it still runs its caller check and then refuses with `INVALID_ARGUMENT` / `REFERENCE_UNSUPPORTED`, reading nothing.

### FetchSecretRequest

| Field | Number | Type | Description |
|---|---|---|---|
| `uri` | 1 | string | Required. The rule's `credentialUri`, exactly as written. |
| `sandbox_spiffe_id` | 2 | string | Required. The SPIFFE ID from the verified Sandbox Certificate of the tunnel the request came in on, never anything the Guest sent: `spiffe://<trustDomain>/ns/<namespace>/sandbox/<name>` or `spiffe://<trustDomain>/ns/<namespace>/direct/<name>`. |

### FetchSecretResponse

| Field | Number | Type | Description |
|---|---|---|---|
| `opaque_bytes` | 1 | bytes, `debug_redact` | The credential, unmodified. 1 to 16384 bytes of printable ASCII with no leading or trailing space; the gateway checks again and refuses anything else, never trimming it. |

### FetchAWSCredentialsRequest

| Field | Number | Type | Description |
|---|---|---|---|
| `uri` | 1 | string | Required. The `resignAwsSigV4.credentialUri`. |
| `sandbox_spiffe_id` | 2 | string | Required. As in `FetchSecretRequest`. |
| `sandbox_name` | 3 | string | The Sandbox's `metadata.name`, from the identity extension of the same verified Sandbox Certificate. Always sent. Needed to mint a token for it. |
| `sandbox_uid` | 4 | string | The Sandbox's `metadata.uid`, from the same extension. Always sent. Key any cache by it, so a re-created Sandbox never gets its predecessor's credentials. |

### FetchAWSCredentialsResponse

| Field | Number | Type | Description |
|---|---|---|---|
| `access_key_id` | 1 | string, `debug_redact` | 1 to 128 of `[A-Za-z0-9_-]`. |
| `secret_access_key` | 2 | string, `debug_redact` | Printable ASCII with no leading or trailing space. |
| `session_token` | 3 | string, `debug_redact` | For temporary credentials; empty for static keys. |
| `expire_time` | 4 | `google.protobuf.Timestamp` | When temporary credentials expire. Unset for static keys. When set, the gateway caches the credentials until 5 minutes before it; when unset, it never caches them. Never return credentials that expire within a minute. |

`debug_redact` does not stop protobuf-go from printing a message's fields, so neither side may log, print or wrap a response.

### Errors

Every refusal is a gRPC status with:

- a code from the table below;
- a message safe to log: it may name the URI and the Sandbox, never a credential, and never which byte of a value is wrong;
- exactly one `google.rpc.ErrorInfo` detail with `domain` `credprovider.boxe.dev`, `reason` a `FailureReason` value name, and `metadata` exactly `{"uri": "<the request's uri>"}` (empty when the request had none).

The gateway answers the Guest by the code alone ([403 or 503](#403-or-503)) and puts the reason in `credential.failure`. A reason this build does not know, or an error without an `ErrorInfo` of this domain, is reported as `PROVIDER_ERROR`.

### FailureReason

| Value | Number | gRPC code | Guest gets | Decision event `reason` | Meaning |
|---|---|---|---|---|---|
| `FAILURE_REASON_UNSPECIFIED` | 0 | — | — | — | Never sent. |
| `CALLER_NOT_EGRESS_GATEWAY` | 1 | `UNAUTHENTICATED` | 503 | `credential_unavailable` | The caller is not the Egress Gateway. A deployment fault, logged at error level by the gateway. |
| `REQUEST_INVALID` | 2 | `INVALID_ARGUMENT` | 403 | `credential_refused` | The request is empty, or the URI is not one this provider can parse. |
| `SANDBOX_ID_INVALID` | 3 | `INVALID_ARGUMENT` | 403 | `credential_refused` | The Sandbox identity fields are malformed or in another trust domain. |
| `REFERENCE_UNSUPPORTED` | 4 | `INVALID_ARGUMENT` | 403 | `credential_refused` | The URI names another provider, or this provider does not serve this RPC. |
| (reserved) | 5 | | | | Never sent. |
| `SECRET_NOT_ENABLED` | 6 | `PERMISSION_DENIED` | 403 | `credential_refused` | The Secret lacks `boxe.dev/credential: "true"`. |
| `SECRET_NOT_FOUND` | 7 | `NOT_FOUND` | 403 | `credential_refused` | No such Secret. |
| `KEY_NOT_FOUND` | 8 | `NOT_FOUND` | 403 | `credential_refused` | The Secret has no such key. |
| `VALUE_EMPTY` | 9 | `FAILED_PRECONDITION` | 403 | `credential_refused` | The value is empty. |
| `VALUE_INVALID` | 10 | `FAILED_PRECONDITION` | 403 | `credential_refused` | The value holds a control character or a byte outside printable ASCII, or a leading or trailing space; or an access key ID outside `[A-Za-z0-9_-]`. |
| `VALUE_TOO_LARGE` | 11 | `FAILED_PRECONDITION` | 403 | `credential_refused` | The value is over 16384 bytes. |
| `DEPENDENCY_UNAVAILABLE` | 12 | `UNAVAILABLE` | 503 | `credential_unavailable` | The store (or STS, or `boxe-identity`) cannot be used, or the provider's own access policy is not loaded yet. Retry. |
| `DEPENDENCY_TIMEOUT` | 13 | `DEADLINE_EXCEEDED` | 503 | `credential_unavailable` | The store did not answer in time. |
| `SANDBOX_MISMATCH` | 14 | `PERMISSION_DENIED` | 403 | `credential_refused` | The Sandbox known by this name and UID is not the one in `sandbox_spiffe_id`. |
| `SANDBOX_NOT_ELIGIBLE` | 15 | `FAILED_PRECONDITION` | 403 | `credential_refused` | `boxe-identity` refused a Sandbox Token for this Sandbox. |
| `SESSION_NAME_INVALID` | 16 | `FAILED_PRECONDITION` | 403 | `credential_refused` | The Sandbox name is not a valid STS session name. |
| `ROLE_DENIED` | 17 | `PERMISSION_DENIED` | 403 | `credential_refused` | STS refused to let this Sandbox assume the role. |
| `NAMESPACE_NOT_GRANTED` | 18 | `PERMISSION_DENIED` | 403 | `credential_refused` | No CredentialGrant lets the Sandbox's namespace read Secrets in the URI's namespace. |

A provider of your own may send any of these reasons with its code; they are not specific to Kubernetes or AWS where the meaning fits (`SECRET_NOT_FOUND` for a missing Vault path, say).

### Caller identity

A provider answers the Egress Gateway and nobody else. The gateway's identity is `spiffe://<trustDomain>/ns/boxe-system/sa/boxe-egress`: the single URI SAN of the client certificate verified in the TLS handshake. The bundled providers complete the handshake for any component certificate of the trust domain and then refuse every caller but the gateway with `UNAUTHENTICATED` / `CALLER_NOT_EGRESS_GATEWAY` as their first check, before reading the request or any store, so a wrong caller sees a clear refusal rather than a handshake failure.

### Transport

| Rule | Detail |
|---|---|
| Protocol | gRPC over TLS 1.3, at the CredentialProvider's `spec.address`. |
| Server certificate | A component certificate whose SPIFFE ID is exactly `spiffe://<trustDomain>/ns/boxe-system/sa/<spec.serviceAccount>`. The gateway checks the SPIFFE ID, not a DNS name. In practice: a projected `podCertificate` volume with signer `boxe.dev/component-identity`, in a pod in `boxe-system` under the registered service account. |
| Client certificate | Required. Verify it against the component trust bundle (ClusterTrustBundle of signer `boxe.dev/component-identity`), re-read so a rotation needs no restart. A handshake without one, or with one that does not chain, fails before any RPC; the gateway then sees `UNAVAILABLE` (503). |
| Message size | The bundled providers accept requests of at most 16 KiB. |
| Reachability | A NetworkPolicy admitting the gRPC port only from `boxe-system` pods labelled `boxe.dev/credential-client: "true"`, as the bundled providers have. |

### Write your own provider

1. **Implement** `boxe.credprovider.v1.CredentialProviderService` from the proto: `FetchSecret`, `FetchAWSCredentials` or both. Embed the generated `Unimplemented...Server` for the RPC you do not serve, or answer it with `REFERENCE_UNSUPPORTED` after the caller check.
2. **Check the caller first.** Refuse every peer but `spiffe://<trustDomain>/ns/boxe-system/sa/boxe-egress` with `UNAUTHENTICATED` / `CALLER_NOT_EGRESS_GATEWAY`, before reading anything.
3. **Parse the URI strictly.** Check the host is your registered name (else `REFERENCE_UNSUPPORTED`) and the path has exactly the shape you serve (else `REQUEST_INVALID`). The gateway checks only the generic grammar.
4. **Decide before you read, default deny.** Take the Sandbox's namespace and name from `sandbox_spiffe_id` (and check its trust domain). Grant nothing unless your own policy says so; do not grant a Sandbox its own namespace by default. Refuse with `PERMISSION_DENIED` before touching the store.
5. **Read the store afresh** on every call, or cache only what carries an expiry, keyed by `sandbox_uid`. A rotated or revoked secret should take effect on the next request.
6. **Check values.** 1 to 16384 bytes of printable ASCII, no leading or trailing space; never trim. Access key IDs 1 to 128 of `[A-Za-z0-9_-]`. Set `expire_time` for temporary AWS credentials, never under a minute away.
7. **Refuse in the contract's shape**: the code that gives the right 403 or 503, one `ErrorInfo` with domain `credprovider.boxe.dev`, a `FailureReason` name and metadata `{"uri": ...}`. Map your store's outages to `UNAVAILABLE` or `DEADLINE_EXCEEDED`, and its "no" to a 403 code.
8. **Answer in time.** Stay well within the gateway's deadline (4 s for `FetchSecret`, 4.5 s for `FetchAWSCredentials`) and bound your own store calls inside it, so the Guest gets your reason rather than the gateway's timeout.
9. **Never log a value.** Log the URI, the Sandbox's SPIFFE ID and the reason only.
10. **Run it in `boxe-system`** under its own service account, with a component certificate, TLS 1.3, a required client certificate and the NetworkPolicy above. [`deploy/boxe/boxe-credprovider-k8s.yaml`](../../deploy/boxe/boxe-credprovider-k8s.yaml) shows all of it.
11. **Register it** with a CredentialProvider named after its host ([CredentialProvider](#credentialprovider)); the gateway picks it up without a restart, and `kubectl get credentialprovider <name>` shows it `Accepted`. Policies then name it as `boxe-secret://<your name>/<path>`. `boxectl lint` notes every URI of a provider other than the bundled ones (BX308), since it cannot see the cluster's CredentialProviders.

## Compared with Agent Substrate

boxe's provider API is shaped after Agent Substrate's `substrate.credprovider.v1`, so a provider written for one ports to the other with little change.

| | boxe | Agent Substrate |
|---|---|---|
| Credential naming | `boxe-secret://<provider>/<path>`, the host picks the provider | `ate-secret://<provider>/<path>`, the same |
| `FetchSecret` | `uri` (1) and the verified caller's SPIFFE ID, `sandbox_spiffe_id` (2), return `opaque_bytes` (`debug_redact`) | The same, with `actor_spiffe_id` (2) |
| Transport and policy | mTLS; the provider decides by its own default-deny policy | The same |
| Kubernetes grants | Cluster-scoped CredentialGrant objects of namespace grants, with status, watched and applied live | A namespace grant policy file, from a ConfigMap, read at start |
| Opt-in label | `boxe.dev/credential: "true"` always required | A grant may narrow by label; no label is required |
| Kubernetes path | `k8s.boxe.dev/<namespace>/<secret>/<key>` | `k8s.io/default/<namespace>/<secret>/<key>`, with a cluster segment |
| AWS | `FetchAWSCredentials` RPC, with the `aws.boxe.dev` role provider and static keys | No AWS RPC or provider |
| Registry | Cluster-scoped CredentialProvider objects, with status, watched live: each provider's address, service account (in `boxe-system` only, pinned by SPIFFE ID) and declared `rpcs` | Gateway flags: provider addresses, with a TLS server name per address |
| Refusals | A typed `FailureReason` in one `google.rpc.ErrorInfo`; 403 or 503 by gRPC code | 403 or 503 by gRPC code |
| Unregistered provider | 403 `credential_provider_unknown` | 500 from the gateway |
| Token in a header | `sandboxJwt`: exactly one audience, the ingress audience and `sts.amazonaws.com` refused; 300 to 3600 s; reused until a third of its lifetime is left; cached by Sandbox UID | `actorJwt`: 1 to 16 audiences; 300 to 3600 s; reused until a third of its lifetime is left; cached by actor name |

To port a Substrate provider: rename the proto package and service (`substrate.credprovider.v1.CredentialProvider` to `boxe.credprovider.v1.CredentialProviderService`) and the field `actor_spiffe_id` to `sandbox_spiffe_id` (field numbers are the same), change the scheme it parses to `boxe-secret`, and return every refusal with the `ErrorInfo` above.

## More examples

A bearer token and an API key from a shared namespace, both granted to `research`:

```yaml
      effects:
        replaceHeaders:
        - header: Authorization
          prefix: "Bearer "
          credentialUri: boxe-secret://k8s.boxe.dev/shared-keys/github-readonly/token
        - header: x-api-key
          credentialUri: boxe-secret://k8s.boxe.dev/research/search-api/key
```

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: CredentialGrant
metadata: {name: research}
spec: {sandboxNamespace: research, secretNamespaces: [research, shared-keys]}
```

Static keys for an S3-compatible store:

```sh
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

A role at a regional STS endpoint, by an overlay on the AWS provider's Deployment args:

```yaml
        - --sts-endpoint=https://sts.eu-west-1.amazonaws.com
        - --sts-duration=30m        # a trust-policy change then applies within 25 minutes
```

A third-party provider:

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: CredentialProvider
metadata: {name: vault.example.com}
spec:
  address: vault-credprovider.boxe-system.svc:9443
  serviceAccount: vault-credprovider
  rpcs: [FetchSecret]
```

See the [credentials guide](../guides/credentials.md) for a walkthrough, and [`examples/egress-policies/`](../../examples/egress-policies/) (`model-api.yaml`, `s3-single-bucket.yaml`, `aws-role.yaml`) for complete policies.
