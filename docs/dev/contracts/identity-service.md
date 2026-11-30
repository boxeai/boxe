---
title: Identity service
weight: 5
description: MintSandboxCertificate, the RPC boxe-node uses to get a Sandbox Certificate for each Sandbox on its node.
---

# Identity service

`MintSandboxCertificate`, the RPC that issues [Sandbox Certificates](sandbox-certificate.md). The same service also has `MintSandboxToken`, for the Egress Gateway and the `aws` Credential Provider; its contract, the token and the issuer are in [Sandbox Token](sandbox-token.md).

| Side | Who |
|---|---|
| Server | `boxe-identity` |
| Client | `boxe-node`, on behalf of each Sandbox on its node |
| Definition | [`api/proto/boxe/identity/v1/identity.proto`](../../../api/proto/boxe/identity/v1/identity.proto), service `boxe.identity.v1.IdentityService` |
| Code | `internal/identity/server.go` |

## Transport

- gRPC over TLS 1.3 at the identity service address (default `boxe-identity.boxe-system.svc:9443`).
- Both sides present [component certificates](component-certificate.md) and verify the peer against the component trust bundle. The server requires a client certificate; a handshake without one, or with one that does not chain, fails before any RPC (the client sees `UNAVAILABLE` from its own gRPC stack, not a status from the server).
- The handshake admits any component certificate in the trust domain; which component may call is decided by check 1, not by TLS, so that a wrong caller gets `CALLER_NOT_NODE_AGENT` instead of an opaque handshake failure. Nothing about any pod is read before checks 1 and 2 pass.
- The client accepts the server only if its SPIFFE ID is exactly `spiffe://<td>/ns/<install-ns>/sa/boxe-identity`.
- Client deadline: 10 seconds per call.

## Request

| Field | Type | Rules |
|---|---|---|
| `pod_namespace` | string | Required. DNS-1123 label |
| `pod_name` | string | Required. DNS-1123 subdomain. The Sandbox's pod, whose name equals the Sandbox's name |
| `pod_uid` | string | Required. The pod UID the caller observed |
| `certificate_signing_request` | bytes | Required, at most 4096 bytes. DER PKCS#10 for an ECDSA P-256 key, self-signature valid. Subject, attributes and requested extensions are ignored |

The caller sends one request per key. It never reuses a key across pods or across renewals.

## Response

| Field | Type | Meaning |
|---|---|---|
| `certificate_chain` | repeated bytes | DER certificates, leaf first, then intermediates; never the root. The leaf follows the [Sandbox Certificate profile](sandbox-certificate.md) |
| `identity` | `SandboxIdentity` | The leaf's identity: `spiffe_id`, `namespace`, `sandbox_name`, `sandbox_uid`, `pod_uid`, `claim_name`, `claim_uid` (claim fields empty for a Sandbox created without a claim) |
| `not_before`, `not_after` | Timestamp | The leaf's validity |
| `refresh_after` | Timestamp | `not_before + 90%` of the validity window; the client renews from then on |

## Checks, in order

The server runs these in this order and stops at the first failure. The order matters: a caller learns nothing about a pod until it is proven to be `boxe-node`, and nothing about a pod's UID or state unless the pod is on its node.

| # | Check | On failure |
|---|---|---|
| 1 | The caller's verified leaf has exactly one URI SAN, equal to `spiffe://<td>/ns/<install-ns>/sa/boxe-node` | `PERMISSION_DENIED`, `CALLER_NOT_NODE_AGENT` |
| 2 | The caller's leaf has a valid component pod identity extension consistent with its SPIFFE ID, giving the caller's `nodeName` | `UNAUTHENTICATED`, `CALLER_IDENTITY_MISSING` |
| 3 | Every request field is present and well-formed | `INVALID_ARGUMENT`, `REQUEST_INVALID` |
| 4 | The CSR parses and its signature verifies | `INVALID_ARGUMENT`, `CSR_INVALID` |
| 5 | The CSR's public key is ECDSA P-256 | `INVALID_ARGUMENT`, `KEY_TYPE_UNSUPPORTED` |
| 6 | GET the pod `pod_namespace/pod_name` from the API server (not a cache) | not found: `NOT_FOUND`, `POD_NOT_FOUND`; any other error: `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE` |
| 7 | The pod's `spec.nodeName` equals the caller's `nodeName` | `PERMISSION_DENIED`, `POD_NOT_ON_CALLER_NODE` |
| 8 | The pod's `metadata.uid` equals `pod_uid` | `ABORTED`, `POD_UID_MISMATCH` |
| 9 | The pod is `active` ([sandbox binding](sandbox-binding.md#result)) | `FAILED_PRECONDITION`, `POD_NOT_ACTIVE` |
| 10 | GET the Sandbox named by the pod's controller owner reference (not a cache) and compute the [binding](sandbox-binding.md#algorithm); it is not `NotSandbox` | no Sandbox owner, Sandbox not found, or `NotSandbox`: `NOT_FOUND`, `SANDBOX_NOT_FOUND`; any other read error: `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE` |
| 11 | Binding state is `Claimed` or `Direct` | `Unclaimed`: `FAILED_PRECONDITION`, `SANDBOX_NOT_CLAIMED`; `Ambiguous`: `FAILED_PRECONDITION`, `BINDING_AMBIGUOUS` |
| 12 | The pod's `spec.runtimeClassName` is one of the install's `sandboxRuntimeClasses` ([Sandbox pod admission](sandbox-pod-admission.md#the-second-layer)); unset is refused | `PERMISSION_DENIED`, `RUNTIME_CLASS_NOT_ALLOWED` |
| 13 | The pod is not in `kube-system` or the install namespace, which the `boxe-sandbox-pod` admission policy does not police | `PERMISSION_DENIED`, `SANDBOX_IN_SYSTEM_NAMESPACE` |
| 14 | Sign the certificate with every field from the binding and the clock, and the CSR's public key | CA key not loaded: `UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE`; any other error: `INTERNAL`, `SIGNING_FAILED` |

Reads are direct GETs so that a just-started pod is not refused because a cache lags, and a just-deleted Sandbox is not issued for. The gateway re-checks the live objects on every CONNECT regardless.

The server keeps no state per Sandbox: each successful call issues a new certificate. It does not deduplicate, and it does not revoke earlier certificates (they lapse within the hour, and the gateway refuses any whose UIDs no longer match).

## Errors

Every refusal is a gRPC status with the code above, a message safe to log, and exactly one `google.rpc.ErrorInfo` detail with:

- `domain`: `identity.boxe.dev`
- `reason`: the `FailureReason` value name from the proto, for example `POD_UID_MISMATCH`
- `metadata`: `pod_namespace` and `pod_name` from the request, and nothing else (in particular, never the pod's real node or UID)

Each failure has a distinct `reason`; the code groups them by what the client should do. A client that receives a status with no `ErrorInfo`, or a reason it does not know, treats it as the code alone implies.

| Code | Reasons | Client action |
|---|---|---|
| `INVALID_ARGUMENT` | `REQUEST_INVALID`, `CSR_INVALID`, `KEY_TYPE_UNSUPPORTED` | A client bug. Do not retry the same request; no certificate for this pod until the next change |
| `UNAUTHENTICATED` | `CALLER_IDENTITY_MISSING` | Retry with backoff (the node's own certificate may be rotating); alert |
| `PERMISSION_DENIED` | `CALLER_NOT_NODE_AGENT` | Retry with backoff; alert (misconfiguration) |
| `PERMISSION_DENIED` | `POD_NOT_ON_CALLER_NODE`, `RUNTIME_CLASS_NOT_ALLOWED`, `SANDBOX_IN_SYSTEM_NAMESPACE` | Final for this pod UID. Resync the pod (a pod's RuntimeClass and namespace cannot change) |
| `NOT_FOUND` | `POD_NOT_FOUND`, `SANDBOX_NOT_FOUND` | Final for this pod UID |
| `ABORTED` | `POD_UID_MISMATCH` | Final for this pod UID; resync, a new pod UID is a new registration |
| `FAILED_PRECONDITION` | `SANDBOX_NOT_CLAIMED`, `BINDING_AMBIGUOUS`, `POD_NOT_ACTIVE` | Wait for the next change to the pod or Sandbox, then ask again |
| `UNAVAILABLE` | `DEPENDENCY_UNAVAILABLE` (and transport failures) | Retry with backoff |
| `INTERNAL` | `SIGNING_FAILED` | Retry with backoff |
| `DEADLINE_EXCEEDED`, `UNKNOWN`, anything else | — | Retry with backoff |

Backoff: exponential from 1 second to 30 seconds, with jitter.

## What the client does with the result

Before using a certificate, `boxe-node` checks that:

- the leaf's public key is the key it generated for this request;
- `identity` equals the leaf's SPIFFE ID and Sandbox identity extension;
- `identity.pod_uid`, `sandbox_uid`, `namespace`, `claim_name` and `claim_uid` equal its own current binding for the interface this pod is on.

On any difference it discards the key and certificate and resyncs. A certificate is bound to one (interface, pod UID) registration and is never used for another.

Renewal and refusal ([tunnel to gateway](tunnel-to-gateway.md#certificate-lifecycle-on-the-tunnel) gives the Tunnel side):

- From `refresh_after`, the client requests a new certificate with a new key, retrying per the table until success or `not_after`.
- A **final** refusal (the rows marked final, and `FAILED_PRECONDITION`) during renewal stops egress for that Sandbox at once: no new tunnels, open tunnels closed, key and certificate discarded.
- Reaching `not_after` without a new certificate stops new tunnels for that Sandbox.

## Trust bundle publication and RBAC

`boxe-identity` publishes the Sandbox CA as described in [Sandbox Certificate](sandbox-certificate.md#sandbox-ca-and-trust-bundle), and the issuer serving CA as described in [Sandbox Token](sandbox-token.md#serving-certificate). Its RBAC is exactly:

- `get` on pods and on `sandboxes.agents.x-k8s.io`, cluster-wide;
- `attest` on `signers` with resource names `boxe.dev/sandbox-identity` and `boxe.dev/token-issuer`;
- `create` on ClusterTrustBundles (create cannot be limited by name), and `get` and `update` on its own bundles `boxe.dev:sandbox-identity:primary` and `boxe.dev:token-issuer:primary`;
- `get`, `list` and `watch` on its Secrets `boxe-identity-ca`, `boxe-identity-token-keys` and `boxe-identity-issuer-ca` in the install namespace.

A separate init service account (`boxe-identity-init`) may `create` Secrets and `get` those three. Nothing else; in particular `boxe-identity` cannot write its own key material (token key rotation is an operator action).
