---
title: Sandbox
weight: 1
description: Sandbox CRD schema, immutable spec bounds, status fields, phases, conditions, and rendering rules.
---

# Sandbox

Namespaced CRD (`boxe.boxeai.github.io/v1alpha1`, kind `Sandbox`, resource `sandboxes.boxe.boxeai.github.io`, short name `box`, category `boxe`). Use `box` or the full resource name with `kubectl` (bare `sandbox` collides with agent-sandbox). Walkthrough: [Sandboxes guide](../guides/sandboxes.md) and [`boxectl sandbox create`](./boxectl.md#sandbox-create).

## Example

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: Sandbox
metadata: {name: alice-1, namespace: research}
spec:
  className: coding-agent
  image: ghcr.io/acme/coding-agent:1.4.2
  command: [/usr/local/bin/agent]
  args: [--serve, --port=8080]
  env: [{name: AGENT_MODE, value: review}]
  resources: {cpu: "2", memory: 4Gi}
  ports: [8080]
```

## Spec

`spec` is immutable (`metadata.name` is a DNS label ≤63 chars, forming the Sandbox's identity name). Leaving any optional field out falls back to the [SandboxClass](./sandboxclass.md) default or allows less.

| Field | Type | Required / default | Description & validation |
|---|---|---|---|
| `spec` | object | yes | Immutable Sandbox choices within class bounds. |
| `status` | object | no | Reported by `boxe-controller` (never decides enforcement). |
| `spec.className` | string | yes | SandboxClass name (DNS label ≤63 chars). Requires RBAC `use` on the class in this namespace. |
| `spec.image` | string | class default | Must equal default or match `image.allowed` (1–512 chars, no whitespace). |
| `spec.command` | []string | image ENTRYPOINT | Literal args (≤64 items, ≤4096 B each; no `$(VAR)` expansion). |
| `spec.args` | []string | image CMD | Literal args (≤64 items, ≤4096 B each; no `$(VAR)` expansion). |
| `spec.env` | list | none | Add-only env vars (≤32 unique names; cannot override class or boxe trust vars). |
| `spec.env[].name` | string | yes | 1–256 printable ASCII, no space or `=`. |
| `spec.env[].value` | string | `""` | Literal value (≤8192 B; no `valueFrom`). |
| `spec.resources` | object | class default | Requests == limits; Kata sizes the VM from them. |
| `spec.resources.cpu` | quantity | class default | >0 and ≤ class max. Enforced via in-Guest cgroup only; see [residual risks](../security.md#residual-risks). |
| `spec.resources.memory` | quantity | class default | >0 and ≤ class max. |
| `spec.ports` | []int | none | ≤16 unique TCP ports (1–65535) reachable via `boxe-ingress` when allowed by [IngressPolicy](./ingresspolicy.md). |

## Status

| Field | Type | Description |
|---|---|---|
| `status.observedGeneration` | int | Generation observed. |
| `status.phase` | string | `Pending`, `Ready` (bound, running, valid cert), or `Failed` (`Claimed=False`). |
| `status.class`, `status.class.name`, `status.class.uid`, `status.class.generation` | object | Snapshot of the class read at render time. |
| `status.creator` | string | `boxe.dev/creator` stamp. |
| `status.warmPool`, `status.pool`, `status.launch` | string | Backend `SandboxWarmPool` name, [SandboxPool](./sandboxpool.md#which-sandboxes-start-warm) name (if pooled), and `Warm`/`Cold`. |
| `status.claimUID`, `status.binding`, `status.agentSandbox`, `status.pod`, `status.podUID`, `status.node`, `status.podPhase` | string | Backend claim, binding state, agent-sandbox Sandbox, pod, and node info. |
| `status.spiffeID` | string | `spiffe://<trust-domain>/ns/<namespace>/sandbox/<name>`. |
| `status.certificate`, `status.certificate.issued`, `status.certificate.known`, `status.certificate.serial`, `status.certificate.notAfter`, `status.certificate.recordedAt` | object | Latest Sandbox Certificate recorded by `boxe-node`. |
| `status.labels` | map | `boxe.dev/` selection labels (including derived `boxe.dev/sandbox`). |
| `status.egressPolicies`, `status.egressPolicies[].name`, `status.egressPolicies[].mode`, `status.egressPolicies[].accepted`, `status.egressPolicies[].reason`, `status.egressPolicies[].message`, `status.egressPolicies[].source`, `status.egressPolicies[].ports` | list | Selecting `EgressPolicy` summaries (`ports` unused). |
| `status.ingressPolicies`, `status.ingressPolicies[].name`, `status.ingressPolicies[].mode`, `status.ingressPolicies[].accepted`, `status.ingressPolicies[].reason`, `status.ingressPolicies[].message`, `status.ingressPolicies[].source`, `status.ingressPolicies[].ports` | list | Selecting `IngressPolicy` summaries (`mode` unused). |
| `status.hostnames`, `status.hostnames[].port`, `status.hostnames[].host`, `status.hostnames[].openedBy` | list | Ingress hostname and opening policies per declared port. |
| `status.warnings` | []string | Actionable warnings (e.g. no selecting `EgressPolicy`). |
| `status.conditions` | []condition | `Claimed` and `Ready` conditions. |

### Claimed

`True` (`Claimed`) once the owned same-named `SandboxClaim` exists with matching creator stamp. `False` reasons (sets `phase: Failed`): `NoCreator`, `SandboxUnreadable`, `ClassNotFound`, `ClassNotAccepted`, `ImageNotAllowed`, `ResourcesNotAllowed`, `EnvNotAllowed`, `PortsNotAllowed`, `BackendNotOwned`, `BackendRefused`, `ClaimNotOwned`, `CreatorMismatch`, `ClaimRefused`.

`Ready` is `True` (`Ready`) when running with a valid cert; while `Pending`, reasons are `NotBound`, `CertificateNotIssued`, or `PodNotRunning`.

## What boxe makes from a Sandbox

`boxe-controller` reads the class once and creates a `SandboxTemplate` + empty `SandboxWarmPool` (`boxe-<Sandbox UID>`) plus a same-named `SandboxClaim` (or claims from a matching [SandboxPool](./sandboxpool.md) when spec is strictly `{className}`), never adopting pre-existing objects. Every rendered pod enforces the class's RuntimeClass, no service-account token, single container `main`, trust bundle `/etc/boxe/trust/ca-bundle.pem` with standard trust env vars (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `PIP_CERT`, `AWS_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `DENO_CERT`, `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`, `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE`), `boxe.dev/class` + class labels, no pod annotations, literal `$` escaping, and boxe's sandbox-node selector/toleration.

## Who may create one

Users need namespace RBAC `create`/`get`/`list`/`delete` on `sandboxes.boxe.boxeai.github.io`, `create` on `pods/exec` (for `exec`/`shell`), and verb `use` on `sandboxclasses` (`resourceNames: [<class>]`) in the namespace. No rights on agent-sandbox kinds are needed. More examples: [`examples/sandbox-classes/sandboxes.yaml`](../../examples/sandbox-classes/sandboxes.yaml).
