---
title: Sandbox
weight: 1
description: Sandbox CRD schema, immutable spec bounds, status fields, phases, conditions, and rendering rules.
---

# Sandbox

Namespaced CRD (`boxe.ai/v1alpha1`, kind `Sandbox`, resource `sandboxes.boxe.ai`, short name `box`, category `boxe`). Walkthrough: [Sandboxes guide](../guides/sandboxes.md) and [`boxectl sandbox create`](./boxectl.md#sandbox-create).

## Example

```yaml
apiVersion: boxe.ai/v1alpha1
kind: Sandbox
metadata: {name: alice-1, namespace: research}
spec:
  className: coding-agent
  image: ghcr.io/acme/coding-agent:1.4.2
  command: [/usr/local/bin/agent]
  args: [--serve, --port=8080]
  env: [{name: AGENT_MODE, value: review}]
  resources: {cpu: "2", memory: 4Gi}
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
| `spec.fromSnapshot` | string | none | Ready `SandboxSnapshot` name in the same namespace (template resume or live N-way fork). Cannot be combined with `image`, `command`, `args`, or `env`. |
| `spec.paused` | bool | `false` | Pause vCPUs in place and immediately close the host egress terminator (keeps RAM and disk). Only mutable field on `spec`. |

## Status

| Field | Type | Description |
|---|---|---|
| `status.observedGeneration` | int | Generation observed. |
| `status.phase` | string | `Pending`, `Ready` (bound, running, pod Ready), or `Failed` (`PodCreated=False`). |
| `status.class`, `status.class.name`, `status.class.uid`, `status.class.generation` | object | Snapshot of the class read at render time. |
| `status.binding`, `status.pod`, `status.podUID`, `status.node`, `status.podPhase` | string | Binding state, Pod, and node info. |
| `status.spiffeID` | string | `spiffe://<trust-domain>/ns/<namespace>/sandbox/<name>`. |
| `status.labels` | map | `boxe.ai/` selection labels (including derived `boxe.ai/sandbox`). |
| `status.egressPolicies`, `status.egressPolicies[].name`, `status.egressPolicies[].mode`, `status.egressPolicies[].accepted`, `status.egressPolicies[].reason`, `status.egressPolicies[].message`, `status.egressPolicies[].source` | list | Selecting `EgressPolicy` summaries. |
| `status.warnings` | []string | Actionable warnings (e.g. no selecting `EgressPolicy`). |
| `status.conditions` | []condition | `PodCreated` and `Ready` conditions. |

### PodCreated

`True` (`PodCreated`) once the owned same-named Pod exists. `False` reasons (sets `phase: Failed`): `SandboxUnreadable`, `ClassNotFound`, `ClassNotAccepted`, `ImageNotAllowed`, `ResourcesNotAllowed`, `EnvNotAllowed`, `PodNotOwned`, `PodRefused`.

`Ready` is `True` (`Ready`) when bound and the pod is `Running` and `Ready`; while `Pending`, reasons are `NotBound`, `PodNotRunning`, or `PodNotReady`.

## What boxe makes from a Sandbox

`boxe-controller` reads the class once and creates a Kata Pod of the Sandbox's own name owned by the Sandbox, never adopting pre-existing Pods. Every rendered pod enforces the class's RuntimeClass, `automountServiceAccountToken: false`, native sidecar `boxe-forwarder` (with a projected `audience: boxe-egress` token and component CA trust bundle), main container `main`, trust bundle `/etc/boxe/trust/ca-bundle.pem` with standard trust env vars (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `PIP_CERT`, `AWS_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `DENO_CERT`, `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`, `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE`), `boxe.ai/class` + class labels, no pod annotations, literal `$` escaping, and boxe's sandbox-node selector/toleration.

## Who may create one

Users need namespace RBAC `create`/`get`/`list`/`delete` on `sandboxes.boxe.ai`, `create` on `pods/exec` (for `exec`/`shell`), and verb `use` on `sandboxclasses` (`resourceNames: [<class>]`) in the namespace. Only `boxe-controller` may create Sandbox-owned Pods. More examples: [`examples/sandbox-classes/sandboxes.yaml`](../../examples/sandbox-classes/sandboxes.yaml).
