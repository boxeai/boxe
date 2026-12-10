---
title: SandboxSnapshot
weight: 3
description: SandboxSnapshot CRD schema, node-local XFS + Full memory snapshot lifecycle, and GC.
---

# SandboxSnapshot

Namespaced CRD (`boxe.ai/v1alpha1`, kind `SandboxSnapshot`, resource `sandboxsnapshots`, short name `boxsnap`, category `boxe`). Captures a point-in-time Full Firecracker memory + XFS-reflinked disk snapshot of a running `Sandbox` in the same namespace, stored on that Sandbox's node. Restored via [`Sandbox.spec.fromSnapshot`](./sandbox.md) for template resume or live N-way fork.

## Example

```yaml
apiVersion: boxe.ai/v1alpha1
kind: SandboxSnapshot
metadata:
  name: kind-ready
  namespace: research
spec:
  sourceSandbox: seed-box
```

## Fields

`metadata.name` is a DNS label (≤63 chars). `spec` is immutable.

| Field | Type | Required / default | Description & validation |
|---|---|---|---|
| `spec` | object | yes | Immutable snapshot specification. |
| `spec.sourceSandbox` | string | yes | Name of a running `Sandbox` in the same namespace (DNS label ≤63 chars). |
| `status` | object | no | Controller-owned source metadata (`class`, `sourceSandboxUID`, `sourcePodUID`, `node`, `resources`) and runner-owned materialization state (`phase`, `runtime`, `sizeBytes`, `conditions`). |
| `status.phase` | string | — | `Pending`, `Ready`, `Failed`, `Incompatible`, or `Lost`. |
| `status.node` | string | — | Sandbox node holding the snapshot files (mirrored in immutable label `boxe.ai/node`). |
| `status.runtime` | object | — | Pinned `{firecracker, guestKernel, arch}` tuple that wrote the snapshot. |
| `status.sizeBytes` | int64 | — | Total snapshot size on disk (`snap.vmstate` + `snap.mem` + reflinked drives). |
| `status.conditions` | []condition | — | `Ready` and `CleanedUp` conditions. |

## Lifecycle and security

- `boxe-controller` owns finalizer `boxe.ai/runner-snapshot`, validates `sourceSandbox`, stamps `boxe.ai/node`, and writes controller-owned status fields.
- `boxe-runner` holds `status`-only write RBAC on `sandboxsnapshots/status`, guarded by the `boxe-runner-snapshot-status` CEL `ValidatingAdmissionPolicy` (admitting writes only from the runner on `boxe.ai/node` with controller-owned fields unchanged).
- Restoring a snapshot (`Sandbox.spec.fromSnapshot`) requires `status.phase: Ready` in the same namespace and an unchanged `SandboxClass` UID and generation (`ClassChanged` refusal otherwise).
- Deleting a `SandboxSnapshot` deletes `/var/lib/boxe-runner/snapshots/<snapshotUID>/` on its node, sets `CleanedUp: True`, and releases the controller-owned finalizer.
