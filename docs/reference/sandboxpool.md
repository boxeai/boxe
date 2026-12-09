---
title: SandboxPool
weight: 3
description: SandboxPool CRD schema, warm-start eligibility, live class tracking, and status.
---

# SandboxPool

Namespaced CRD (`boxe.boxeai.github.io/v1alpha1`, kind `SandboxPool`, resource `sandboxpools.boxe.boxeai.github.io`, short name `boxpool`, category `boxe`). Keeps warm, unclaimed microVMs of one [SandboxClass](./sandboxclass.md) booted so matching [Sandboxes](./sandbox.md) bind immediately. Unclaimed VMs have no identity or egress until claimed.

## Example

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: SandboxPool
metadata: {name: agent-warm, namespace: research}
spec:
  className: agent
  replicas: 3
```

## Fields

| Field | Type | Required | Description |
|---|---|---|---|
| `spec` | object | yes | Pool configuration. |
| `status` | object | no | Written by `boxe-controller`. |
| `spec.className` | string | yes | Immutable SandboxClass name (DNS label ≤63 chars). Requires RBAC `use` on the class in this namespace ([Who may create one](./sandbox.md#who-may-create-one)). |
| `spec.replicas` | int | yes | Unclaimed warm VMs to keep (0–32; counts against namespace quota). Mutable. |
| `status.observedGeneration` | int | — | Generation observed. |
| `status.class`, `status.class.name`, `status.class.uid`, `status.class.generation` | object | — | Latest class snapshot rendered into the pool. |
| `status.warmPool` | string | — | Owned agent-sandbox `SandboxWarmPool` (`boxe-<SandboxPool UID>`). |
| `status.replicas`, `status.readyReplicas` | int | — | Total and claim-ready warm VMs. |
| `status.conditions` | []condition | — | `Ready`: `True` (`Rendered`) or `False` (`ClassNotFound`, `ClassNotAccepted`, `BackendNotOwned`, `BackendRefused`; scales warm pool to 0). |

## Which Sandboxes start warm

A Sandbox claims from a pool only when:
1. Its `spec` is **strictly** `{className}` (any `image`, `command`, `args`, `env`, `resources`, or `ports` starts cold).
2. A non-deleting pool of that class exists in the same namespace (first by name wins) whose rendered template hash matches the class right now.

Unlike a Sandbox, a pool tracks live changes to its class (`Recreate` replaces stale warm VMs; label-only changes apply at claim adoption). Deleting a pool deletes unclaimed VMs only; running Sandboxes are unaffected. `boxe-backend-writer` restricts writes to agent-sandbox templates, warm pools, claims, and Sandboxes to `boxe-controller` and `agent-sandbox`.
