---
title: SandboxPool
weight: 3
description: Every field of the SandboxPool API, which Sandboxes start warm from it, how it follows its class, and its status.
---

# SandboxPool

A `SandboxPool` keeps warm microVMs of one [SandboxClass](./sandboxclass.md) booted in its namespace, so that [Sandboxes](./sandbox.md) of that class start in the time it takes to bind a VM rather than to boot one. A warm VM has no identity and no egress: it gains both when a Sandbox's claim binds it, exactly as a cold one does.

API group and version: `boxe.samueltorres.github.io/v1alpha1`. Kind `SandboxPool`, resource `sandboxpools.boxe.samueltorres.github.io`, short name `boxpool`, category `boxe`. Namespaced.

## Example

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: SandboxPool
metadata:
  name: agent-warm
  namespace: research
spec:
  className: agent
  replicas: 3
```

Then every Sandbox of class `agent` in `research` whose spec is exactly `{className: agent}` takes one of the three warm VMs, and the pool boots another to replace it:

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: Sandbox
metadata: {name: alice-1, namespace: research}
spec:
  className: agent
```

## Fields

### SandboxPool

| Field | Type | Required | Description |
|---|---|---|---|
| `metadata.name` | string | yes | Any name. |
| `spec` | object | yes | See below. |
| `status` | object | no | Written by `boxe-controller`. |

### spec

| Field | Type | Required | Description |
|---|---|---|---|
| `spec.className` | string | yes | The SandboxClass the warm VMs are made from: a DNS label of at most 63 characters. Creating the pool needs the verb `use` on this class in the pool's namespace. It cannot be changed; a pool of another class is another pool. |
| `spec.replicas` | int | yes | How many unclaimed warm VMs to keep, 0 to 32. Each is a pod of the class's default size and counts against the namespace's quota. Change it at any time. |

### Status

| Field | Type | Description |
|---|---|---|
| `status.observedGeneration` | int | The generation this status is for. |
| `status.class` | object | The SandboxClass as `boxe-controller` last rendered it into the pool. |
| `status.class.name` | string | Class name. |
| `status.class.uid` | string | Class UID. |
| `status.class.generation` | int | Class generation rendered. |
| `status.warmPool` | string | The agent-sandbox `SandboxWarmPool` the pool is, `boxe-<SandboxPool UID>`. A Sandbox that claims from the pool names it in its `status.warmPool`. |
| `status.replicas` | int | Warm VMs the `SandboxWarmPool` reports. |
| `status.readyReplicas` | int | Those of them ready to be claimed. |
| `status.conditions` | list | Condition `Ready`; see below. |

`Ready` is `True` with reason `Rendered` when the pool's template holds its class as it renders now. It is `False` with a Sandbox's `Claimed` reason when the pool cannot be rendered: `ClassNotFound`, `ClassNotAccepted`, `BackendNotOwned` (a `SandboxTemplate` or `SandboxWarmPool` named `boxe-<SandboxPool UID>` exists and is not this pool's) or `BackendRefused`. A pool that is not `Ready` keeps no warm VMs.

## Which Sandboxes start warm

A Sandbox claims from a pool only when all of these hold:

- its spec is exactly `{className}`: no `image`, `command`, `args`, `env`, `resources` or `ports`. Each of those is something a warm VM was not booted with, so a Sandbox that sets any of them starts cold from its own rendering, whatever pools exist;
- a pool of its class exists in its namespace and is not being deleted;
- that pool's template holds the class as `boxe-controller` renders it at that moment. While a pool catches up with a class change, Sandboxes start cold from the class as it is.

With several pools of one class in a namespace, the first by name is used. When the pool has no ready VM, agent-sandbox boots one for the Sandbox from the pool's template: the Sandbox still starts, cold. `status.pool` names the pool and `status.launch` says `Warm` or `Cold`.

A pool's VMs declare no ports, so a Sandbox that needs ingress declares its ports and starts cold.

## How the pool follows its class

`boxe-controller` renders the class with none of a Sandbox's choices into a `SandboxTemplate` and a `SandboxWarmPool` of `spec.replicas`, both named `boxe-<SandboxPool UID>` and owned by the pool. Unlike a Sandbox, which reads its class once, the pool reads its class on every change to it: a changed class, or a changed install setting, renders the template again. agent-sandbox replaces the warm VMs whose pod differs from the new rendering (image, env, size, security, placement). A change to the class's labels alone does not replace them: agent-sandbox gives a VM its template's current labels when a Sandbox takes it, so policies select it by the class as it is. A Sandbox that already took a VM keeps it. A class that is deleted or no longer `Accepted` scales the pool to zero.

Deleting the pool deletes its template, its warm pool and its unclaimed VMs. Sandboxes that took a VM from it keep running.

## Who may create one

The same grant as for a Sandbox: the verb `use` on `sandboxclasses`, resource name the class, in the pool's namespace (admission policy `boxe-sandbox-class-use`), plus RBAC to create `sandboxpools.boxe.samueltorres.github.io`. See [Who may create one](./sandbox.md#who-may-create-one).

Only `boxe-controller` may write a `SandboxClaim` that names a warm pool called `boxe-…` (admission policy `boxe-backend-claim`), or a `SandboxWarmPool` that names a template called `boxe-…` (`boxe-backend-warm-pool`), so nobody takes a pool's VM, or runs its template, except through a Sandbox that passed the `use` check.
