---
title: SandboxClass
weight: 2
description: SandboxClass CRD schema, image allowlisting, Guest security levels, and Accepted status.
---

# SandboxClass

Cluster-scoped, admin-only CRD (`boxe.boxeai.github.io/v1alpha1`, kind `SandboxClass`, resource `sandboxclasses`, short name `boxclass`, category `boxe`). Defines typed microVM defaults and bounds (never a raw pod template); omitting any optional field allows less. Walkthrough: [Sandboxes guide](../guides/sandboxes.md); examples: [`examples/sandbox-classes/`](../../examples/sandbox-classes/).

## Example

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: SandboxClass
metadata: {name: coding-agent}
spec:
  runtimeClassName: kata-qemu
  image:
    default: ghcr.io/acme/coding-agent:1.4.2
    allowed: [ghcr.io/acme/coding-agent, ghcr.io/acme/agents/]
  resources:
    default: {cpu: "1", memory: 2Gi}
    max: {cpu: "4", memory: 8Gi}
  labels: {boxe.dev/profile: coding}
  env: [{name: AGENT_LOG_LEVEL, value: info}]
  disk: {mountPath: /workspace, size: 10Gi}
  security: {level: Root, addCapabilities: [NET_BIND_SERVICE]}
  readyCommand: [test, -f, /tmp/ready]
```

## Fields

`metadata.name` is a DNS label (≤63 chars) and becomes `boxe.dev/class: <name>` on every pod.

| Field | Type | Required / default | Description & validation |
|---|---|---|---|
| `spec` | object | yes | Class specification. |
| `status` | object | no | Written by `boxe-controller`. |
| `spec.runtimeClassName` | string | yes | Must appear in `boxe-install`'s `sandboxRuntimeClasses` ([install settings](./install-settings.md)); DNS subdomain ≤253 chars. |
| `spec.image`, `spec.image.default` | object / string | yes | Default image (1–512 chars, no whitespace); always allowed. |
| `spec.image.allowed` | []string | default only | ≤32 unique entries: `["*"]`, exact repo without tag/digest, or prefix ending in `/` (literal string match, no normalisation). |
| `spec.resources`, `spec.resources.default`, `spec.resources.default.cpu`, `spec.resources.default.memory` | object / quantity | yes | Default CPU and memory (>0; requests == limits). |
| `spec.resources.max`, `spec.resources.max.cpu`, `spec.resources.max.memory` | object / quantity | default | Max CPU and memory Sandboxes may request (≥ default). |
| `spec.labels` | map[string]string | none | ≤8 pod labels with `boxe.dev/` prefix (`boxe.dev/class`, `boxe.dev/sandbox`, `boxe.dev/fenced` refused). |
| `spec.env` | list | none | ≤32 unique vars (cannot set boxe trust vars listed in [Sandbox](./sandbox.md#what-boxe-makes-from-a-sandbox); Sandboxes cannot override). |
| `spec.env[].name`, `spec.env[].value` | string | yes / `""` | Name: 1–256 printable ASCII (no space/`=`); value: literal ≤8192 B. |
| `spec.disk`, `spec.disk.mountPath`, `spec.disk.size` | object | none | One `emptyDir` volume. Path: absolute 2–256 chars, not `/` or under `/etc/boxe`, `/proc`, `/sys`, `/dev`; size >0. |
| `spec.security`, `spec.security.level` | object / string | `NonRoot` | Guest privilege level: `NonRoot`, `Root`, or `Privileged` (requires CRI `privileged_without_host_devices = true`). |
| `spec.security.addCapabilities` | []string | none | `Root` only; ≤41 unique Linux capability names without `CAP_` (`ALL` refused). |
| `spec.security.runAsUser`, `spec.security.runAsGroup` | int | `1000` | `NonRoot` only; 1–2147483647 (`fsGroup` matches `runAsGroup`). |
| `spec.readyCommand` | []string | none | Exec readiness probe (5 s period; ≤16 items, ≤1024 B each). |
| `spec.placement`, `spec.placement.nodeSelector` | object / map | none | ≤8 labels ANDed with boxe's `boxe.dev/sandbox-node: "true"` (may not set `boxe.dev/sandbox-node`). |
| `spec.placement.tolerations` | list | none | ≤8 tolerations added to boxe's own; wildcard keys and `boxe.dev/not-enforcing` refused. |
| `spec.placement.tolerations[].key`, `spec.placement.tolerations[].operator`, `spec.placement.tolerations[].value`, `spec.placement.tolerations[].effect`, `spec.placement.tolerations[].tolerationSeconds` | fields | key req / `Equal` | Standard Kubernetes toleration fields (`key` non-empty and not `boxe.dev/not-enforcing`). |
| `status.observedGeneration`, `status.conditions` | int / list | — | `Accepted`: `True` (`Accepted`) or `False` (`Invalid`, listing every failure). Status reports only; checked again on every Sandbox render. |

Changing or deleting a class does not affect running Sandboxes; new Sandboxes and live [SandboxPools](./sandboxpool.md) read the updated class.
