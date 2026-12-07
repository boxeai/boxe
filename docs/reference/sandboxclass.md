---
title: SandboxClass
weight: 2
description: Every field of the SandboxClass API, the security levels, image rules and the Accepted condition.
---

# SandboxClass

A `SandboxClass` describes one kind of microVM: the RuntimeClass, the image a Sandbox may run, its default and largest size, its security level, the labels policies select it on, and where it may run. It is cluster-scoped and written by platform admins only. Teams create [Sandboxes](./sandbox.md) from it where an admin granted them the verb `use` on it. It holds no pod template: `boxe-controller` renders the pod from these typed fields, and the rules that protect the node stay fixed whatever a class says. Every field is shaped so that its absence allows less.

API group and version: `boxe.boxeai.github.io/v1alpha1`. Kind `SandboxClass`, resource `sandboxclasses`, short name `boxclass`, category `boxe`. Cluster-scoped.

## Example

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: SandboxClass
metadata:
  name: coding-agent
spec:
  runtimeClassName: kata-qemu
  image:
    default: ghcr.io/acme/coding-agent:1.4.2
    allowed:
    - ghcr.io/acme/coding-agent        # any tag or digest of this repository
    - ghcr.io/acme/agents/             # anything under this prefix
  resources:
    default: {cpu: "1", memory: 2Gi}
    max: {cpu: "4", memory: 8Gi}
  labels:
    boxe.dev/team: research
  env:
  - name: AGENT_LOG_LEVEL
    value: info
  disk:
    mountPath: /workspace
    size: 10Gi
  security:
    level: Root
    addCapabilities: [NET_BIND_SERVICE]
  readyCommand: [test, -f, /tmp/ready]
  placement:
    nodeSelector:
      topology.kubernetes.io/zone: eu-west-1a
    tolerations:
    - key: dedicated
      operator: Equal
      value: agents
      effect: NoSchedule
```

Every pod of this class carries the labels `boxe.dev/class: coding-agent` and `boxe.dev/team: research`, which policies select on. Grant a namespace its use:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: use-coding-agent, namespace: research}
rules:
- apiGroups: [boxe.boxeai.github.io]
  resources: [sandboxclasses]
  resourceNames: [coding-agent]
  verbs: [use]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: use-coding-agent, namespace: research}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: use-coding-agent}
subjects:
- {apiGroup: rbac.authorization.k8s.io, kind: Group, name: research-team}
```

See the [Sandboxes guide](../guides/sandboxes.md) for choosing a level and granting use.

## Fields

Paths below use `[]` for "every item of a list". The class's name becomes the value of the pod label `boxe.dev/class`, so it is a DNS label of at most 63 characters.

### SandboxClass

| Field | Type | Required | Description |
|---|---|---|---|
| `spec` | object | yes | The class's typed fields. |
| `status` | object | no | Written by `boxe-controller`. See [Status](#status). |

### spec

| Field | Type | Required / default | Description | Validation |
|---|---|---|---|---|
| `spec.runtimeClassName` | string | yes | The RuntimeClass every Sandbox of the class runs under. Must be one of the install's `sandboxRuntimeClasses` ([install settings](./install-settings.md)), else the class is not Accepted. | 1 to 253 characters, a DNS subdomain. |
| `spec.image` | object | yes | The image a Sandbox runs. See [Images](#images). | |
| `spec.image.default` | string | yes | The image a Sandbox runs when it names none. Always allowed. | 1 to 512 characters, no whitespace. |
| `spec.image.allowed` | list of string | absent: only the default | The other images a Sandbox may name. | At most 32 items, unique. Each is `*`, a repository with no tag or digest, or a prefix ending in `/`. `*` must be the only entry. |
| `spec.resources` | object | yes | The default size and the most a Sandbox may ask for. | |
| `spec.resources.default` | object | yes | Every Sandbox's size unless it asks for another. Requests equal limits; Kata sizes the VM from them. | |
| `spec.resources.default.cpu` | quantity string | yes | Default CPU; how a Guest gets it is under the Sandbox's [`spec.resources.cpu`](sandbox.md). | 1 to 32 characters, a quantity above zero. |
| `spec.resources.default.memory` | quantity string | yes | Default memory. Every Sandbox has a memory limit. | 1 to 32 characters, a quantity above zero. |
| `spec.resources.max` | object | absent: the default | The most a Sandbox may ask for. A value left out is the default, so a Sandbox may then only ask for the default or less. | |
| `spec.resources.max.cpu` | quantity string | the default CPU | Largest CPU. | A quantity above zero, at least `resources.default.cpu`. |
| `spec.resources.max.memory` | quantity string | the default memory | Largest memory. | A quantity above zero, at least `resources.default.memory`. |
| `spec.labels` | map of string to string | none | Added to every pod of the class, for policies to select on beside `boxe.dev/class`. | At most 8 entries. Keys start with `boxe.dev/`; `boxe.dev/class` and `boxe.dev/sandbox` are refused. Values are label values (at most 63 characters). |
| `spec.env` | list | none | Set in the Sandbox's container, after boxe's trust variables. A Sandbox cannot override a name set here. | At most 32 items, names unique. boxe's trust variables (`SSL_CERT_FILE` and the others listed in [Sandbox](./sandbox.md#what-boxe-makes-from-a-sandbox)) are refused. |
| `spec.env[].name` | string | yes | Variable name. | 1 to 256 printable ASCII characters, no space and no `=`. |
| `spec.env[].value` | string | `""` | Literal value: no `$(VAR)` expansion. | At most 8192 bytes. |
| `spec.disk` | object | none | One ephemeral volume (`emptyDir`) mounted in the Sandbox's container. | |
| `spec.disk.mountPath` | string | yes | Where the container sees the volume. | 2 to 256 characters, an absolute path of `A-Za-z0-9._-` segments, not `/`, no `.` or `..` segment, not at or under `/etc/boxe`, `/proc`, `/sys` or `/dev`. |
| `spec.disk.size` | quantity string | yes | The volume's size limit. | A quantity above zero. |
| `spec.security` | object | absent: level `NonRoot` | What agent code may do to its own Guest. See [Security levels](#security-levels). | |
| `spec.security.level` | string | `NonRoot` | `NonRoot`, `Root` or `Privileged`. | |
| `spec.security.addCapabilities` | list of string | none | Linux capabilities, without `CAP_`, added to the runtime's default set. There is no drop list: a class that wants fewer uses `NonRoot`. | Level `Root` only. At most 41, unique, from the kernel's capability names (`CHOWN` to `CHECKPOINT_RESTORE`); `ALL` is not one. |
| `spec.security.runAsUser` | int | `1000` | The UID the container runs as, and the pod's `runAsUser`. No capability comes with it: `SETUID` and `SETGID` stay dropped. | Level `NonRoot` only. 1 to 2147483647 (0 is root). |
| `spec.security.runAsGroup` | int | `1000` | The GID the container runs as, and the pod's `runAsGroup` and `fsGroup`. | Level `NonRoot` only. 1 to 2147483647. |
| `spec.readyCommand` | list of string | none | The container's exec readiness probe, checked every 5 seconds. | At most 16 items, each at most 1024 bytes. |
| `spec.placement` | object | none | Narrows where the class's Sandboxes run. boxe always adds its own node selector (`boxe.dev/sandbox-node: "true"`) and toleration, which a class cannot remove or override. | |
| `spec.placement.nodeSelector` | map of string to string | none | ANDed with boxe's own. | At most 8 entries. May not set `boxe.dev/sandbox-node`. |
| `spec.placement.tolerations` | list of toleration | none | Added to boxe's own. | At most 8. Each names a key (no wildcard); none may tolerate `boxe.dev/not-enforcing`, the taint that keeps Sandboxes off a node whose `boxe-node` is not enforcing yet. |
| `spec.placement.tolerations[].key` | string | yes | Taint key. | Not empty, not `boxe.dev/not-enforcing`. |
| `spec.placement.tolerations[].operator` | string | `Equal` | `Equal` or `Exists`. | |
| `spec.placement.tolerations[].value` | string | none | Taint value, for `Equal`. | |
| `spec.placement.tolerations[].effect` | string | all effects | `NoSchedule`, `PreferNoSchedule` or `NoExecute`. | |
| `spec.placement.tolerations[].tolerationSeconds` | int | forever | For `NoExecute`: how long the pod stays after the taint appears. | |

### Status

| Field | Type | Description |
|---|---|---|
| `status.observedGeneration` | int | The generation the condition describes. |
| `status.conditions` | list of condition | Holds the `Accepted` condition. |

| Status | Reason | Meaning |
|---|---|---|
| `True` | `Accepted` | `boxe-controller` makes Sandboxes of this class. |
| `False` | `Invalid` | Some field is not valid under this build of boxe and this install, for example a `runtimeClassName` that is not one of the install's `sandboxRuntimeClasses`. The message lists every problem. |

The condition reports; it never decides. `boxe-controller` checks the class again every time it renders a Sandbox, and a Sandbox of a class that is not valid fails with `ClassNotAccepted`.

`kubectl get boxclass` shows the columns `Runtime`, `Level`, `Image`, `Accepted` and `Age`.

## Images

A Sandbox may run:

- the class's `image.default`, exactly;
- with `allowed: ["*"]`, any image;
- otherwise an image whose repository (the image without its `:tag` or `@digest`) equals an `allowed` entry, or starts with an entry that ends in `/`.

Comparison is of literal strings, with no normalisation: `python` does not allow `docker.io/library/python`, and `ghcr.io/acme/` does not allow `ghcr.io/acme` itself.

| `allowed` | `ghcr.io/acme/agent:2.0` | `ghcr.io/acme/tools/x@sha256:...` | `docker.io/library/python:3.12` |
|---|---|---|---|
| absent | only if it is the default | no | no |
| `[ghcr.io/acme/agent]` | yes | no | no |
| `[ghcr.io/acme/]` | yes | yes | no |
| `["*"]` | yes | yes | yes |

## Security levels

The level decides what agent code may do to its own Guest, never to the node. The order is `NonRoot` < `Root` < `Root` with `addCapabilities` < `Privileged`.

| Level | For | The Sandbox's container runs |
|---|---|---|
| `NonRoot` (also when `security` is absent) | Most agents | As `runAsUser`/`runAsGroup` (1000 when absent; pod `fsGroup` the same), `runAsNonRoot`, every capability dropped, no privilege escalation, seccomp `RuntimeDefault`. |
| `Root` | Agents that install packages or need a few capabilities | As UID 0 with the runtime's default capabilities plus `addCapabilities`, seccomp `RuntimeDefault`, not privileged. |
| `Privileged` | Docker and other nested containers | `privileged: true`, UID 0, seccomp `Unconfined`, inside the VM only. |

`Privileged` is safe only because the Kata runtime sets `privileged_without_host_devices`, so privilege reaches the VM and not the node's devices. `boxe-node` checks that setting on its node and does not register a privileged Sandbox's pod, so the Sandbox gets no identity and no egress, when the runtime does not report it as `true`.

At every level the node's protections are fixed: the class's RuntimeClass, no service account token, no host namespaces or `hostPath`, exec-only probes, no pod annotations (so no Kata settings can be asked for), and boxe's node selector and toleration. An admission policy enforces them again on every Sandbox pod, independently of the renderer.

## Changing a class

A Sandbox records the class it was rendered from in `status.class`. Changing or deleting a class does not touch Sandboxes already running; new Sandboxes get the class as it is when they are created. Every authenticated user may read classes, and reading one grants nothing; `boxectl sandbox classes` lists the classes you may use.

## More examples

The smallest class: `NonRoot`, the default image only, fixed size.

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: SandboxClass
metadata: {name: agent}
spec:
  runtimeClassName: kata-qemu
  image: {default: ghcr.io/acme/agent:1.0}
  resources:
    default: {cpu: 500m, memory: 1Gi}
```

A `NonRoot` class with the image's own user:

```yaml
spec:
  security:
    level: NonRoot
    runAsUser: 10001
    runAsGroup: 10001
```

A class for Docker in the Guest. The image is built on `images/sandbox-base`, which loop-mounts an ext4 image from the disk at `/var/lib/docker`, because overlayfs cannot sit on the VM's shared filesystem:

```yaml
spec:
  runtimeClassName: kata-qemu
  image: {default: localhost:5001/boxe/sandbox-base:dev}
  resources:
    default: {cpu: "2", memory: 2Gi}
  disk: {mountPath: /var/lib/boxe/docker-store, size: 20Gi}
  security: {level: Privileged}
  readyCommand: [boxe-guest-ready]
```

Complete classes are in [`examples/sandbox-classes/`](../../examples/sandbox-classes/).
