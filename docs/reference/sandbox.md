---
title: Sandbox
weight: 1
description: Every field of the Sandbox API, what a Sandbox may choose inside its SandboxClass, and its status, phases, conditions and reasons.
---

# Sandbox

A `Sandbox` is one microVM with one identity, made from a [SandboxClass](./sandboxclass.md) that an admin wrote. The class fixes the runtime, the security level, the labels policies select on and where it runs; the Sandbox chooses an image, a command, extra environment variables and a size inside the class's bounds, and the TCP ports it declares. Nothing in a Sandbox's spec sets labels, annotations, security or a policy, so a Sandbox cannot choose which policies apply to it. Its name is its identity name: the last segment of its SPIFFE ID and the first label of each of its ingress hostnames.

API group and version: `boxe.boxeai.github.io/v1alpha1`. Kind `Sandbox`, resource `sandboxes.boxe.boxeai.github.io`, short name `box`, category `boxe`. agent-sandbox also registers a kind called `Sandbox`, so use the full resource name or `box` with kubectl: `kubectl get box`.

## Example

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: Sandbox
metadata:
  name: alice-1
  namespace: research
spec:
  className: coding-agent
  image: ghcr.io/acme/coding-agent:1.4.2
  command: [/usr/local/bin/agent]
  args: [--serve, --port=8080]
  env:
  - name: AGENT_MODE
    value: review
  resources:
    cpu: "2"
    memory: 4Gi
  ports: [8080]
```

Or with boxectl, which checks your choices against the class first and waits until the Sandbox is ready:

```sh
boxectl sandbox create alice-1 -n research --class coding-agent --port 8080
```

See [boxectl](./boxectl.md#sandbox-create) and the [Sandboxes guide](../guides/sandboxes.md).

## Fields

Paths below use `[]` for "every item of a list".

### Sandbox

| Field | Type | Required | Description |
|---|---|---|---|
| `metadata.name` | string | yes | The identity name. A DNS label: lower-case letters, digits and `-`, at most 63 characters. |
| `spec` | object | yes | What the Sandbox is made from. Immutable. |
| `status` | object | no | Written by `boxe-controller`. See [Status](#status). |

### spec

Every field's absence allows less: an absent image or size is the class's default, an absent command, args or env is the image's own and the class's, and absent ports are none.

| Field | Type | Required / default | Description | Validation |
|---|---|---|---|---|
| `spec.className` | string | yes | The SandboxClass the Sandbox is made from. You need the verb `use` on that class in the Sandbox's namespace. | 1 to 63 characters, a DNS label. |
| `spec.image` | string | class's `image.default` | Replaces the class's default image. Must equal the default or match the class's `image.allowed`, else `ImageNotAllowed`. | 1 to 512 characters, no whitespace. |
| `spec.command` | list of string | the image's ENTRYPOINT | Replaces the image's ENTRYPOINT. Literal: no `$(VAR)` expansion. | At most 64 items, each at most 4096 bytes. |
| `spec.args` | list of string | the image's CMD | Replaces the image's CMD. Literal: no `$(VAR)` expansion. | At most 64 items, each at most 4096 bytes. |
| `spec.env` | list | none | Adds variables to the Sandbox's container. A name the class or boxe already sets is refused (`EnvNotAllowed`): env only adds. | At most 32 items, names unique. |
| `spec.env[].name` | string | yes | Variable name. | 1 to 256 printable ASCII characters, no space and no `=`. |
| `spec.env[].value` | string | `""` | Literal value: no `$(VAR)` expansion and no `valueFrom`. | At most 8192 bytes. |
| `spec.resources` | object | class's `resources.default` | Replaces the class's default size. Requests equal limits; Kata sizes the VM from them. | |
| `spec.resources.cpu` | quantity string | class's default CPU | CPU, for example `"2"` or `500m`: the pod's request and limit. The Guest boots with whole vCPUs, one more than the CPU rounded up (`500m` gives 2), and Kata caps the Sandbox's processes at the CPU with a cgroup inside the Guest. The node puts no CPU limit on the VM itself, so code that took over the Guest's kernel would be held only by its vCPUs; no security level can lift the cap ([security](../security.md#residual-risks)). Above zero and at most the class's `resources.max.cpu` (its default when the class sets no max), else `ResourcesNotAllowed`. | 1 to 32 characters, a resource quantity, above zero. |
| `spec.resources.memory` | quantity string | class's default memory | Memory, for example `4Gi`. Above zero and at most the class's `resources.max.memory` (its default when the class sets no max), else `ResourcesNotAllowed`. | 1 to 32 characters, a resource quantity, above zero. |
| `spec.ports` | list of int | none | The TCP ports the Sandbox's pod declares. The Ingress Gateway delivers only to a declared port, and an [IngressPolicy](./ingresspolicy.md) still decides who may reach it. Absent: no port can be reached. | At most 16, unique, each 1 to 65535. |

The spec cannot be changed: a different class, image or size is a different Sandbox. Delete it and create another. The Sandbox has no lifetime field; it runs until it is deleted.

### What a Sandbox can and cannot choose

| The Sandbox chooses | The SandboxClass fixes |
|---|---|
| `image`, from the class's default and `image.allowed` | RuntimeClass |
| `command` and `args` | Security level (user, capabilities, privileged) |
| `env`, adding names only | Labels policies select on (`boxe.dev/class` and the class's `labels`; `boxe.dev/sandbox` is the Sandbox's name) |
| `resources`, up to the class's max | Default size and max |
| `ports` | Variables the class sets, the disk, the readiness command, placement |

The Sandbox object's own labels and annotations are never copied to the pod.

### Status

The status reports what the claim, the agent-sandbox Sandbox, the pod, the selecting policies and `boxe-node`'s certificate record say. It never decides: the gateways and `boxe-node` enforce from their own reads.

| Field | Type | Description |
|---|---|---|
| `status.observedGeneration` | int | The generation this status is for. |
| `status.phase` | string | `Pending`, `Ready` or `Failed`. See [Phases](#phases). |
| `status.class` | object | The SandboxClass as `boxe-controller` read it to render the Sandbox. A later change to the class does not change a Sandbox already rendered. |
| `status.class.name` | string | Class name. |
| `status.class.uid` | string | Class UID. |
| `status.class.generation` | int | Class generation read. |
| `status.creator` | string | The creator stamp (`boxe.dev/creator`): the Kubernetes username that created the Sandbox. |
| `status.warmPool` | string | The agent-sandbox `SandboxWarmPool` the claim names: the Sandbox's own `boxe-<Sandbox UID>`, with no replicas, or its [SandboxPool](./sandboxpool.md)'s. |
| `status.pool` | string | The SandboxPool the Sandbox claims from; empty when it was rendered on its own. See [Which Sandboxes start warm](./sandboxpool.md#which-sandboxes-start-warm). |
| `status.launch` | string | `Warm` when the Sandbox took a VM its pool had booted, `Cold` when one was booted for it, as agent-sandbox records it. |
| `status.claimUID` | string | UID of the agent-sandbox `SandboxClaim` this Sandbox controls. |
| `status.binding` | string | The pod's binding state, or `NotBound`. |
| `status.agentSandbox` | string | The agent-sandbox Sandbox the claim is bound to. |
| `status.pod` | string | The Sandbox's pod. |
| `status.podUID` | string | The pod's UID. |
| `status.node` | string | The node the pod runs on. |
| `status.podPhase` | string | The pod's phase. |
| `status.spiffeID` | string | The SPIFFE ID `boxe-node` recorded for the pod's certificate, else the one the Sandbox will get: `spiffe://<trust-domain>/ns/<namespace>/sandbox/<name>`. |
| `status.certificate` | object | What `boxe-node` recorded about the Sandbox Certificate. |
| `status.certificate.issued` | bool | A record exists for the current pod whose certificate had not expired when the status was written. |
| `status.certificate.known` | bool | The record could be read. |
| `status.certificate.serial` | string | Certificate serial number. |
| `status.certificate.notAfter` | timestamp | Certificate expiry. |
| `status.certificate.recordedAt` | timestamp | When `boxe-node` recorded it. |
| `status.labels` | map | The labels policies select on: the `boxe.dev/` labels of the pod once bound, of the rendered template before, plus `boxe.dev/sandbox: <name>`. |
| `status.egressPolicies` | list | The EgressPolicies that select the Sandbox. |
| `status.egressPolicies[].name` | string | Policy name. |
| `status.egressPolicies[].mode` | string | `Enforce` or `Audit`. |
| `status.egressPolicies[].accepted` | string | `True`, `False` or `Unknown` (no status yet for the policy's current generation). |
| `status.egressPolicies[].reason` | string | The `Accepted` reason. |
| `status.egressPolicies[].message` | string | The `Accepted` message. |
| `status.egressPolicies[].source` | string | `status` (the policy's own status) or `computed` (boxe's own check of the policy, when it refuses a policy the status does not yet show as refused). |
| `status.egressPolicies[].ports` | list of int | Unused for EgressPolicies. |
| `status.ingressPolicies` | list | The IngressPolicies that select the Sandbox. |
| `status.ingressPolicies[].name` | string | Policy name. |
| `status.ingressPolicies[].mode` | string | Unused for IngressPolicies. |
| `status.ingressPolicies[].accepted` | string | `True`, `False` or `Unknown`. |
| `status.ingressPolicies[].reason` | string | The `Accepted` reason. |
| `status.ingressPolicies[].message` | string | The `Accepted` message. |
| `status.ingressPolicies[].source` | string | `status` or `computed`, as above. |
| `status.ingressPolicies[].ports` | list of int | The ports the policy's rules open. |
| `status.hostnames` | list | The ingress hostname of each declared port. |
| `status.hostnames[].port` | int | The declared port. |
| `status.hostnames[].host` | string | `<port>-<name>.<namespace>.<ingress-domain>`. |
| `status.hostnames[].openedBy` | list of string | The IngressPolicies whose rules open the port. Empty: nobody can reach it. |
| `status.warnings` | list of string | What keeps the Sandbox from working as its creator probably expects, for example "no EgressPolicy selects this Sandbox: it has no egress at all, not even DNS". |
| `status.conditions` | list of condition | `Claimed` and `Ready`. See [Conditions](#conditions). |

`kubectl get box` shows the columns `Class`, `Phase` and `Age`; `-o wide` adds `SPIFFE ID`.

## Phases

| Phase | Meaning |
|---|---|
| `Pending` | The claim exists, and the Sandbox is not yet bound to a pod with an identity, `boxe-node` has not recorded its certificate, or the pod is not running yet. |
| `Ready` | Bound to a running pod, with a recorded, unexpired Sandbox Certificate. |
| `Failed` | `boxe-controller` made no claim, or the claim of this name is not this Sandbox's. Condition `Claimed` is `False` and its reason says why. |

## Conditions

### Claimed

`True` with reason `Claimed` when the same-named agent-sandbox `SandboxClaim` exists, is controlled by this Sandbox, and carries its creator stamp. `False` says why the Sandbox has no working claim; the phase is then `Failed` and `Ready` is `False` with the same reason:

| Reason | Meaning | What to do |
|---|---|---|
| `NoCreator` | The Sandbox has no `boxe.dev/creator` stamp, so boxe makes no claim for it. | Check that boxe's admission policies are installed, then create the Sandbox again. |
| `SandboxUnreadable` | `boxe-controller` cannot read the Sandbox, so it makes no claim. | Check `boxe-controller`'s logs and RBAC. |
| `ClassNotFound` | The SandboxClass named in `className` does not exist. | `boxectl sandbox classes` lists the classes you may use. |
| `ClassNotAccepted` | The class is not valid under this install (see its `Accepted` condition). | An admin fixes the class. |
| `ImageNotAllowed` | `image` is neither the class's default nor matched by its `image.allowed`. | Pick an allowed image. |
| `ResourcesNotAllowed` | A `resources` value is zero, not a quantity, or above the class's max. | Ask for less. |
| `EnvNotAllowed` | An `env` name is set by the class or by boxe (the trust bundle variables such as `SSL_CERT_FILE`), or an entry is malformed. | Use another name. |
| `PortsNotAllowed` | `ports` holds a value outside 1 to 65535, a duplicate, or more than 16 entries. | Fix `ports`. |
| `BackendNotOwned` | A `SandboxTemplate` or `SandboxWarmPool` named `boxe-<Sandbox UID>` exists and is not this Sandbox's. boxe never adopts one. | Delete that object, or the Sandbox. |
| `BackendRefused` | The API server refused the `SandboxTemplate` or `SandboxWarmPool`. The message carries its reason. | Read the message. |
| `ClaimNotOwned` | A `SandboxClaim` of the same name exists and is not this Sandbox's. boxe never adopts it, and leaves it alone when the Sandbox is deleted. | Delete one of them, or use another name. |
| `CreatorMismatch` | The claim this Sandbox controls does not carry the Sandbox's creator stamp in both places. | Delete the Sandbox and create it again. |
| `ClaimRefused` | The API server refused the `SandboxClaim`. The message carries its reason. | Read the message. |

### Ready

`True` with reason `Ready` when the phase is `Ready`. While `Pending`, `False` with one of:

| Reason | Meaning |
|---|---|
| `NotBound` | The claim is not bound to a Sandbox with an identity yet. |
| `CertificateNotIssued` | Bound, but `boxe-node` has not recorded a current Sandbox Certificate. The Sandbox has no egress until it does. |
| `PodNotRunning` | Bound and certified, but the pod is not `Running` yet. |

While `Failed`, `Ready` carries the `Claimed` reason.

## What boxe makes from a Sandbox

`boxe-controller` reads the class once, when it first renders the Sandbox, checks the Sandbox's choices against it, and creates three objects in the Sandbox's namespace, all owned by the Sandbox:

- a `SandboxTemplate` named `boxe-<Sandbox UID>` holding the rendered pod,
- an empty `SandboxWarmPool` of the same name,
- a `SandboxClaim` named like the Sandbox, created by `boxe-controller` with the Sandbox's creator stamp.

agent-sandbox then starts the VM cold. Deleting the Sandbox deletes all three, and agent-sandbox deletes the VM.

A Sandbox whose spec is exactly `{className}`, in a namespace with a [SandboxPool](./sandboxpool.md) of its class, gets no template or warm pool of its own: `boxe-controller` reads the class, checks that the pool's template holds it as it renders now, and creates the claim naming the pool's `SandboxWarmPool`, so agent-sandbox hands it a VM the pool already booted. Its `status.class` is the class as read then. A later change to the class, or its deletion, does not touch a Sandbox already rendered. A backend object someone deletes is rendered again against the class as it then is, and the Sandbox fails if it no longer fits.

The rendered pod always has: the class's RuntimeClass; no service account token; one container named `main`; the trust bundle at `/etc/boxe/trust/ca-bundle.pem` with `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `PIP_CERT`, `AWS_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `DENO_CERT`, `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` and `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE` pointing at it; the label `boxe.dev/class: <class>` beside the class's labels; no annotations; and boxe's node selector and toleration. Every `$` in `command`, `args` and `env` is escaped, so the kubelet never expands `$(VAR)`.

## Who may create one

Creating a Sandbox of class `x` in namespace `n` needs the verb `use` on `sandboxclasses`, resource name `x`, in `n`. An admission policy asks the authorizer as the requesting user, so a Role and RoleBinding in the namespace grant it:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: use-coding-agent, namespace: research}
rules:
- apiGroups: [boxe.boxeai.github.io]
  resources: [sandboxclasses]
  resourceNames: [coding-agent]
  verbs: [use]
```

Users also need `create`, `get`, `list` and `delete` on `sandboxes.boxe.boxeai.github.io`, and for `boxectl sandbox exec` and `shell`, `create` on `pods/exec`. They need no rights on agent-sandbox kinds.

## More examples

The smallest Sandbox: the class's default image, size and command, no ports.

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: Sandbox
metadata: {name: scratch, namespace: research}
spec:
  className: agent
```

A larger Sandbox, inside a class whose `resources.max` allows it:

```yaml
spec:
  className: coding-agent
  resources: {cpu: "4", memory: 8Gi}
```

A Sandbox refused by its class, and how it looks:

```sh
$ kubectl get box -n research big
NAME   CLASS   PHASE    AGE
big    agent   Failed   5s
$ kubectl get box -n research big -o jsonpath='{.status.conditions[?(@.type=="Claimed")].message}'
resources.memory 64Gi is above SandboxClass agent's memory 4Gi, its max
```

More in [`examples/sandbox-classes/sandboxes.yaml`](../../examples/sandbox-classes/sandboxes.yaml).
