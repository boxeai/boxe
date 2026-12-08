---
title: Sandboxes
weight: 1
description: Write SandboxClasses, grant Teams their use, and create Sandboxes with boxectl or YAML, including Docker in the Guest and the trust bundle.
---

# Sandboxes

A Sandbox is one microVM with one identity, made from a SandboxClass. A platform admin writes the class: what the VM runs, how big it may be, what it may do to itself, and the labels its policies select on. A Team member creates Sandboxes of the classes their namespace may use.

This guide is in two parts: [for platform admins](#for-platform-admins) and [for Sandbox users](#for-sandbox-users). The field-by-field APIs are in [SandboxClass](../reference/sandboxclass.md) and [Sandbox](../reference/sandbox.md).

## For platform admins

### Write a SandboxClass

A SandboxClass is cluster-scoped and holds typed fields, never a pod template. [`examples/sandbox-classes/agent.yaml`](../../examples/sandbox-classes/agent.yaml) is a small agent:

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: SandboxClass
metadata: {name: agent}               # becomes the label boxe.dev/class: agent
spec:
  runtimeClassName: kata-qemu         # one of boxe-install's sandboxRuntimeClasses
  image:
    default: localhost:5001/boxe/sandbox-base:dev
    allowed: ["*"]                    # any image; leave out to allow only the default
  resources:
    default: {cpu: "1", memory: 1Gi}  # requests equal limits; Kata sizes the VM from them
    max: {cpu: "4", memory: 8Gi}      # leave out: a Sandbox may ask for the default or less
  env: [{name: BOXE_DOCKER, value: "off"}]
  labels: {boxe.dev/profile: coding-agent}
```

`localhost:5001/boxe/sandbox-base:dev` is the Guest base image as the kind test cluster builds it. A release publishes it as `ghcr.io/boxeai/boxe/sandbox-base:<version>` ([install](../install.md)).

Every field is shaped so that leaving it out allows less:

| Field | What it sets | When absent |
|---|---|---|
| `runtimeClassName` | The RuntimeClass of every Sandbox of the class | Required |
| `image.default`, `image.allowed` | The default image, and the others a Sandbox may name: `["*"]` for any, otherwise exact repositories (any tag or digest of them) or prefixes ending in `/`. Compared as literal strings: `python` does not allow `docker.io/library/python` | Only the default |
| `resources.default`, `resources.max` | The size, and the most a Sandbox may ask for | The maximum is the default |
| `labels` | Up to 8 pod labels under `boxe.dev/`, for policies to select. `boxe.dev/class` and `boxe.dev/sandbox` are reserved and refused | Only `boxe.dev/class` |
| `env` | Variables in the Guest's main container. A Sandbox cannot override them | None |
| `disk` | One emptyDir of `size` at `mountPath` | No volume |
| `security` | The [security level](#security-levels), and at `NonRoot` the UID and GID | `NonRoot`, UID and GID 1000 |
| `readyCommand` | An exec readiness probe | No probe |
| `placement.nodeSelector`, `placement.tolerations` | Narrow where Sandboxes run, on top of boxe's own sandbox-node selector | boxe's own only |

There is no field for a pod template, annotations, other volumes, `imagePullSecrets` or GPUs. Images are pulled with the nodes' credentials.

boxe sets the rest of the pod whatever the class says: Kata, no service account token, no host namespaces or `hostPath`, exec-only probes, no pod annotations, one container `main` and no init container, and the trust bundle. The `boxe-sandbox-pod` admission policy checks the rendered pod again, independently. No class field can weaken a rule that protects the node.

Every pod of the class gets the label `boxe.dev/class: <class name>`, which only boxe can set. Select on it to give one class its policies; use the class's `labels` to group several classes under one policy. To give one Sandbox its own policy, select `boxe.dev/sandbox: <Sandbox name>`, which boxe derives from the Sandbox's identity; no pod carries it and nobody can set it.

Apply the class and check that `boxe-controller` accepted it:

```shell
kubectl apply -f examples/sandbox-classes/agent.yaml
kubectl get sandboxclasses.boxe.boxeai.github.io agent \
  -o jsonpath='{.status.conditions[?(@.type=="Accepted")].status} {.status.conditions[?(@.type=="Accepted")].message}{"\n"}'
```

`False`, with reason `Invalid`, lists every problem: for example a RuntimeClass that is not in `sandboxRuntimeClasses`. A class that is not accepted makes no Sandboxes.

A class is read once per Sandbox, when the Sandbox is first rendered. Changing or deleting a class later does not touch running Sandboxes; delete them if they must follow a tightened class.

### Security levels

`security.level` decides what agent code may do to its own Guest. It never reaches the node: the node's rules are the same at every level. A Sandbox cannot set or change it.

| Level | Use it for | The Guest's main container |
|---|---|---|
| `NonRoot` (the default) | Agents that need nothing extra: a harness, a model client, scripts | UID and GID 1000 (or the class's `runAsUser` and `runAsGroup`, never 0), every capability dropped, no privilege escalation, seccomp `RuntimeDefault` |
| `Root` | Agents that install system packages or need a few capabilities | UID 0, the runtime's default capabilities plus `security.addCapabilities`, seccomp `RuntimeDefault`, not privileged |
| `Privileged` | Docker and other nested containers | `privileged: true`, UID 0, seccomp `Unconfined`: every capability over the Guest's own devices |

- Start with `NonRoot`. An image whose `USER` is root still starts, as UID 1000.
- `addCapabilities` only adds, and only at `Root`. Name capabilities without `CAP_`; `ALL` is refused. A class that wants fewer capabilities uses `NonRoot`.
- [`custom-uid.yaml`](../../examples/sandbox-classes/custom-uid.yaml) runs `NonRoot` as UID 10001; [`root.yaml`](../../examples/sandbox-classes/root.yaml) is `Root` with one added capability and images locked to one registry prefix; [`docker.yaml`](../../examples/sandbox-classes/docker.yaml) is `Privileged`.

### Grant `use` per namespace

A class is cluster-scoped, so by itself it would be open to every namespace. Creating a Sandbox, or a [SandboxPool](#keep-warm-vms-with-a-sandboxpool), of class `x` in namespace `n` needs the RBAC verb `use` on `sandboxclasses`, resource name `x`, in `n`. The `boxe-sandbox-class-use` admission policy asks the API server's authorizer, as the requesting user, at create time. No grant, no Sandbox; nobody is exempt.

[`examples/sandbox-classes/use-grant.yaml`](../../examples/sandbox-classes/use-grant.yaml) grants two classes to a group in namespace `agents`:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: sandbox-classes, namespace: agents}
rules:
- apiGroups: [boxe.boxeai.github.io]
  resources: [sandboxclasses]
  resourceNames: [agent, docker]
  verbs: [use]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: sandbox-classes, namespace: agents}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: sandbox-classes}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: team-agents}]
```

A rule with no `resourceNames` grants every class. A ClusterRoleBinding grants in every namespace. Every authenticated user may read every class: a class holds no secret, and reading one grants nothing.

### What a Team member needs in RBAC

Besides `use` on their classes, a member who creates Sandboxes with `boxectl` needs, in their namespace:

| Resource | Verbs | For |
|---|---|---|
| `sandboxes.boxe.boxeai.github.io` | `get`, `list`, `watch`, `create`, `delete` | Creating and inspecting Sandboxes |
| `sandboxpools.boxe.boxeai.github.io` | `get`, `list`, `create`, `patch`, `delete` | Only for members who run warm pools |
| `pods`, `events` | `get`, `list` | Status, and the certificate record |
| `pods/exec` | `create`, `get` | `boxectl sandbox shell` and `exec` |
| `egresspolicies`, `ingresspolicies` | `get`, `list` | Seeing which policies select a Sandbox |

[`examples/model-agent/team.yaml`](../../examples/model-agent/team.yaml) is that Role. Members need no rights on SandboxTemplates, SandboxWarmPools or SandboxClaims: `boxe-controller` makes them. Do not give Teams write access to `SandboxClass`, `SandboxTemplate` or agent-sandbox `Sandbox` objects: whoever writes those chooses labels, and so policies.

## For Sandbox users

### Create a Sandbox with boxectl

List the classes you may use, then create a Sandbox of one:

```shell
boxectl sandbox classes -n agents
boxectl sandbox create alice-agent --class agent -n agents
```

`classes` shows what each class gives and the policies that would select its Sandboxes. `create` checks your choices against the class, writes the Sandbox as you, and waits until it is ready: bound to a VM, with its Sandbox Certificate issued. Then it prints the Sandbox's SPIFFE ID (`spiffe://<trust-domain>/ns/agents/sandbox/alice-agent`), the policies that select it with their `Accepted` condition, its ingress hostnames, and any warnings.

Inside the class's bounds you may choose:

```shell
boxectl sandbox create alice-opencode --class agent -n agents \
  --image ghcr.io/acme/opencode:1.4 \
  --env MODEL=sonnet \
  --memory 2Gi \
  --port 8080 \
  -- serve --port 8080
```

| Flag | Sets | Bound by the class |
|---|---|---|
| `--image` | The image | Must be the default or match `image.allowed` |
| `--entrypoint` | The command, replacing the image's ENTRYPOINT | |
| `-- <args>` | The arguments, replacing the image's CMD | |
| `--env NAME=VALUE` | Added variables (repeatable) | A name the class or boxe sets is refused |
| `--cpu`, `--memory` | The size | At most the class's `max` |
| `--port` | A TCP port the Sandbox declares (repeatable, at most 16) | |

There is no flag for labels, security or policies: those come from the class. Commands, args and env are literal: `$(VAR)` is never expanded.

Then work in it:

```shell
boxectl sandbox shell alice-agent -n agents              # an interactive shell
boxectl sandbox exec alice-agent -n agents -- ls /       # one command
boxectl sandbox get alice-agent -n agents                # the summary again
boxectl sandbox list -n agents
boxectl sandbox delete alice-agent -n agents
```

For one-off commands use `exec` without `-i`, and pass scripts as arguments rather than piping them: with non-TTY stdin, an exec into a Kata pod loses all output after the first command once stdin ends.

### Create a Sandbox with YAML

`boxectl sandbox create` writes this object; you can write it yourself. [`examples/sandbox-classes/sandboxes.yaml`](../../examples/sandbox-classes/sandboxes.yaml):

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: Sandbox
metadata: {name: alice-opencode, namespace: agents}
spec:
  className: agent
  image: ghcr.io/acme/opencode:1.4
  args: [serve, --port, "8080"]
  env:
  - {name: MODEL, value: sonnet}
  resources: {memory: 2Gi}
  ports: [8080]
```

The spec is immutable: to change a Sandbox, delete it and create another. Deleting it deletes everything boxe made for it; nothing of it is reused. The Sandbox's name is its identity name, a DNS label of at most 63 characters.

A Sandbox starts cold unless a SandboxPool of its class keeps warm VMs in its namespace and its spec is exactly `{className}` (see [Keep warm VMs with a SandboxPool](#keep-warm-vms-with-a-sandboxpool)). A cold start pulls the image on first use and boots a VM, which can take a minute or two; later cold starts take a few seconds.

### Keep warm VMs with a SandboxPool

A `SandboxPool` keeps booted, unclaimed VMs of one class in a namespace:

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: SandboxPool
metadata: {name: agent-warm, namespace: agents}
spec:
  className: agent
  replicas: 3
```

A Sandbox of class `agent` in `agents` whose spec is exactly `{className: agent}` takes one of those VMs, and the pool boots another. Any other field (an image, a command, args, env, a size or ports) starts the Sandbox cold, because a warm VM was booted without it; so the pool is for classes whose default image runs on its own. A warm VM has no identity and no egress until a Sandbox takes it, and the pool follows its class: change the class and the warm VMs are replaced. `kubectl -n agents get boxpool` shows how many are ready; a Sandbox's `status.launch` says whether it started `Warm` or `Cold`. Creating a pool needs `use` on its class, and its VMs count against the namespace's quota. See [SandboxPool](../reference/sandboxpool.md).

### Ports

A Sandbox can be reached only on the TCP ports it declares, and only through the Ingress Gateway, and only by Callers an `IngressPolicy` allows. With no port, or no policy, nobody reaches it. Each port is served at `https://<port>-<sandbox>.<namespace>.<ingress-domain>/`.

A namespace-wide `IngressPolicy` opens its ports on every Sandbox it selects that declared them. To keep a port closed on some Sandboxes, narrow the policy's selector, for example by `boxe.dev/class`. See [Ingress](ingress.md).

### Status, and why a Sandbox is Failed

```shell
kubectl -n agents get sandboxes.boxe.boxeai.github.io
```

The phase is `Pending` (being made, or waiting for its certificate), `Ready` (bound, with a valid Sandbox Certificate) or `Failed`. A `Failed` Sandbox has condition `Claimed` `False`, and its reason says why:

```shell
kubectl -n agents get sandboxes.boxe.boxeai.github.io alice-agent \
  -o jsonpath='{.status.conditions[?(@.type=="Claimed")].reason}: {.status.conditions[?(@.type=="Claimed")].message}{"\n"}'
```

| Reason | Meaning | Fix |
|---|---|---|
| `ClassNotFound` | No class of that name | Fix `className`, or ask an admin for the class |
| `ClassNotAccepted` | The class fails boxe's checks | The class's `Accepted` message |
| `ImageNotAllowed` | The image is neither the default nor allowed | Another image, or widen `image.allowed` |
| `ResourcesNotAllowed` | A size above the class's maximum, or not above zero | A smaller size, or raise `max` |
| `EnvNotAllowed` | A variable the class or boxe already sets | Drop it |
| `PortsNotAllowed` | More than 16 ports, a port outside 1 to 65535, or one listed twice | Fix `ports` |
| `BackendNotOwned`, `ClaimNotOwned` | An object boxe would create already exists and is not this Sandbox's | Delete that object, or use another name |
| `BackendRefused`, `ClaimRefused` | The API server refused an object boxe made; the message is its answer | `boxe-controller`'s RBAC, agent-sandbox's install |
| `NoCreator`, `CreatorMismatch` | The creator stamp is missing or does not match | Delete and recreate the Sandbox; check that the install's creator-stamp admission policies are present |
| `SandboxUnreadable` | `boxe-controller` cannot read the Sandbox | `boxe-controller`'s RBAC and log |

A user without the `use` grant never gets a Sandbox to look at: the create is refused with `you may not use SandboxClass <x> in namespace <n>`. `boxectl sandbox create` checks the class's bounds before writing, so most of these show up there first.

A Sandbox that stays `Pending` with `Claimed` `True` was made and is waiting: look at its pod (`boxectl sandbox get`), at pod admission (refusals by `boxe-sandbox-pod` show on the agent-sandbox Sandbox), and, for a `Privileged` class, at [the privileged check](#docker-in-the-guest). `boxectl sandbox get` also warns when no `EgressPolicy` selects the Sandbox, or one that does is not `Accepted`.

## Docker in the Guest

Docker needs a class at level `Privileged`, a `disk`, about 2Gi of memory, and an image built on `images/sandbox-base`. [`examples/sandbox-classes/docker.yaml`](../../examples/sandbox-classes/docker.yaml):

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: SandboxClass
metadata: {name: docker}
spec:
  runtimeClassName: kata-qemu
  image:
    default: localhost:5001/boxe/sandbox-base:dev
    allowed: ["*"]
  resources:
    default: {cpu: "2", memory: 2Gi}
    max: {cpu: "8", memory: 16Gi}
  security: {level: Privileged}
  disk: {mountPath: /var/lib/boxe/docker-store, size: 20Gi}
  readyCommand: [boxe-guest-ready]
  labels: {boxe.dev/profile: coding-agent}
```

```shell
boxectl sandbox create builder --class docker -n agents
boxectl sandbox exec builder -n agents -- docker run --rm alpine echo hello
```

The base image's start script loop-mounts an ext4 image from the disk at `/var/lib/docker`, because overlayfs cannot sit on the VM's shared filesystem, then starts `dockerd`. Docker at level `Root` with added capabilities is not tested.

**The `privileged_without_host_devices` check.** Under Kata, `privileged: true` is root over the Guest only, and only while the runtime handler sets `privileged_without_host_devices = true`; without it the runtime hands the node's devices to the VM. Before registering any privileged Sandbox pod, `boxe-node` asks the node's CRI runtime for its effective configuration and reads `containerd.runtimes.<handler>.privileged_without_host_devices`. If the runtime does not report it (CRI-O, an older containerd), the handler is unknown, the value is `false`, or anything fails, the pod stays unregistered: it gets no Tunnel, no certificate and no network, and the Sandbox stays `Pending`. Each refusal is logged once per pod with reason `privileged_host_devices`:

```shell
for p in $(kubectl -n boxe-system get pods -l app.kubernetes.io/name=boxe-node -o name); do
  kubectl -n boxe-system logs "$p"
done | grep privileged_host_devices
```

To check a node by hand, run `crictl info` on it and read `config.containerd.runtimes.<handler>.privileged_without_host_devices`. The answer is cached for one minute per RuntimeClass.

## The trust bundle

The Egress Gateway terminates TLS on inspected hosts with certificates from its own CA, so the Guest must trust that CA. Every class-made Sandbox gets one bundle, `/etc/boxe/trust/ca-bundle.pem`: the public roots plus the gateway's root. It is ClusterTrustBundle `boxe.dev:guest-trust:primary`, which boxe's CA rotation job joins from the public roots and the gateway's roots, mounted straight into the pod; nothing runs before the main container. The file follows a change within seconds, and with the base image so do the system store and nested containers already running, but a process keeps the roots it loaded until it restarts.

The main container gets these variables, all naming the bundle; neither a class nor a Sandbox may set them:

`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `PIP_CERT`, `AWS_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `DENO_CERT`, `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`, `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE`.

When the base image runs as root (levels `Root` and `Privileged`), it also installs the gateway's roots into the system store, so tools that ignore the variables trust them too, and installs them again within 10 seconds of the bundle changing, so a process started after a rotation trusts the new root. At `NonRoot` it cannot, and only the variables apply.

A client that pins certificates cannot work through inspection. Give its host a `tlsPassthrough` rule instead; it then gets no credential injection.

**Nested containers.** With the base image, every container `dockerd` or its built-in BuildKit starts gets a read-only bind of the trust directory at `/dev/boxe`, so the bundle is `/dev/boxe/ca-bundle.pem` and follows changes as the Guest's does, and the same variables pointing at it, unless the container sets them itself or the Guest sets `BOXE_NESTED_TRUST=off`. A container that mounts anything of its own at or under `/dev/boxe` gets neither the bind nor the variables, so no variable names a bundle that is not there. This covers `docker run` and `RUN curl`, `RUN pip install` and the like in builds, without leaking into built layers. It is a convenience, not enforcement: the buildx `docker-container` driver, and tools that ignore both the variables and the system store, need the bundle passed in by hand, and so does `docker exec`, whose processes do not get the variables. The bundle files are readable by root only, so a nested container that runs as another user cannot read them. Nested containers are confined like the rest of the Guest whether they trust the bundle or not.

## The escape hatch: a hand-written template

For what no class can express, a platform admin can write agent-sandbox objects directly: a SandboxTemplate, a SandboxWarmPool and SandboxClaims. [`examples/sandbox-template/sandbox-template.yaml`](../../examples/sandbox-template/sandbox-template.yaml) is a template with the trust bundle wired by hand, and [`claim.yaml`](../../examples/sandbox-template/claim.yaml) beside it holds its warm pool and a direct claim.

- Such pods are still checked by `boxe-sandbox-pod` and by `boxe-node`: Kata only, no service account token, exec-only probes, no host namespaces or `hostPath`, and the privileged check.
- A warm-pool pod has no identity and no egress until a claim binds it. Its identity is then `spiffe://<trust-domain>/ns/<namespace>/sandbox/<claim name>`.
- `boxectl sandbox get`, `list`, `shell`, `exec` and `delete` work on a claim written directly.
- Whoever writes the template chooses its labels, and so its policies. Keep writing SandboxTemplates and agent-sandbox Sandboxes to admins; writing claims directly is opt-in.
- A direct claim cannot name a warm pool called `boxe-…`: those are the ones `boxe-controller` renders, and only it may claim from them.
