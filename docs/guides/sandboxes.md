---
title: Sandboxes
weight: 1
description: Write SandboxClasses, grant Teams their use, create Sandboxes and SandboxPools, and run Docker in a Guest.
---

# Sandboxes

A `Sandbox` is one microVM with one stable identity, created from a cluster-scoped `SandboxClass` written by platform admins. Full field references: [SandboxClass](../reference/sandboxclass.md), [Sandbox](../reference/sandbox.md), and [SandboxPool](../reference/sandboxpool.md).

## For platform admins

### Write a SandboxClass

A `SandboxClass` exposes typed fields only (never a pod template), and leaving any field out allows less. Example ([`examples/sandbox-classes/agent.yaml`](../../examples/sandbox-classes/agent.yaml)):

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: SandboxClass
metadata: {name: agent}               # adds label boxe.dev/class: agent
spec:
  runtimeClassName: kata-qemu         # must be in boxe-install sandboxRuntimeClasses
  image:
    default: localhost:5001/boxe/sandbox-base:dev
    allowed: ["*"]                    # omit to allow default only; or exact repos / prefixes ending in /
  resources:
    default: {cpu: "1", memory: 1Gi}  # requests == limits
    max: {cpu: "4", memory: 8Gi}      # omit to cap at default
  env: [{name: BOXE_DOCKER, value: "off"}]
  labels: {boxe.dev/profile: coding-agent}
```

boxe always enforces the node-protecting pod fields (Kata `RuntimeClass`, no service-account token, no host namespaces/`hostPath`, exec-only probes, no pod annotations, trust bundle mounted directly).

Every pod gets `boxe.dev/class: <class>` plus the class's `labels` (`boxe.dev/*`) for policy selection; `boxe.dev/sandbox: <name>` is derived from identity for single-Sandbox policies. Apply and verify acceptance:

```shell
kubectl apply -f examples/sandbox-classes/agent.yaml
kubectl get sandboxclasses.boxe.boxeai.github.io agent \
  -o jsonpath='{.status.conditions[?(@.type=="Accepted")].status} {.status.conditions[?(@.type=="Accepted")].message}{"\n"}'
```

Classes are read once per Sandbox at render time; editing or deleting a class does not alter running Sandboxes.

### Security levels

`security.level` controls privileges inside the Guest only (node confinement is identical at every level):

| Level | Use for | Main container |
|---|---|---|
| `NonRoot` (default) | Standard agents and scripts | UID/GID 1000 (or class `runAsUser`/`runAsGroup`, never 0), all capabilities dropped, no privilege escalation, `RuntimeDefault` seccomp |
| `Root` | Package installs or specific capabilities | UID 0, runtime defaults + `addCapabilities` (no `CAP_` prefix, no `ALL`), `RuntimeDefault` seccomp |
| `Privileged` | Nested Docker/containers | `privileged: true`, UID 0, `Unconfined` seccomp (requires CRI `privileged_without_host_devices = true`) |

More examples: [`custom-uid.yaml`](../../examples/sandbox-classes/custom-uid.yaml), [`root.yaml`](../../examples/sandbox-classes/root.yaml), [`docker.yaml`](../../examples/sandbox-classes/docker.yaml).

### Grant `use` and Team RBAC

Creating a `Sandbox` or `SandboxPool` of class `x` in namespace `n` requires RBAC verb `use` on `sandboxclasses` (`resourceNames: [x]`) in `n`, enforced by `boxe-sandbox-class-use` ([`examples/sandbox-classes/use-grant.yaml`](../../examples/sandbox-classes/use-grant.yaml)):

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

Team members using `boxectl` also need namespace RBAC on `sandboxes.boxe.boxeai.github.io`, `pods`/`events` (`get`, `list`), `pods/exec` (`create`, `get`), `egresspolicies`/`ingresspolicies` (`get`, `list`), and optionally `sandboxpools` (see [`examples/model-agent/team.yaml`](../../examples/model-agent/team.yaml)). Never grant Teams write access to `SandboxClass`, `SandboxTemplate`, or agent-sandbox `Sandbox` objects.

## For Sandbox users

### Create and manage Sandboxes

```shell
boxectl sandbox classes -n agents
boxectl sandbox create alice-agent --class agent -n agents
boxectl sandbox create alice-opencode --class agent -n agents \
  --image ghcr.io/acme/opencode:1.4 --env MODEL=sonnet --memory 2Gi --port 8080 \
  -- serve --port 8080

boxectl sandbox shell alice-agent -n agents
boxectl sandbox exec alice-agent -n agents -- ls /
boxectl sandbox get alice-agent -n agents
boxectl sandbox list -n agents
boxectl sandbox delete alice-agent -n agents
```

Or apply YAML directly ([`examples/sandbox-classes/sandboxes.yaml`](../../examples/sandbox-classes/sandboxes.yaml)):

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: Sandbox
metadata: {name: alice-opencode, namespace: agents}
spec:
  className: agent
  image: ghcr.io/acme/opencode:1.4
  args: [serve, --port, "8080"]
  env: [{name: MODEL, value: sonnet}]
  resources: {memory: 2Gi}
  ports: [8080]
```

- `Sandbox` specs are immutable; commands, args, and env are literal (no `$(VAR)` expansion); `env` cannot override class or boxe trust variables.
- Pass scripts to `exec` as arguments rather than piping via `-i` (Kata drops output after non-TTY stdin EOF).
- `spec.ports` only declares reachable TCP ports; an [IngressPolicy](ingress.md) still decides who can reach `https://<port>-<sandbox>.<namespace>.<ingress-domain>/`.

If a Sandbox enters phase `Failed`, inspect its `Claimed` condition (`kubectl -n agents get box <name> -o jsonpath='{.status.conditions[?(@.type=="Claimed")]}'`). All failure reasons (`ClassNotFound`, `ImageNotAllowed`, `ResourcesNotAllowed`, etc.) are listed in the [Sandbox reference](../reference/sandbox.md#claimed).

### Keep warm VMs with a SandboxPool

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: SandboxPool
metadata: {name: agent-warm, namespace: agents}
spec:
  className: agent
  replicas: 3
```

Sandboxes in the same namespace whose spec is **strictly** `{className: agent}` claim a warm VM (`status.launch: Warm`); any override (image, args, env, resources, ports) starts cold. Unclaimed VMs have no identity or egress. Pools track live class changes automatically and require `use` on the class.

## Docker in the Guest

Requires a `Privileged` class, an `emptyDir` `disk` (the base image loop-mounts an ext4 image at `/var/lib/docker` because overlayfs cannot sit on virtio-fs), ~2 GiB memory, and an image based on `images/sandbox-base` ([`examples/sandbox-classes/docker.yaml`](../../examples/sandbox-classes/docker.yaml)):

```shell
boxectl sandbox create builder --class docker -n agents
boxectl sandbox exec builder -n agents -- docker run --rm alpine echo hello
```

`boxe-node` refuses to register any `Privileged` pod unless the node's CRI runtime reports `containerd.runtimes.<handler>.privileged_without_host_devices = true` (check `crictl info` on the node or grep `boxe-node` logs for `privileged_host_devices`).

## The trust bundle

Every class-made Sandbox mounts `ClusterTrustBundle` `boxe.dev:guest-trust:primary` (public roots + boxe MITM roots) read-only at `/etc/boxe/trust/ca-bundle.pem` with standard trust env vars set (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `PIP_CERT`, `AWS_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `DENO_CERT`, `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`, `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE`).

- At `Root`/`Privileged`, the base image also syncs the system trust store and binds a world-readable copy (`/run/boxe/trust` → `/dev/boxe`) into nested Docker/BuildKit containers via a runc shim (disable with `BOXE_NESTED_TRUST=off`; `docker exec` and `buildx docker-container` need manual trust flags).
- Clients that pin certificates need a `tlsPassthrough` rule (no credential injection).

## Escape hatch: hand-written templates

Platform admins can still author agent-sandbox `SandboxTemplate`, `SandboxWarmPool`, and direct `SandboxClaim` objects when a class cannot express a pod shape ([`examples/sandbox-template/`](../../examples/sandbox-template/)). Admission (`boxe-sandbox-pod`) and `boxe-node` still enforce all node confinement rules, and direct claims cannot target `boxe-*` warm pools.
