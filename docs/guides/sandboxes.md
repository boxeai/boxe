---
title: Sandboxes
weight: 1
description: Write SandboxClasses, grant their use in namespaces, create Sandboxes, and run Docker in a Guest.
---

# Sandboxes

A `Sandbox` is one microVM with one stable identity, created from a cluster-scoped `SandboxClass` written by platform admins. Full field references: [SandboxClass](../reference/sandboxclass.md) and [Sandbox](../reference/sandbox.md).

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
  labels: {boxe.dev/profile: coding}
```

boxe always enforces the node-protecting pod fields (Kata `RuntimeClass`, no default service-account token, no host namespaces/`hostPath`, exec-only probes, no pod annotations, `boxe-forwarder` sidecar, trust bundle mounted directly).

Every pod gets `boxe.dev/class: <class>` plus the class's `labels` (`boxe.dev/*`) for policy selection; `boxe.dev/sandbox: <name>` is derived from identity for single-Sandbox policies. Apply and verify acceptance:

```shell
kubectl apply -f examples/sandbox-classes/agent.yaml
kubectl get sandboxclasses.boxe.boxeai.github.io agent \
  -o jsonpath='{.status.conditions[?(@.type=="Accepted")].status} {.status.conditions[?(@.type=="Accepted")].message}{"\n"}'
```

Classes are read once per Sandbox at render time; editing or deleting a class does not alter running Sandboxes.

### Security levels

`security.level` controls privileges inside the Guest only (Cilium confinement is identical at every level):

| Level | Use for | Main container |
|---|---|---|
| `NonRoot` (default) | Standard agents and scripts | UID/GID 1000 (or class `runAsUser`/`runAsGroup`, never 0), all capabilities dropped, no privilege escalation, `RuntimeDefault` seccomp |
| `Root` | Package installs or specific capabilities | UID 0, runtime defaults + `addCapabilities` (no `CAP_` prefix, no `ALL`), `RuntimeDefault` seccomp |
| `Privileged` | Nested Docker/containers | `privileged: true`, UID 0, `Unconfined` seccomp (requires sandbox-node `privileged_without_host_devices = true`) |

More examples: [`custom-uid.yaml`](../../examples/sandbox-classes/custom-uid.yaml), [`root.yaml`](../../examples/sandbox-classes/root.yaml), [`docker.yaml`](../../examples/sandbox-classes/docker.yaml).

### Grant `use` and namespace RBAC

Creating a `Sandbox` of class `x` in namespace `n` requires RBAC verb `use` on `sandboxclasses` (`resourceNames: [x]`) in `n`, enforced by `boxe-sandbox-class-use` ([`examples/sandbox-classes/namespace-rbac.yaml`](../../examples/sandbox-classes/namespace-rbac.yaml), which also includes the `sandbox-user` Role):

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
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: agent-developers}]
```

Sandbox users using `boxectl` also need namespace RBAC on `sandboxes.boxe.boxeai.github.io`, `pods`/`events` (`get`, `list`), `pods/exec` (`create`, `get`), and `egresspolicies` (`get`, `list`) (see [`examples/model-agent/namespace.yaml`](../../examples/model-agent/namespace.yaml)). `boxe-backend-writer` blocks anyone other than `boxe-controller` and `agent-sandbox` from writing backend objects directly.

## For Sandbox users

### Create and manage Sandboxes

```shell
boxectl sandbox classes -n agents
boxectl sandbox create alice-agent --class agent -n agents
boxectl sandbox create alice-opencode --class agent -n agents \
  --image ghcr.io/acme/opencode:1.4 --env MODEL=sonnet --memory 2Gi \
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
```

- `Sandbox` specs are immutable; commands, args, and env are literal (no `$(VAR)` expansion); `env` cannot override class or boxe trust variables.
- Pass scripts to `exec` as arguments rather than piping via `-i` (Kata drops output after non-TTY stdin EOF).

If a Sandbox enters phase `Failed`, inspect its `Claimed` condition (`kubectl -n agents get box <name> -o jsonpath='{.status.conditions[?(@.type=="Claimed")]}'`). All failure reasons (`ClassNotFound`, `ImageNotAllowed`, `ResourcesNotAllowed`, etc.) are listed in the [Sandbox reference](../reference/sandbox.md#claimed).

## Docker in the Guest

Requires a `Privileged` class, an `emptyDir` `disk` (the base image loop-mounts an ext4 image at `/var/lib/docker` because overlayfs cannot sit on virtio-fs), ~2 GiB memory, and an image based on `images/sandbox-base` ([`examples/sandbox-classes/docker.yaml`](../../examples/sandbox-classes/docker.yaml)):

```shell
boxectl sandbox create builder --class docker -n agents
boxectl sandbox exec builder -n agents -- docker run --rm alpine echo hello
```

Ensure every sandbox node's containerd Kata handler sets `privileged_without_host_devices = true` (default in `kata-deploy`; verify with `crictl info` on the node) so `Privileged` Guests cannot access host devices.

## The trust bundle

Every class-made Sandbox mounts `ClusterTrustBundle` `boxe.dev:guest-trust:primary` (public roots + boxe MITM roots) read-only at `/etc/boxe/trust/ca-bundle.pem` with standard trust env vars set (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `PIP_CERT`, `AWS_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `DENO_CERT`, `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`, `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE`).

- At `Root`/`Privileged`, the base image also syncs the system trust store and binds a world-readable copy (`/run/boxe/trust` → `/dev/boxe`) into nested Docker/BuildKit containers via a runc shim (disable with `BOXE_NESTED_TRUST=off`; `docker exec` and `buildx docker-container` need manual trust flags).
- Clients that pin certificates need a `tlsPassthrough` rule (no credential injection).
