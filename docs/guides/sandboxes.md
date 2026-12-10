---
title: Sandboxes
weight: 1
description: Write SandboxClasses, grant their use in namespaces, create Sandboxes, and run Docker in a Guest.
---

# Sandboxes

A `Sandbox` is one Firecracker microVM with one stable identity, created from a cluster-scoped `SandboxClass` written by platform admins. Full field references: [SandboxClass](../reference/sandboxclass.md), [Sandbox](../reference/sandbox.md), and [SandboxSnapshot](../reference/sandboxsnapshot.md).

## For platform admins

### Write a SandboxClass

A `SandboxClass` exposes typed fields only (never a pod template), and leaving any field out allows less. Example ([`examples/sandbox-classes/agent.yaml`](../../examples/sandbox-classes/agent.yaml)):

```yaml
apiVersion: boxe.ai/v1alpha1
kind: SandboxClass
metadata: {name: agent}               # adds label boxe.ai/class: agent
spec:
  image:
    default: localhost:5001/boxe/sandbox-base:dev
    allowed: ["*"]                    # omit to allow default only; or exact repos / prefixes ending in /
  resources:
    default: {cpu: "1", memory: 1Gi}  # requests == limits
    max: {cpu: "4", memory: 8Gi}      # omit to cap at default
  env: [{name: BOXE_DOCKER, value: "off"}]
  labels: {boxe.ai/profile: coding}
```

boxe always enforces the node-protecting Anchor Pod fields via `boxe-sandbox-pod` admission (`runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `automountServiceAccountToken: false`, zero projected tokens, no host namespaces/`hostPath`, exec-only probes). The actual workload runs inside a jailed Firecracker microVM launched by `boxe-runner`.

Every pod gets `boxe.ai/class: <class>` plus the class's `labels` (`boxe.ai/*`) for policy selection; `boxe.ai/sandbox: <name>` is derived from identity for single-Sandbox policies. Apply and verify acceptance:

```shell
kubectl apply -f examples/sandbox-classes/agent.yaml
kubectl get sandboxclasses.boxe.ai agent \
  -o jsonpath='{.status.conditions[?(@.type=="Accepted")].status} {.status.conditions[?(@.type=="Accepted")].message}{"\n"}'
```

Classes are read once per Sandbox at render time; editing or deleting a class does not alter running Sandboxes.

### Security levels

`security.level` controls `runc` workload privileges inside the Firecracker Guest only (the host `netns`/`nftables` fence and unprivileged Anchor Pod are identical at every level):

| Level | Use for | Guest `runc` container |
|---|---|---|
| `NonRoot` (default) | Standard agents and scripts | UID/GID 1000 (or class `runAsUser`/`runAsGroup`, never 0), all capabilities dropped, no privilege escalation |
| `Root` | Package installs or specific capabilities | UID 0, default root capabilities + `addCapabilities` (no `CAP_` prefix, no `ALL`) |
| `Privileged` | Nested Docker and `kind` | Full capabilities inside the Firecracker microVM (no host devices exposed) |

More examples: [`custom-uid.yaml`](../../examples/sandbox-classes/custom-uid.yaml), [`root.yaml`](../../examples/sandbox-classes/root.yaml), [`docker.yaml`](../../examples/sandbox-classes/docker.yaml).

### Grant `use` and namespace RBAC

Creating a `Sandbox` of class `x` in namespace `n` requires RBAC verb `use` on `sandboxclasses` (`resourceNames: [x]`) in `n`, enforced by `boxe-sandbox-class-use` ([`examples/sandbox-classes/namespace-rbac.yaml`](../../examples/sandbox-classes/namespace-rbac.yaml), which also includes the `sandbox-user` Role):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: sandbox-classes, namespace: agents}
rules:
- apiGroups: [boxe.ai]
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

Sandbox users using `boxectl` also need namespace RBAC on `sandboxes.boxe.ai`, `pods`/`events` (`get`, `list`), `pods/exec` (`create`, `get`), and `egresspolicies` (`get`, `list`) (see [`examples/model-agent/namespace.yaml`](../../examples/model-agent/namespace.yaml)). `boxe-sandbox-owner` and `boxe-class-label` block anyone other than `boxe-controller` from creating Sandbox-owned Pods or setting class labels directly.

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
boxectl sandbox snapshot alice-snap --from alice-agent -n agents
boxectl sandbox create alice-fork --class agent --from-snapshot alice-snap -n agents
boxectl sandbox pause alice-agent -n agents
boxectl sandbox resume alice-agent -n agents
boxectl sandbox get alice-agent -n agents
boxectl sandbox list -n agents
boxectl sandbox delete alice-agent -n agents
```

Or apply YAML directly ([`examples/sandbox-classes/sandboxes.yaml`](../../examples/sandbox-classes/sandboxes.yaml)):

```yaml
apiVersion: boxe.ai/v1alpha1
kind: Sandbox
metadata: {name: alice-opencode, namespace: agents}
spec:
  className: agent
  image: ghcr.io/acme/opencode:1.4
  args: [serve, --port, "8080"]
  env: [{name: MODEL, value: sonnet}]
  resources: {memory: 2Gi}
```

- Only `spec.paused` is mutable on a `Sandbox`; commands, args, and env are literal (no `$(VAR)` expansion); `env` cannot override class or boxe trust variables.
- Snapshots (`SandboxSnapshot`) are node-local and invalidated if the `SandboxClass` is edited (`ClassChanged`).

If a Sandbox enters phase `Failed`, inspect its `PodCreated` condition (`kubectl -n agents get box <name> -o jsonpath='{.status.conditions[?(@.type=="PodCreated")]}'`). All failure reasons (`ClassNotFound`, `ImageNotAllowed`, `ResourcesNotAllowed`, `ClassChanged`, etc.) are listed in the [Sandbox reference](../reference/sandbox.md#podcreated).

## Docker and `kind` in the Guest

Requires a `Privileged` class, an ext4 `disk` (e.g. `20Gi`), ~2–8 GiB memory, and an image containing `dockerd` (and `kind` if needed):

```shell
boxectl sandbox create builder --class docker -n agents
boxectl sandbox exec builder -n agents -- docker run --rm alpine echo hello
```

Because Firecracker runs each Guest with its own Linux 6.1 kernel and ext4 block drives, `dockerd` and `kind` run natively without host devices or virtio-fs workarounds, and survive `SandboxSnapshot` restore and N-way fork.

## The trust bundle

Every class-made Sandbox mounts `ClusterTrustBundle` `boxe.ai:guest-trust:primary` (public roots + boxe MITM roots) read-only at `/etc/boxe/trust/ca-bundle.pem` with standard trust env vars set (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `PIP_CERT`, `AWS_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `DENO_CERT`, `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`, `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE`).

- At `Root`/`Privileged`, the base image also syncs the system trust store and binds a world-readable copy (`/run/boxe/trust` → `/dev/boxe`) into nested Docker/BuildKit containers via a runc shim (disable with `BOXE_NESTED_TRUST=off`; `docker exec` and `buildx docker-container` need manual trust flags).
- Clients that pin certificates need a `tlsPassthrough` rule (no credential injection).
