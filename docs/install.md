---
title: Install
weight: 3
description: Install boxe with Helm on a Kubernetes cluster running Cilium, Kata Containers, agent-sandbox, and cert-manager.
---

# Install

boxe installs as one Helm release (`boxe`) in namespace `boxe-system`, from `oci://ghcr.io/boxeai/boxe/charts/boxe` or `deploy/charts/boxe` in a checkout. For a local kind cluster, use the [quickstart](quickstart.md).

Releases publish the chart and `linux/amd64` + `linux/arm64` images to `ghcr.io/boxeai/boxe` (cosign-signed with SLSA provenance and SBOMs). A released chart defaults to its own version's images. Verify a release signature before installing:

```shell
cosign verify ghcr.io/boxeai/boxe/boxe:<version> \
  --certificate-identity-regexp '^https://github.com/boxeai/boxe/\.github/workflows/release\.yaml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Prerequisites

Install and manage cluster prerequisites with your normal tooling (Helm, Flux, Argo CD, Terraform, or cloud add-ons). boxe requires the following versions and settings:

### Cluster and nodes

- **Kubernetes 1.37+** with GA `ClusterTrustBundle` (including volume projection), `ValidatingAdmissionPolicy`, and `MutatingAdmissionPolicy`.
- **Helm 4, Flux, or Argo CD** configured for server-side apply.
- **Separate sandbox and platform nodes:**
  - Dedicate nodes for Sandbox microVMs with label `boxe.ai/sandbox-node=true` and taint `boxe.ai/sandbox-node=true:NoSchedule`.
  - Run boxe's gateways, controllers, Credential Providers, `agent-sandbox`, and `cert-manager` on non-sandbox nodes. Zero boxe DaemonSets run on sandbox nodes.

### Cilium (1.20+)

Cilium enforces boxe's `boxe-fence` `NetworkPolicy` at the pod boundary.

- Keep standard Kubernetes `NetworkPolicy` enforcement enabled (Cilium's default).
- Set **`socketLB.hostNamespaceOnly=true`** (required whenever Cilium's socket-level load balancing is enabled, including kube-proxy replacement). Guest sockets live in the microVM kernel where host socket-LB hooks cannot see them; without this, ClusterIP Services such as `boxe-egress:8443` fail from inside Kata VMs.

### Kata Containers

Kata provides the microVM boundary for Sandbox pods.

- Scope Kata node components to sandbox nodes (`boxe.ai/sandbox-node: "true"` nodeSelector and toleration for taint `boxe.ai/sandbox-node`) and expose at least one microVM `RuntimeClass` (for example `kata-qemu` or `kata-clh`).
- Set **`privileged_without_host_devices = true`** on containerd's Kata runtime handler before enabling `Privileged` `SandboxClass`es (the default in `kata-deploy`; verify on sandbox nodes).
- List every exposed `RuntimeClass` you want Sandboxes to use in `settings.sandboxRuntimeClasses` when installing boxe.

### agent-sandbox (core + extensions)

Pod lifecycle backend managed by `boxe-controller`.

- Install **both core and extensions** (boxe renders `SandboxTemplate`, `SandboxWarmPool`, and `SandboxClaim`).
- Keep the default controller identity `system:serviceaccount:agent-sandbox-system:agent-sandbox-controller` (enforced by boxe's admission policies).

### cert-manager (1.17+)

Issues boxe's two CA roots, renewing intermediates (`component-identity`, `egress-mitm`), and component mTLS certificates.

- Install with the **webhook enabled**.
- Keep the default controller identity `system:serviceaccount:cert-manager:cert-manager` (enforced by `boxe-ca-issuer-guard`).

For a working reference setup on kind, see [`hack/cilium-up.sh`](../hack/cilium-up.sh), [`deploy/kata/values.yaml`](../deploy/kata/values.yaml), `deploy/agent-sandbox/`, and [`hack/cert-manager-up.sh`](../hack/cert-manager-up.sh).

## Choose the install settings

Chart `settings.*` values render into ConfigMap `boxe-system/boxe-install` (read by every component and `boxectl`). Choose the trust domain before installing: it is fixed, and changing it means reinstalling. A later `helm upgrade` may change the other two ([Operations](guides/operations.md#upgrades)):

| Value | Default | Purpose |
|---|---|---|
| `settings.trustDomain` | `boxe.local` | SPIFFE trust domain for components and Sandboxes. |
| `settings.sandboxRuntimeClasses` | `[kata-qemu]` | Allowed Kata `RuntimeClass`es for Sandbox pods. |
| `settings.credentialProviders` | `k8s.boxe.ai`, `aws.boxe.ai` | Registered Credential Providers ([reference](reference/credential-providers.md#selecting-providers-credentialproviders)). |

See [Install settings](reference/install-settings.md) for all keys and flags.

## Publish the public roots

`boxe-ca-publish` merges `boxe.ai/public-roots` bundles with boxe's MITM root into `boxe.ai:guest-trust:primary`. Without public roots, no Guest trust bundle is created and Sandbox pods cannot start. Publish Mozilla's pinned roots before installing:

```shell
git clone --depth 1 --branch v<version> https://github.com/boxeai/boxe.git && cd boxe
BOXE_CONTEXT=<your context> hack/public-roots.sh
```

Restrict writes on signer `boxe.ai/public-roots` to platform admins; changes propagate to Guest trust bundles within a minute.

## Install

Create `my-values.yaml` with your settings (released charts need no `image.*` overrides):

```yaml
settings:
  sandboxRuntimeClasses: [kata-qemu]
```

Install from a release (`<version>` without `v`):

```shell
helm upgrade --install boxe oci://ghcr.io/boxeai/boxe/charts/boxe --version <version> \
  --namespace boxe-system --create-namespace --server-side=true -f my-values.yaml
```

Or from a local checkout:

```shell
helm upgrade --install boxe deploy/charts/boxe \
  --namespace boxe-system --create-namespace --server-side=true -f my-values.yaml
```

The chart installs into `boxe-system` only and deploys CRDs (`crds/`), `boxe-install`, admission policies, cert-manager `Certificate`s + `boxe-ca-publish`, the one-time token-key init Job, and all boxe workloads.

**Upgrading CRDs:** Helm does not upgrade `crds/`. For Flux, set `install.crds: CreateReplace` and `upgrade.crds: CreateReplace` (see [`examples/install/flux-helmrelease.yaml`](../examples/install/flux-helmrelease.yaml)); for Argo CD, enable `ServerSideApply=true` (see [`examples/install/argocd-application.yaml`](../examples/install/argocd-application.yaml)); with plain Helm, apply `crds/` before `helm upgrade` ([Upgrade](#upgrade)).

### Images and placement

Released charts default to `ghcr.io/boxeai/boxe/boxe:<version>`; the repo chart defaults to kind's `localhost:5001/boxe/boxe:dev` ([local registry](dev/README.md#images-and-the-local-registry)). Copy [`examples/install/values.yaml`](../examples/install/values.yaml) to configure your registry or `platform.*` placement, and preview with:

```shell
helm template boxe deploy/charts/boxe -n boxe-system -f my-values.yaml | less
```

See [`deploy/charts/boxe/values.yaml`](../deploy/charts/boxe/values.yaml) for all values.

## After the components

### Write a SandboxClass

No `SandboxClass` ships by default. Create one and grant RBAC `use` to sandbox namespaces ([Sandboxes guide](guides/sandboxes.md), [`examples/sandbox-classes/`](../examples/sandbox-classes/)).

### Configure credentials

No Kubernetes Secret is readable until a cluster admin grants namespace access in `boxe-system/boxe-credprovider-k8s-namespace-policy`. See [Credentials](guides/credentials.md) to configure grants, Sandbox Tokens, or optional AWS IAM roles (`aws.boxe.ai` calls `credproviderAws.stsEndpoint` and requires a publicly reachable HTTPS OIDC discovery/JWKS URL when calling real AWS STS).

## Verify the install

```shell
helm -n boxe-system status boxe
for d in deploy/boxe-identity deploy/boxe-controller \
         deploy/boxe-egress deploy/boxe-credprovider-k8s deploy/boxe-credprovider-aws; do
  kubectl -n boxe-system rollout status $d --timeout=300s
done
kubectl get clustertrustbundles
kubectl get nodes -l boxe.ai/sandbox-node=true -o custom-columns=NAME:.metadata.name,TAINTS:.spec.taints[*].key
```

Confirm all four `ClusterTrustBundle`s exist (`component-identity`, `egress-mitm`, `guest-trust`, `public-roots`, within 1–2 minutes) and every sandbox node keeps `boxe.ai/sandbox-node`.

Build `boxectl` (each GitHub release also carries it prebuilt for Linux and macOS, with checksums signed by `cosign`) and verify end to end starting at [quickstart step 4](quickstart.md#4-create-a-sandbox); `boxectl doctor -n <namespace>` runs the checks on this page, and a namespace's, in one command:

```shell
go build -o bin/boxectl ./cmd/boxectl && export PATH="$PWD/bin:$PATH"
```

## Upgrade

Always apply the new release's CRDs first (never downgrade CRDs), then upgrade the Helm release with the same values ([Operations](guides/operations.md#upgrades)):

```shell
helm pull oci://ghcr.io/boxeai/boxe/charts/boxe --version <version> --untar --untardir boxe-<version>
kubectl apply --server-side -f boxe-<version>/boxe/crds/
kubectl wait --for=condition=Established crd --all --timeout=60s
helm -n boxe-system upgrade boxe oci://ghcr.io/boxeai/boxe/charts/boxe --version <version> -f my-values.yaml
```

From a checkout, replace the chart path with `deploy/charts/boxe`. Restart workloads whose config or images changed.

## Uninstall

```shell
helm -n boxe-system uninstall boxe
kubectl delete -f deploy/charts/boxe/crds/   # deletes all Sandboxes, classes, and policies
kubectl delete namespace boxe-system         # deletes CAs, keys, and k8s namespace policy
```

Remove the `boxe.ai/sandbox-node` label and taint from sandbox nodes if returning them to general use.
