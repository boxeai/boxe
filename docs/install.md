---
title: Install
weight: 3
description: Install boxe with Helm on a Kubernetes cluster with Firecracker sandbox nodes and cert-manager.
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

Install and manage cluster prerequisites with your normal tooling (Helm, Terraform, or cloud add-ons). boxe requires the following versions and settings:

### Cluster and nodes

- **Kubernetes 1.37+** with GA `ClusterTrustBundle` (including volume projection), `ValidatingAdmissionPolicy`, and `MutatingAdmissionPolicy`.
- **Helm 4** configured for server-side apply.
- **Separate sandbox and platform nodes:**
  - Dedicate `x86_64` Linux nodes for Sandbox microVMs with label `boxe.ai/sandbox-node=true` and taint `boxe.ai/sandbox-node=true:NoSchedule`.
  - Run boxe's gateways, controllers, Credential Providers, and `cert-manager` on non-sandbox nodes. `boxe-runner` is the only boxe DaemonSet on sandbox nodes.

### Firecracker sandbox nodes

`boxe-runner` launches jailed Firecracker microVMs in host systemd transient services on every node labelled `boxe.ai/sandbox-node=true`. Each sandbox node requires:

- **`/dev/kvm`** accessible on `x86_64` Linux with host **cgroup v2** (`MemoryMax` enforces each VM's memory limit).
- **XFS with `reflink=1`** mounted at `/var/lib/boxe` (used for instant CoW rootfs clones and snapshots via `FICLONE`).
- **Firecracker + jailer binaries** installed on the host (`/usr/local/bin/firecracker`, `/usr/local/bin/jailer`) and **Guest kernel + base rootfs** staged under `/var/lib/boxe/artifacts/` (see [`hack/fc-dev/stage-guest-artifacts.sh`](../hack/fc-dev/stage-guest-artifacts.sh)).
- **systemd** with D-Bus accessible at `/run/dbus/system_bus_socket` so Firecracker microVMs survive `boxe-runner` DaemonSet rollouts.

### CNI with NetworkPolicy

Any CNI that enforces standard Kubernetes `NetworkPolicy` (such as Cilium or Calico) to enforce deny-all NetworkPolicies on Anchor Pods and restrict `boxe-system` traffic. Guest microVM egress is fenced at the host by `boxe-runner`'s per-VM `netns` + `nftables` rules.

### cert-manager (1.17+)

Issues boxe's two CA roots, renewing intermediates (`component-identity`, `egress-mitm`), and component mTLS certificates.

- Install with the **webhook enabled**.
- Keep the default controller identity `system:serviceaccount:cert-manager:cert-manager` (enforced by `boxe-ca-issuer-guard`).

For a working reference two-node `kubeadm` cluster setup, see [`hack/fc-dev/proxmox-up.sh`](../hack/fc-dev/proxmox-up.sh), [`hack/fc-dev/cluster-up.sh`](../hack/fc-dev/cluster-up.sh), and [`hack/cert-manager-up.sh`](../hack/cert-manager-up.sh).

## Choose the install settings

Chart `settings.*` values render into ConfigMap `boxe-system/boxe-install` (read by every component and `boxectl`). Choose the trust domain before installing: it is fixed, and changing it means reinstalling. A later `helm upgrade` may change the other two ([Operations](guides/operations.md#upgrades)):

| Value | Default | Purpose |
|---|---|---|
| `settings.trustDomain` | `boxe.local` | SPIFFE trust domain for components and Sandboxes. |
| `settings.credentialProviders` | `[k8s.boxe.ai]` | Registered Credential Providers; add `aws.boxe.ai` (or set `addons.identity.enabled=true` for `sandboxJwt` alone) to deploy optional identity/STS add-ons ([reference](reference/credential-providers.md#selecting-providers-credentialproviders)). |

See [Install settings](reference/install-settings.md) for all keys and flags.

## Publish the public roots

`boxe-ca-publish` merges `boxe.ai/public-roots` bundles with boxe's MITM root into `boxe.ai:guest-trust:primary`. Without public roots, no Guest trust bundle is created and Sandbox pods cannot start. Publish Mozilla's pinned roots before installing:

```shell
git clone --depth 1 --branch v<version> https://github.com/boxeai/boxe.git && cd boxe
BOXE_CONTEXT=<your context> hack/public-roots.sh
```

Restrict writes on signer `boxe.ai/public-roots` to platform admins; `boxe-ca-publish` watches for changes and updates Guest trust bundles automatically.

## Install

Create `my-values.yaml` with your settings (released charts need no `image.*` overrides):

```yaml
settings:
  trustDomain: boxe.local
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

The chart installs into `boxe-system` only and deploys CRDs (`crds/`), `boxe-install`, admission policies, cert-manager `Certificate`s + `boxe-ca-publish`, the `boxe-runner` DaemonSet on sandbox nodes, and the core boxe workloads (`boxe-controller`, `boxe-egress`, `boxe-credprovider-k8s`), plus the one-time token-key init Job, `boxe-identity`, and `boxe-credprovider-aws` when those add-ons are enabled.

**Upgrading CRDs:** Helm does not upgrade `crds/`, so apply `crds/` before `helm upgrade` ([Upgrade](#upgrade)).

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
for d in deploy/boxe-controller deploy/boxe-egress deploy/boxe-credprovider-k8s daemonset/boxe-runner; do
  kubectl -n boxe-system rollout status $d --timeout=300s
done
# If addons.identity.enabled=true or aws.boxe.ai is enabled, also check deploy/boxe-identity (and deploy/boxe-credprovider-aws).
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
