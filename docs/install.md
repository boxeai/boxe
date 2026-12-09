---
title: Install
weight: 3
description: Install boxe with Helm on a Kubernetes cluster running Cilium, Kata Containers, agent-sandbox, and cert-manager.
---

# Install

boxe installs as one Helm release (`boxe`) in namespace `boxe-system`, from `oci://ghcr.io/boxeai/boxe/charts/boxe` or `deploy/charts/boxe` in a checkout. For a local kind cluster, use the [quickstart](quickstart.md).

Releases publish the chart and `linux/amd64` + `linux/arm64` images to `ghcr.io/boxeai/boxe` (cosign-signed with SLSA provenance and SBOMs). A released chart defaults to its own version's images. Verify a release signature before installing:

```shell
cosign verify ghcr.io/boxeai/boxe/boxe-node:<version> \
  --certificate-identity-regexp '^https://github.com/boxeai/boxe/\.github/workflows/release\.yaml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Prerequisites

| Requirement | Notes |
|---|---|
| Helm 4, Flux, or Argo CD | Installed with server-side apply. |
| Kubernetes 1.37+ | Requires GA `PodCertificateRequest`, `ClusterTrustBundle` (with projection), `ValidatingAdmissionPolicy`, and `MutatingAdmissionPolicy`. |
| Cilium 1.20+ | Enforces `boxe-fence`. Needs `socketLB.hostNamespaceOnly=true` (required for ClusterIP Services from Kata VMs) and `endpointRoutes.enabled=true` (needed while `boxe-node` runs beside the fence). |
| Kata Containers | MicroVM `RuntimeClass` (e.g. `kata-qemu`). Set `privileged_without_host_devices = true` on the containerd handler for `Privileged` classes (set by `kata-deploy`). |
| agent-sandbox (core + extensions) | Pod lifecycle backend. |
| cert-manager 1.17+ (with webhook) | Issues boxe's five CA roots (1.17+ enables `nameConstraints` by default). |
| Separate sandbox and platform nodes | Sandbox nodes: label `boxe.dev/sandbox-node=true` and taints `boxe.dev/sandbox-node=true:NoSchedule` + `boxe.dev/not-enforcing:NoSchedule`. Gateways/controllers run on non-sandbox nodes. |
| Node networking details | Exempt any system namespaces running on sandbox nodes via `node.exemptNamespaces` (default: `kube-system`, `local-path-storage`). Keep IPVS NodePorts outside `boxe-node`'s `-port-range` (`20000-29999`) and `net.mpls.conf.<veth>.input = 0`. |

### Install the prerequisites

On a fresh cluster without Cilium, Kata, agent-sandbox, or cert-manager, install the tested versions:

```shell
helm repo add cilium https://helm.cilium.io
helm repo update cilium
helm upgrade --install cilium cilium/cilium --version 1.20.5 \
  --namespace kube-system --wait --timeout 10m \
  --set kubeProxyReplacement=true \
  --set k8sServiceHost=boxe-control-plane --set k8sServicePort=6443 \
  --set ipam.mode=kubernetes --set operator.replicas=1 \
  --set bpf.masquerade=true --set socketLB.hostNamespaceOnly=true \
  --set endpointRoutes.enabled=true \
  --set hubble.relay.enabled=false --set hubble.ui.enabled=false
kubectl -n kube-system rollout status ds/cilium --timeout=5m
cat > kata-values.yaml <<'EOF'
deploymentMode: daemonset
nodeSelector: {boxe.dev/sandbox-node: "true"}
tolerations:
- {key: boxe.dev/sandbox-node, operator: Exists}
- {key: boxe.dev/not-enforcing, operator: Exists}
shims:
  disableAll: true
  qemu: {enabled: true}
defaultShim: {amd64: qemu, arm64: qemu}
EOF
helm upgrade --install kata-deploy oci://ghcr.io/kata-containers/kata-deploy-charts/kata-deploy --version 4.4.0 \
  --namespace kube-system -f kata-values.yaml --wait --timeout 15m
kubectl -n kube-system rollout status ds/kata-deploy --timeout=15m
kubectl apply --server-side -f https://github.com/kubernetes-sigs/agent-sandbox/releases/download/v1.0.12/sandbox-with-extensions.yaml
kubectl apply --server-side -f https://github.com/cert-manager/cert-manager/releases/download/v1.20.2/cert-manager.yaml
kubectl -n agent-sandbox-system rollout status deploy --timeout=180s
kubectl -n cert-manager rollout status deploy --timeout=180s
kubectl get runtimeclass kata-qemu
```

Pinned copies live under `deploy/agent-sandbox/`, `deploy/cert-manager/`, and [`deploy/kata/values.yaml`](../deploy/kata/values.yaml).

## Choose the install settings

Chart `settings.*` values render into immutable ConfigMap `boxe-system/boxe-install` (read by every component and `boxectl`). Choose these before installing — changing them later requires deleting the ConfigMap, upgrading, and restarting components ([Operations](guides/operations.md#upgrades-and-the-crd-skew-guard)):

| Value | Default | Purpose |
|---|---|---|
| `settings.trustDomain` | `boxe.local` | SPIFFE trust domain for components and Sandboxes. |
| `settings.ingressDomain` | `sandboxes.internal` | DNS domain for `<port>-<sandbox>.<namespace>.<ingressDomain>`. |
| `settings.ingressAudience` | `boxe-ingress` | Sandbox Token audience accepted by `boxe-ingress`. |
| `settings.sandboxRuntimeClasses` | `[kata-qemu]` | Allowed Kata `RuntimeClass`es for Sandbox pods. |
| `settings.credentialProviders` | `k8s.boxe.dev`, `aws.boxe.dev` | Registered Credential Providers ([reference](reference/credential-providers.md#selecting-providers-credentialproviders)). |

See [Install settings](reference/install-settings.md) for all keys and flags. Pass `--ingress-domain` and `--ingress-audience` to offline `boxectl` commands when using non-default values.

## Publish the public roots

`boxe-ca-rotate` merges `boxe.dev/public-roots` bundles with boxe's MITM CA into `boxe.dev:guest-trust:primary`. Without public roots, no Guest trust bundle is created and Sandbox pods cannot start. Publish Mozilla's pinned roots before installing:

```shell
git clone --depth 1 --branch v<version> https://github.com/boxeai/boxe.git && cd boxe
BOXE_CONTEXT=<your context> hack/public-roots.sh
```

Restrict writes on signer `boxe.dev/public-roots` to platform admins; changes propagate to Guest trust bundles within a minute.

## Install

Create `my-values.yaml` with your settings (released charts need no `image.*` overrides):

```yaml
settings:
  ingressDomain: sandboxes.example.com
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

The chart installs into `boxe-system` only and deploys CRDs (`crds/`), `boxe-install`, schema sentinels (never delete them), admission policies, cert-manager `Certificate`s + `boxe-ca-rotate`, one-time key init Jobs, and all boxe workloads.

**Upgrading CRDs:** Helm does not upgrade `crds/`. For Flux, set `install.crds: CreateReplace` and `upgrade.crds: CreateReplace`; for Argo CD, enable `ServerSideApply=true`; with plain Helm, apply `crds/` before `helm upgrade` ([Upgrade](#upgrade)).

### Images and placement

Released charts default to `ghcr.io/boxeai/boxe/<name>:<version>`; the repo chart defaults to kind's `localhost:5001/boxe/<name>:dev` ([local registry](dev/README.md#images-and-the-local-registry)). Copy [`examples/install-values/values.yaml`](../examples/install-values/values.yaml) to configure your registry, `platform.*` placement, `node.exemptNamespaces`, or OIDC, and preview with:

```shell
helm template boxe deploy/charts/boxe -n boxe-system -f my-values.yaml | less
```

See [`deploy/charts/boxe/values.yaml`](../deploy/charts/boxe/values.yaml) for all values.

## After the components

### Write a SandboxClass

No `SandboxClass` ships by default. Create one and grant RBAC `use` to Team namespaces ([Sandboxes guide](guides/sandboxes.md), [`examples/sandbox-classes/`](../examples/sandbox-classes/)).

### DNS for the ingress domain

`boxe-ingress` serves `<port>-<sandbox>.<namespace>.<ingress-domain>` and `login.<ingress-domain>` on port 443. Configure two resolvers:

- **In-cluster DNS (for Sandbox-to-Sandbox calls):** Return the `boxe-ingress` ClusterIP for `*.<ingress-domain>` (CoreDNS example):

  ```
  sandboxes.internal:53 {
      errors
      template IN A {
          answer "{{ .Name }} 30 IN A <ClusterIP of boxe-system/boxe-ingress>"
      }
      template IN AAAA {
          rcode NOERROR
      }
  }
  ```

- **External DNS (for People and outside Services):** Point wildcard `*.<ingress-domain>` at a TCP-passthrough load balancer forwarding port 443 to `boxe-ingress`. Callers must trust `boxe.dev/ingress-serving`. For quick local tests: `kubectl -n boxe-system port-forward svc/boxe-ingress 8443:443`.

Note: All Sandboxes share one browser site under `<ingress-domain>` (see [residual risks](security.md#residual-risks)).

### OIDC for people

People ingress is off by default. Create a Secret in `boxe-system` for the OIDC client secret, register `https://<loginHost>/callback` at the same OIDC issuer your API server trusts (matching `usernameClaim` and `usernamePrefix`), and set `ingress.oidc`:

```yaml
ingress:
  oidc:
    issuer: https://idp.example.com
    clientID: boxe
    clientSecret: {name: boxe-ingress-oidc, key: client-secret}
    usernameClaim: email
    usernamePrefix: "oidc:"        # required; "" for none
    groupsClaim: groups
```

Optional keys: `ca`, `audiences`, `scopes`, `emailsVerified`, `sessionTTL` (default `30m`), and `loginHost` (default `login.<ingressDomain>`).

### AWS

`boxe-credprovider-aws` calls `credproviderAws.stsEndpoint` (default `https://sts.amazonaws.com`). Real AWS STS requires the token issuer's OIDC discovery/JWKS URL to be publicly reachable over HTTPS (untested against real AWS; static keys in Kubernetes Secrets do not require this). See [Credentials](guides/credentials.md).

## Verify the install

```shell
helm -n boxe-system status boxe
for d in ds/boxe-node deploy/boxe-podcert deploy/boxe-identity deploy/boxe-controller \
         deploy/boxe-egress deploy/boxe-ingress deploy/boxe-credprovider-k8s deploy/boxe-credprovider-aws; do
  kubectl -n boxe-system rollout status $d --timeout=300s
done
kubectl get clustertrustbundles
kubectl get nodes -l boxe.dev/sandbox-node=true -o custom-columns=NAME:.metadata.name,TAINTS:.spec.taints[*].key
```

Confirm all seven `ClusterTrustBundle`s exist (within 1–2 minutes) and every sandbox node keeps `boxe.dev/sandbox-node` without `boxe.dev/not-enforcing`. Then verify the CRD skew-guard gauges are all `0`:

```shell
kubectl -n boxe-system port-forward deploy/boxe-controller 9091:9091 >/dev/null & sleep 3
curl -s localhost:9091/metrics | grep -E '^boxe_(egress_policy_crd_schema_outdated|egress_policy_schema_sentinel_invalid|ingress_policy_schema_sentinel_invalid) '
kill $!
```

```text
boxe_egress_policy_crd_schema_outdated 0
boxe_egress_policy_schema_sentinel_invalid 0
boxe_ingress_policy_schema_sentinel_invalid 0
```

Build `boxectl` and verify end to end starting at [quickstart step 4](quickstart.md#4-create-a-sandbox):

```shell
go build -o bin/boxectl ./cmd/boxectl && export PATH="$PWD/bin:$PATH"
```

## Upgrade

Always apply the new release's CRDs first (never downgrade CRDs), then upgrade the Helm release with the same values ([Operations](guides/operations.md#upgrades-and-the-crd-skew-guard)):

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
kubectl delete -f deploy/charts/boxe/crds/   # deletes all Sandboxes, classes, pools, and policies
kubectl delete namespace boxe-system         # deletes CAs, keys, and k8s namespace policy
```

After `boxe-node` exits on each sandbox node, remove its nftables table as root, clear any quarantined veths ([Operations](guides/operations.md#a-quarantined-pod-interface)), and remove the `boxe.dev/sandbox-node` and `boxe.dev/not-enforcing` taints if returning nodes to general use:

```shell
nft delete table inet boxe
```

Non-system pods left running on a sandbox node retain `boxe-node`'s TCX egress program and must be recreated to restore inbound traffic.
