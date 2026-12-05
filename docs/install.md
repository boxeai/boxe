---
title: Install
weight: 3
description: Install boxe on a Kubernetes cluster that runs Kata Containers and agent-sandbox, choose its settings, set up DNS, and uninstall it.
---

# Install

boxe installs with Helm, as one release in namespace `boxe-system`, from the published chart `oci://ghcr.io/samueltorres/boxe/charts/boxe` or from `deploy/charts/boxe` in a checkout. This page is for a cluster that already runs Kata Containers, agent-sandbox and cert-manager; for a local kind cluster with all three, `make cluster-up` and `make deploy` do everything (see the [quickstart](quickstart.md)).

A release publishes the chart and its images to one OCI registry, `ghcr.io/samueltorres/boxe`: the chart as `charts/boxe:<version>`, each component as `<component>:<version>` and the Guest base image as `sandbox-base:<version>`, every image for `linux/amd64` and `linux/arm64`, signed with cosign (keyless, from the release workflow) and carrying SLSA provenance and an SBOM. A released chart's default images are its own release's, so it needs no image values. No release has been published yet: until the first one, build the images from the repository, push them to your registry, and install the chart from a checkout with your values ([below](#images-and-placement)).

Check a release's signature before installing it, for example:

```shell
cosign verify ghcr.io/samueltorres/boxe/boxe-node:<version> \
  --certificate-identity-regexp '^https://github.com/samueltorres/boxe/\.github/workflows/release\.yaml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Prerequisites

| Requirement | Why |
|---|---|
| Helm 4, or Flux or Argo CD | The install is a Helm release, applied server-side |
| Kubernetes 1.37 or later, with `certificates.k8s.io/v1` PodCertificateRequest and ClusterTrustBundle, including ClusterTrustBundle projection | Every component's identity is a PodCertificate, and trust bundles are projected ClusterTrustBundles |
| `admissionregistration.k8s.io/v1` ValidatingAdmissionPolicy and MutatingAdmissionPolicy | boxe's admission rules (the creator stamp, the Sandbox pod rules, the class `use` check, the CRD guard) run inside the API server, with no webhook |
| A Kata RuntimeClass | Every Sandbox is a Kata microVM. Locally it is `kata-qemu` |
| containerd with `privileged_without_host_devices = true` on the Kata runtime handler, if any class uses the `Privileged` level | Without it a privileged container gets the node's devices. `boxe-node` checks it and registers no privileged Sandbox where it is not set. kata-deploy sets it |
| agent-sandbox core and extensions | The backend of every Sandbox: boxe writes a SandboxTemplate, an empty SandboxWarmPool and a SandboxClaim per Sandbox |
| cert-manager 1.17 or later, with its webhook | It issues and renews boxe's five CA roots. The ingress serving root uses `nameConstraints`, on by default from 1.17. The kind cluster runs the pinned release in `deploy/cert-manager/` |
| Dedicated sandbox nodes, labelled `boxe.dev/sandbox-node=true` and joining with the taints `boxe.dev/sandbox-node=true:NoSchedule` and `boxe.dev/not-enforcing:NoSchedule` | `boxe-node` runs only there and removes `not-enforcing` once its rules are in place, so no Sandbox lands on a node before the node can confine it |
| Other nodes for the gateways and controllers | Platform components never run on sandbox nodes |
| A CNI that gives each pod a veth whose host end is in the node's root network namespace, not enslaved to a bridge and with no tc, TCX or XDP program on it | Enforcement sits on that host end. `boxe-node` quarantines (sets down) a pod veth with a master or such a program, because those act before its rules: bridge-based CNIs (Flannel's `cni0`, the `bridge` plugin), Docker's `docker0` on the node, the AWS VPC CNI's network policy agent and Cilium are not supported on sandbox nodes. kind's default CNI qualifies |

System pods that must run on sandbox nodes need a namespace `boxe-node` exempts, or their traffic is dropped like an unregistered pod's. The chart exempts `kube-system` and `local-path-storage` by default; set `node.exemptNamespaces` to add yours, such as the Kata installer's.

## Choose the install settings

The install's settings are the `settings` values of the `boxe` chart, published as one immutable ConfigMap, `boxe-system/boxe-install`. Every component reads it, and a missing key keeps the components from starting. Decide these before you install: the chart refuses an upgrade that changes one, and changing one means recreating the ConfigMap and restarting every component, and for the trust domain or ingress domain new CAs as well ([rotation](guides/operations.md#rotation)):

| Value | Default | Decide |
|---|---|---|
| `settings.trustDomain` | `boxe.local` | The SPIFFE trust domain of every component and Sandbox |
| `settings.ingressDomain` | `sandboxes.internal` | A DNS domain you control. Sandbox ports are served at `https://<port>-<sandbox>.<namespace>.<ingressDomain>/` |
| `settings.ingressAudience` | `boxe-ingress` | The audience of the Sandbox Tokens the Egress Gateway attaches for `boxe-ingress` |
| `settings.sandboxRuntimeClasses` | `[kata-qemu]` | The Kata RuntimeClasses Sandbox pods may use |

`settings.credentialProviders` selects the Credential Providers the Egress Gateway calls, as Agent Substrate's `--credential-provider`; the install selects `k8s.boxe.dev` and `aws.boxe.dev`. The Kubernetes provider's grants are its namespace policy, a ConfigMap the install does not ship: nothing is granted until you write one. See [Credential Providers](reference/credential-providers.md#selecting-providers-credentialproviders).

[Install settings](reference/install-settings.md) has the full table, the other values and component flags that matter, and the labels, annotations and taints boxe uses. Any authenticated user may read `boxe-install`; `boxectl` reads it to name SPIFFE IDs and hostnames.

The chart also writes the trust domain into the gateways' Envoy configuration, which cannot read environment variables. `boxectl test`, `explain` and `lint` decide with the default ingress domain and audience; give them `--ingress-domain` and `--ingress-audience` to decide as an install with others does.

## Install

From a release (`<version>` without the `v`, such as `1.2.3`):

```shell
helm upgrade --install boxe oci://ghcr.io/samueltorres/boxe/charts/boxe --version <version> \
  --namespace boxe-system --create-namespace --server-side=true -f my-values.yaml
```

From a checkout, with your own images ([below](#images-and-placement)):

```shell
helm upgrade --install boxe deploy/charts/boxe \
  --namespace boxe-system --create-namespace --server-side=true -f my-values.yaml
```

The chart holds:

- **The CRDs**, in its `crds/` directory: `Sandbox`, `SandboxClass`, `SandboxPool`, `EgressPolicy` and `IngressPolicy`, all in `boxe.samueltorres.github.io`. Helm installs them first and waits until they are established, so the rest of the chart can create policies.
- **Everything else**: the settings ConfigMap `boxe-install`, the two schema sentinels (`boxe-system/boxe-schema-sentinel`, an `EgressPolicy` and an `IngressPolicy`), the CRD revision guard, `boxe-podcert`, `boxe-identity`, `boxe-controller`, the two Credential Providers, `boxe-egress`, `boxe-ingress`, `boxe-node`, the admission policies, two init Jobs, and the CAs:
  - **The CAs.** A cert-manager self-signed `Issuer` (`boxe-selfsigned`) and one `Certificate` per CA root, and the CronJob `boxe-ca-rotate`, which every minute turns each root cert-manager issues into the CA pool the signers read and publishes its ClusterTrustBundle. The components start signing once their pool exists, within a minute or two of install. See [rotation](guides/operations.md#rotation) for the `ca` values.
  - **The init Jobs.** `boxe-identity-init` creates the Sandbox Token signing keys and `boxe-ingress-init` the People session key, each once, never overwriting an existing one. Each is named by a hash of its spec, so an upgrade that changes it, a new image tag for one, runs it again under a new name, harmlessly. A finished Job stays until an upgrade renames it: Helm and Flux then delete the old Job, and Argo CD only on a sync with pruning ([With Argo CD](#with-argo-cd)).

The chart installs into `boxe-system` only, and refuses any other namespace: SPIFFE IDs, Secret names and the admission policies name it. Its values are checked against a schema, so a misspelt key fails the install. Helm applies ConfigMaps before the workloads that read them. Until the `EgressPolicy` sentinel is listed intact, `boxe-egress` denies all egress; until the `IngressPolicy` sentinel is, `boxe-ingress` refuses all ingress. Never delete the sentinels.

`--server-side=true` applies with server-side apply, as `kubectl apply --server-side` does; Helm 4 keeps a release's method on later upgrades. Check what a release would change first with `helm template` (below) or `helm upgrade --dry-run=server`.

**The CRDs on upgrade.** Helm installs `crds/` on the first install only, and never upgrades or deletes them. boxe's CRDs must be upgraded with every release, before the components ([why](guides/operations.md#upgrades-and-the-crd-skew-guard)), and never to an older version:

- **Flux**: set `install.crds: CreateReplace` and `upgrade.crds: CreateReplace` on the HelmRelease ([below](#with-flux)).
- **Argo CD** applies the chart's CRDs on every sync ([below](#with-argo-cd)).
- **Helm alone**: apply them yourself before every upgrade, as in [Upgrade](#upgrade).

### With Flux

Package the chart (`helm package deploy/charts/boxe`), publish it in a Helm repository Flux can read, and install it with a HelmRelease. Flux runs Helm itself, so everything above holds, the settings guard included. Required: the release `boxe` in `boxe-system`, and `crds: CreateReplace` on install and on upgrade:

```yaml
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata: {name: boxe, namespace: flux-system}
spec:
  interval: 10m
  timeout: 10m
  releaseName: boxe
  targetNamespace: boxe-system
  storageNamespace: boxe-system
  chart:
    spec:
      chart: boxe
      version: <the chart version>
      sourceRef: {kind: HelmRepository, name: boxe}   # your repository
  install: {crds: CreateReplace}
  upgrade: {crds: CreateReplace}
  driftDetection: {mode: warn}
  values: {}                                         # your values
```

Create `boxe-system` first, or add `install.createNamespace: true`. Flux waits for the release to be ready; `timeout: 10m` leaves room for a first install, whose components wait for their CAs. Drift detection (`warn` or `enabled`) finds no drift in a boxe release. Flux keeps the release as Helm release `boxe`, so `helm -n boxe-system status boxe` shows it. To take a release from Flux back to Helm, suspend the HelmRelease (`spec.suspend: true`) before deleting it: deleting one that is not suspended uninstalls boxe.

### With Argo CD

Package and publish the chart as for Flux, and install it with an Application. Required: the release `boxe` and destination namespace `boxe-system`, the sync option `ServerSideApply=true` (the CRDs are too large for client-side apply's annotation) and server-side diff:

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: boxe
  namespace: argocd
  annotations:
    argocd.argoproj.io/compare-options: ServerSideDiff=true
spec:
  project: default
  source:
    repoURL: https://charts.example.com          # your repository
    chart: boxe
    targetRevision: <the chart version>
    helm:
      releaseName: boxe
      valuesObject: {}                            # your values
  destination:
    server: https://kubernetes.default.svc
    namespace: boxe-system
  syncPolicy:
    syncOptions: [ServerSideApply=true]
```

Create `boxe-system` first, or add the sync option `CreateNamespace=true`. After a sync the Application stays Synced and Healthy: the chart has no hooks, no generated values and no TTL'd Jobs for Argo CD to find missing or changed. An upgrade that renames the init Jobs (a new image tag does) leaves the old ones, which Argo CD lists as requiring pruning; their annotation `argocd.argoproj.io/compare-options: IgnoreExtraneous` keeps them from making the Application OutOfSync. A sync with pruning deletes them: `argocd app sync boxe --prune`, or `prune: true` under `syncPolicy.automated`.

Argo CD renders the chart with `helm template`, without the cluster, so the chart's settings guard, which looks up `boxe-install`, cannot run. Instead `boxe-install` is in sync wave `-1`, before everything else: a sync that changes a setting fails there, because the API server refuses to change an immutable ConfigMap, and applies nothing else. Change a setting as with Helm ([install settings](reference/install-settings.md)): delete `boxe-install`, sync, then restart every component.

The e2e suite `TestGitOps` installs and upgrades boxe through Flux 2.10 and Argo CD 3.6 on the kind cluster, with these settings.

### Images and placement

Every boxe image is `<image.registry>/<name>:<image.tag>`, and an empty `image.tag` means the chart's `appVersion`. A released chart's defaults are its release's images, `ghcr.io/samueltorres/boxe/<name>:<version>`; set `image.registry` only to install from a mirror holding the same tags. The chart in the repository defaults to the kind build: images `localhost:5001/boxe/<name>:dev` with `imagePullPolicy: IfNotPresent`. `localhost:5001` is the local registry of the kind test VM ([developer guide](dev/README.md#images-and-the-local-registry)); no other cluster can pull these names. To install the repository's chart on another cluster, write a values file. [`examples/install-values/values.yaml`](../examples/install-values/values.yaml) sets the images from a registry (`image.registry`, `image.tag`, `image.pullPolicy`; `Always` for a moving tag), the ingress domain and RuntimeClasses, the nodes the platform components run on (`platform.nodeSelector`, `platform.tolerations`, `platform.affinity`), the namespaces `boxe-node` exempts (`node.exemptNamespaces`), and OIDC for people. Copy it, change the marked values, and check what it renders before installing:

```shell
helm template boxe deploy/charts/boxe -n boxe-system -f my-values.yaml | less
```

[`deploy/charts/boxe/values.yaml`](../deploy/charts/boxe/values.yaml) lists every value with its default. Envoy is pinned by digest (`envoy.image`).

## After the components

### Publish the public roots

Guests trust one bundle: Mozilla's public roots plus the Egress Gateway's root. Job `boxe-egress-init` publishes the gateway's root as ClusterTrustBundle `boxe.dev:egress-mitm:primary`. Publish the public roots yourself:

```shell
BOXE_CONTEXT=<your context> hack/public-roots.sh
```

It applies ClusterTrustBundle `boxe.dev:public-roots:mozilla` from a pinned extract of Mozilla's roots. Run it again after updating the pin. Publish them before installing the chart: boxe's CA rotation job joins every `boxe.dev/public-roots` bundle with the interception roots into the Guest bundle `boxe.dev:guest-trust:primary`, and creates none without public roots, so no Sandbox starts until they are published. A change reaches the Guest bundle within a minute, and running Sandboxes' bundle files soon after (processes keep the roots they loaded), so a mistake in the public roots reaches running Sandboxes, not only new ones. Only platform admins should be able to publish to the signer `boxe.dev/public-roots`; boxe only reads it.

### Write a SandboxClass

The install ships no SandboxClass, so no Sandbox can be made until an admin writes one and grants its `use` to Team namespaces. See [Sandboxes](guides/sandboxes.md) and [`examples/sandbox-classes/`](../examples/sandbox-classes/).

### DNS for the ingress domain

Every Sandbox port is served at `https://<port>-<sandbox>.<namespace>.<ingress-domain>/`, and people log in at `https://login.<ingress-domain>/`. The `boxe-ingress` Service serves all of them on port 443 and picks the Sandbox from the TLS server name. boxe sets up no DNS for the domain. Two resolvers need it:

- **The cluster's DNS, for Guests calling other Sandboxes.** A Guest's DNS relay forwards a name in the ingress domain to the cluster resolvers only when a rule of its policy covers it. The answer only has to exist, because the connection goes to the Tunnel whatever the address; the `boxe-ingress` Service's ClusterIP is the natural answer. With CoreDNS, add a server block:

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

  Without it, a call from one Sandbox to another fails to resolve even when the policies allow it.
- **Your organisation's DNS, for people and services outside the cluster.** A wildcard record `*.<ingress-domain>` pointing at an address that reaches the `boxe-ingress` Service on port 443 as plain TCP. `boxe-ingress` terminates TLS itself, with a certificate per hostname from the ingress serving CA, so a load balancer in front must pass TLS through. The manifest's Service is `ClusterIP`; exposing it is up to you. Callers must trust the ingress serving CA (ClusterTrustBundle signer `boxe.dev/ingress-serving`).

To try it from your workstation: `kubectl -n boxe-system port-forward svc/boxe-ingress 8443:443`, then `curl --resolve <hostname>:8443:127.0.0.1 https://<hostname>:8443/`.

The whole ingress domain is one browser site. A page served by Sandbox A can make a person's browser send a request carrying their session cookie for Sandbox B to B: request forgery between Sandboxes. Registering the ingress domain as a public suffix would make each hostname its own site; boxe does not do that. Do not put Sandboxes whose creators must be protected from each other's pages under one ingress domain.

### OIDC for people

People reaching Sandbox ports through the Ingress Gateway is off by default. To turn it on, use the OIDC issuer the API server trusts, with the same username claim and prefix, so that a person's ingress identity is their Kubernetes username. Create a Secret in `boxe-system` holding the client secret, then set `ingress.oidc` in your values:

```yaml
ingress:
  oidc:
    issuer: https://idp.example.com
    clientID: boxe
    clientSecret: {name: boxe-ingress-oidc, key: client-secret}
    usernameClaim: email
    usernamePrefix: "oidc:"        # the API server's prefix; required, "" for none
    groupsClaim: groups
```

Optional: `ca` (a ConfigMap in `boxe-system` holding the issuer's CA, when not a public one), `audiences` (audiences a CLI's bearer token may carry; default the client ID), `scopes` (default `openid`, `email`, `profile`), `emailsVerified` (for an issuer that never sends `email_verified`), `sessionTTL` (default 30 minutes) and `loginHost` (default `login.<ingress-domain>`). The chart refuses an issuer without a client ID, client secret, username claim or an explicit username prefix. Register `https://<login host>/callback` as a redirect URI at the issuer. [Ingress](guides/ingress.md) shows how an `IngressPolicy` then lets people in.

### AWS

`boxe-credprovider-aws` exchanges a Sandbox Token for role credentials at `credproviderAws.stsEndpoint`, by default `https://sts.amazonaws.com`. AWS can verify Sandbox Tokens only if the token issuer's discovery document and JWKS are at a public HTTPS URL, and boxe does not publish them there. The AWS role path has been tested only against an in-cluster AWS simulator. Static AWS keys from a Secret do not depend on this. See [Credentials](guides/credentials.md).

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

- `clustertrustbundles` lists the component identity, Sandbox identity, token issuer, egress MITM, ingress serving and public roots bundles.
- Every sandbox node lists `boxe.dev/sandbox-node` and no longer `boxe.dev/not-enforcing`. A node that keeps `not-enforcing` has no enforcing rule set: read the log of the `boxe-node` pod on it. `boxe-node` cannot start without its component certificate, so a node also stays tainted while `boxe-podcert` is down.

Check that the CRD skew guard is not denying everything. All three gauges must be `0`:

```shell
kubectl -n boxe-system port-forward deploy/boxe-controller 9091:9091 &
curl -s localhost:9091/metrics | grep -E '^boxe_(egress_policy_crd_schema_outdated|egress_policy_schema_sentinel_invalid|ingress_policy_schema_sentinel_invalid) '
```

Then follow the [quickstart](quickstart.md#4-create-a-sandbox) from step 4 on your cluster, with your own RuntimeClass in the class.

## Upgrade

Apply the new release's CRDs, then upgrade the release with the same values. Never apply an older release's CRDs. Flux and Argo CD do the first step themselves when set as [above](#with-flux).

From a release, the CRDs come from the new release's chart:

```shell
helm pull oci://ghcr.io/samueltorres/boxe/charts/boxe --version <version> --untar --untardir boxe-<version>
kubectl apply --server-side -f boxe-<version>/boxe/crds/
kubectl wait --for=condition=Established crd --all --timeout=60s
helm -n boxe-system upgrade boxe oci://ghcr.io/samueltorres/boxe/charts/boxe --version <version> -f my-values.yaml
```

From a checkout:

```shell
kubectl apply --server-side -f deploy/charts/boxe/crds/
kubectl wait --for=condition=Established crd --all --timeout=60s
helm -n boxe-system upgrade boxe deploy/charts/boxe -f my-values.yaml
```

The chart refuses an upgrade whose `settings` differ from the cluster's `boxe-install`, before it applies anything. Restart the components whose images or configuration changed. [Operations](guides/operations.md#upgrades-and-the-crd-skew-guard) explains the order, the skew guard, init Jobs and rolling back.

## Uninstall

```shell
helm -n boxe-system uninstall boxe
kubectl delete -f deploy/charts/boxe/crds/   # Helm leaves the CRDs; this deletes every Sandbox, SandboxClass, SandboxPool and policy
kubectl delete namespace boxe-system         # the CA pools, cert-manager's CA Secrets and the key Secrets
```

Then, as root on each sandbox node, once its `boxe-node` pod is gone (while it runs it owns the table and refuses the delete), remove boxe's nftables rules:

```shell
nft delete table inet boxe
```

Then set up any pod veth `boxe-node` left quarantined, as in [Operations](guides/operations.md#a-quarantined-pod-interface).

Deleting `boxe-node` leaves its rules in place on purpose, so a node keeps confining its pods until you remove them. Remove the `boxe.dev/not-enforcing` and `boxe.dev/sandbox-node` taints from nodes you return to general use.

Deleting the namespace deletes every CA and key Secret, and the Kubernetes provider's namespace policy. A reinstall gets new roots, and anything that trusted the old ones stops working.
