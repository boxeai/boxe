---
title: Install
weight: 3
description: Install boxe on a Kubernetes cluster that runs Kata Containers and agent-sandbox, choose its settings, set up DNS, and uninstall it.
---

# Install

boxe installs from the plain manifests under `deploy/`, in three commands. This page is for a cluster that already runs Kata Containers and agent-sandbox; for a local kind cluster with both, `make cluster-up` and `make deploy` do everything (see the [quickstart](quickstart.md)).

There are no release images yet. Build the images from the repository and push them to your registry, then point the install at them with an overlay ([below](#images-and-placement)).

## Prerequisites

| Requirement | Why |
|---|---|
| Kubernetes 1.37 or later, with `certificates.k8s.io/v1` PodCertificateRequest and ClusterTrustBundle, including ClusterTrustBundle projection | Every component's identity is a PodCertificate, and trust bundles are projected ClusterTrustBundles |
| `admissionregistration.k8s.io/v1` ValidatingAdmissionPolicy and MutatingAdmissionPolicy | boxe's admission rules (the creator stamp, the Sandbox pod rules, the class `use` check, the CRD guard) run inside the API server, with no webhook |
| A Kata RuntimeClass | Every Sandbox is a Kata microVM. Locally it is `kata-qemu` |
| containerd with `privileged_without_host_devices = true` on the Kata runtime handler, if any class uses the `Privileged` level | Without it a privileged container gets the node's devices. `boxe-node` checks it and registers no privileged Sandbox where it is not set. kata-deploy sets it |
| agent-sandbox core and extensions | The backend of every Sandbox: boxe writes a SandboxTemplate, an empty SandboxWarmPool and a SandboxClaim per Sandbox |
| Dedicated sandbox nodes, labelled `boxe.dev/sandbox-node=true` and joining with the taints `boxe.dev/sandbox-node=true:NoSchedule` and `boxe.dev/not-enforcing:NoSchedule` | `boxe-node` runs only there and removes `not-enforcing` once its rules are in place, so no Sandbox lands on a node before the node can confine it |
| Other nodes for the gateways and controllers | Platform components never run on sandbox nodes |
| A CNI that gives each pod a veth whose host end is in the node's root network namespace | Enforcement sits on that host end. kind's default CNI qualifies |

System pods that must run on sandbox nodes need a namespace `boxe-node` exempts, or their traffic is dropped like an unregistered pod's. The manifest exempts `kube-system` and `local-path-storage` (`-exempt-namespaces` on `boxe-node`); add yours, such as the Kata installer's, in an overlay.

## Choose the install settings

The install's settings are one immutable ConfigMap, `boxe-system/boxe-install`, in [`deploy/boxe/namespace.yaml`](../deploy/boxe/namespace.yaml). Every component reads it, and a missing key keeps the components from starting. Decide these before you install, because changing one later means recreating the ConfigMap and restarting every component, and for the trust domain or ingress domain new CAs as well:

| Key | Default | Decide |
|---|---|---|
| `trustDomain` | `boxe.local` | The SPIFFE trust domain of every component and Sandbox |
| `ingressDomain` | `sandboxes.internal` | A DNS domain you control. Sandbox ports are served at `https://<port>-<sandbox>.<namespace>.<ingressDomain>/` |
| `ingressAudience` | `boxe-ingress` | The audience of the Sandbox Tokens the Egress Gateway attaches for `boxe-ingress` |
| `sandboxRuntimeClasses` | `kata-qemu` | The Kata RuntimeClasses Sandbox pods may use, comma-separated with no spaces |
| `sandboxInitImage` | `localhost:5001/boxe/sandbox-base:dev` | The image of the `trust` init container in every Sandbox pod. Any image with `sh`, `cat` and `cp` |

Credential Providers are not install settings: each is a cluster-scoped CredentialProvider object, and the install registers `k8s.boxe.dev` and `aws.boxe.dev` in [`deploy/boxe/credential-providers.yaml`](../deploy/boxe/credential-providers.yaml). See [Credential Providers](reference/credential-providers.md#credentialprovider).

[Install settings](reference/install-settings.md) has the full table, the component flags that matter, and the labels, annotations and taints boxe uses. Any authenticated user may read `boxe-install`; `boxectl` reads it to name SPIFFE IDs and hostnames.

Two settings need a matching change elsewhere:

- **Trust domain.** Envoy's configuration cannot read environment variables, so if you choose anything other than `boxe.local`, change the literal SPIFFE IDs in `deploy/boxe/boxe-egress.yaml` (one) and `deploy/boxe/boxe-ingress.yaml` (two). CredentialProviders name a service account, not a SPIFFE ID, so they need no change. `go test ./internal/installsettings/` fails until they agree. Find the Envoy ones with `grep -n 'spiffe://' deploy/boxe/boxe-egress.yaml deploy/boxe/boxe-ingress.yaml`.
- **Ingress domain.** `boxectl test` and `boxectl lint` decide with the default `sandboxes.internal`, so policies for another ingress domain cannot be tested offline.

## Install

Three steps, in this order:

```shell
# 1. The namespace and the install settings
kubectl apply -f deploy/boxe/namespace.yaml

# 2. The CRDs, server-side, then wait until they are Established
kubectl apply --server-side -f deploy/crd/
kubectl wait --for=condition=Established crd --all --timeout=60s

# 3. The schema sentinels, then every component
kubectl apply -k deploy/        # or your overlay
```

What each step installs, and why the order matters:

1. **Namespace `boxe-system` and `boxe-install`.** First, because every component reads it. While it is missing, the `boxe-sandbox-pod` admission policy refuses every pod outside `kube-system` and `boxe-system`.
2. **The CRDs**: `Sandbox`, `SandboxClass`, `EgressPolicy` and `IngressPolicy`, all in `boxe.samueltorres.github.io`. Only ever apply the CRDs of the release whose components you install, or a newer one, never an older one ([why](guides/operations.md#upgrades-and-the-crd-skew-guard)).
3. **[`deploy/kustomization.yaml`](../deploy/kustomization.yaml)**, in order: the two schema sentinels (`boxe-system/boxe-schema-sentinel`, an `EgressPolicy` and an `IngressPolicy`), the CRD revision guard, then `boxe-podcert`, `boxe-identity`, `boxe-controller`, the two Credential Providers, `boxe-egress`, `boxe-ingress`, `boxe-node`, and the admission policies. Each component's init Job creates its CA or key Secret once and never overwrites an existing one.

Until the `EgressPolicy` sentinel is listed intact, `boxe-egress` denies all egress; until the `IngressPolicy` sentinel is, `boxe-ingress` refuses all ingress. Never delete the sentinels.

### Images and placement

The manifests are the kind build: images `localhost:5001/boxe/<name>:dev` with `imagePullPolicy: IfNotPresent`, and every Deployment and Job pinned to the node `boxe-control-plane`. `localhost:5001` is the local registry of the kind test VM ([developer guide](dev/README.md#images-and-the-local-registry)); no other cluster can pull these names, and `sandboxInitImage` in the install settings names the same registry, so set it to your build too. For another cluster, use an overlay rather than editing `deploy/`. [`examples/install-overlay/kustomization.yaml`](../examples/install-overlay/kustomization.yaml) sets the images from a registry, sets `imagePullPolicy` on every container (`IfNotPresent`; `Always` for a moving tag) and moves the platform components to another node. Copy it, point its resource at your checkout's `deploy/`, and use it in step 3:

```shell
kubectl kustomize my-overlay/ | less    # check what it renders
kubectl apply -k my-overlay/
```

## After the components

### Publish the public roots

Guests trust one bundle: Mozilla's public roots plus the Egress Gateway's root. Job `boxe-egress-init` publishes the gateway's root as ClusterTrustBundle `boxe.dev:egress-mitm:primary`. Publish the public roots yourself:

```shell
BOXE_CONTEXT=<your context> hack/public-roots.sh
```

It applies ClusterTrustBundle `boxe.dev:public-roots:mozilla` from a pinned extract of Mozilla's roots. Run it again after updating the pin. Running Sandboxes keep the bundle they started with. Only platform admins should be able to publish to the signer `boxe.dev/public-roots`.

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

People reaching Sandbox ports through the Ingress Gateway is off by default. To turn it on, use the OIDC issuer the API server trusts, with the same username claim and prefix, so that a person's ingress identity is their Kubernetes username. In an overlay, add these flags to the `run` arguments of container `extproc` in `deploy/boxe/boxe-ingress.yaml`:

```
--oidc-issuer=https://idp.example.com
--oidc-client-id=boxe
--oidc-client-secret-file=/var/run/boxe-ingress/oidc/client-secret
--oidc-username-claim=email
--oidc-username-prefix=oidc:          # the API server's prefix; required, "" for none
--oidc-groups-claim=groups
```

Optional: `--oidc-ca=<file>` (the issuer's CA, when not a public one), `--oidc-audiences=<a,b>` (audiences a CLI's bearer token may carry; default the client ID), `--oidc-emails-verified` (for an issuer that never sends `email_verified`) and `--session-ttl` (default 30 minutes). Mount the client secret at the path you name, and register `https://login.<ingress-domain>/callback` as a redirect URI at the issuer. [Ingress](guides/ingress.md) shows how an `IngressPolicy` then lets people in.

### AWS

`boxe-credprovider-aws` exchanges a Sandbox Token for role credentials at `--sts-endpoint=https://sts.amazonaws.com`. AWS can verify Sandbox Tokens only if the token issuer's discovery document and JWKS are at a public HTTPS URL, and boxe does not publish them there. The AWS role path has been tested only against an in-cluster AWS simulator. Static AWS keys from a Secret do not depend on this. See [Credentials](guides/credentials.md).

## Verify the install

```shell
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

Apply the same three steps from the new release, CRDs before components, and never apply an older CRD. Restart the components whose images or configuration changed. [Operations](guides/operations.md#upgrades-and-the-crd-skew-guard) explains the order, the skew guard, init Jobs and rolling back.

## Uninstall

```shell
kubectl delete -k deploy/                 # or your overlay
kubectl delete -f deploy/crd/             # deletes every Sandbox, SandboxClass, policy, CredentialProvider and CredentialGrant
kubectl delete -f deploy/boxe/namespace.yaml
```

Then, as root on each sandbox node, remove boxe's nftables rules:

```shell
nft delete table inet boxe
```

Deleting `boxe-node` leaves its rules in place on purpose, so a node keeps confining its pods until you remove them. Remove the `boxe.dev/not-enforcing` and `boxe.dev/sandbox-node` taints from nodes you return to general use.

Deleting the namespace deletes every CA and key Secret. CredentialGrants and CredentialProviders are cluster-scoped: deleting the CRDs deletes them, deleting the namespace does not. A reinstall gets new roots, and anything that trusted the old ones stops working.
