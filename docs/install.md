# Installing boxe

This is the one install path: plain manifests under `deploy/`, applied in three steps, the last one through a kustomization. It is for a cluster that already runs Kata Containers and agent-sandbox. The local kind cluster gets both from `make cluster-up` (`hack/kind-up.sh`, `hack/kata-up.sh`, `hack/agent-sandbox-up.sh`). After installing, [the getting-started guide](getting-started.md) takes you to a harness calling a model API. [The operator guide](operator-guide.md) covers keys, monitoring and upgrades.

Status: boxe is under implementation. This path is exercised on kind (`make deploy`, `make gate`). No release images exist yet, so you build the images yourself (`make images` loads them into kind).

## Why manifests and a kustomization, not a chart

- **`deploy/boxe` stays the one source.** The repository's tests read those files: `internal/installsettings` holds every component to the install settings, `internal/credprovider` holds the RBAC, `api/v1alpha1` holds the sentinels to the Go types. A chart would be a second copy of every object, and nothing would test the copy.
- **Install order has to be explicit anyway.** The settings ConfigMap must exist before anything reads it, and the schema sentinels are custom resources that can be created only once their CRDs are Established. Helm installs a chart's `crds/` directory before its templates, but never upgrades it, and CRD upgrades are exactly the step boxe needs done deliberately ([upgrades](operator-guide.md#upgrades)). Three explicit commands state the order instead of hiding it.
- **Local changes are overlays.** Registry, pull policy and node placement differ per cluster. `kubectl apply -k` takes an overlay of your own on top of `deploy/` without forking it.

## What the cluster needs first

| Requirement | Why | On kind |
|---|---|---|
| Kubernetes 1.37 with `certificates.k8s.io/v1` PodCertificateRequest and ClusterTrustBundle (and its projection) | Every component's identity is a PodCertificate; trust bundles are projected ClusterTrustBundles (architecture section 3) | Feature gates and `certificates.k8s.io/v1beta1` are on in `deploy/kind/cluster.yaml` |
| `admissionregistration.k8s.io/v1` MutatingAdmissionPolicy and ValidatingAdmissionPolicy | The creator stamp, boxe-node's limits and the CRD revision guard are admission policies in the API server (`deploy/boxe/boxe-creator.yaml`, `deploy/boxe/boxe-node.yaml`, `deploy/boxe/boxe-crd-guard.yaml`) | GA in 1.37 |
| A Kata RuntimeClass | Sandboxes are microVMs. The examples use `kata-qemu` (docs/findings/P0.2.md) | `hack/kata-up.sh` (kata-deploy 4.4.0, `deploy/kata/values.yaml`) |
| For SandboxClasses at level `Privileged`: containerd, with `privileged_without_host_devices = true` on the Kata runtime handler | A privileged container under Kata sees only the Guest's devices only while that is set; boxe-node registers no privileged Sandbox pod on a node whose CRI runtime does not report it ([operator guide](operator-guide.md#the-privileged-level-and-privileged_without_host_devices)) | kata-deploy sets it (docs/findings/P0.2.md) |
| agent-sandbox core and extensions | The backend of every Sandbox: boxe-controller renders a SandboxTemplate and an empty SandboxWarmPool per Sandbox and creates a SandboxClaim, which agent-sandbox turns into a pod | `hack/agent-sandbox-up.sh` applies `deploy/agent-sandbox/sandbox-with-extensions.yaml` (controller v1.0.12) |
| Dedicated sandbox nodes, labelled `boxe.dev/sandbox-node=true`, joining with the taints `boxe.dev/sandbox-node=true:NoSchedule` and `boxe.dev/not-enforcing:NoSchedule` | boxe-node runs only there and removes `not-enforcing` once its rule set is enforcing, so no Sandbox lands on a node before its standing drop exists (architecture section 4) | `deploy/kind/cluster.yaml` (JoinConfiguration) and `hack/kind-up.sh` |
| A node for the gateways and controllers, separate from sandbox nodes | The manifests pin every Deployment and Job to `kubernetes.io/hostname: boxe-control-plane` | The kind control-plane node; elsewhere change it with an overlay ([below](#images-and-placement)) |
| A CNI that gives each pod a veth whose host end is in the node's root network namespace | Enforcement is on that host end (ADR 0001) | kind's default CNI |
| The boxe images, in a registry your nodes pull from | The manifests name the kind test VM's registry; an overlay names yours ([below](#images-and-placement)) | `make images` builds them and pushes them as `localhost:5001/boxe/<name>:dev` to the test VM's local registry (`hack/registry-up.sh`, run by `hack/kind-up.sh`); the Guest base image is `make sandbox-base-image` |

System pods that run on sandbox nodes must be in a namespace boxe-node exempts. The manifest passes `-exempt-namespaces=kube-system,local-path-storage`; add yours (for example the Kata installer's) in an overlay, or their traffic is dropped like an unregistered pod's.

## 1. The namespace and the install settings

The install's settings are six values in one immutable ConfigMap, `boxe-system/boxe-install`, in [`deploy/boxe/namespace.yaml`](../deploy/boxe/namespace.yaml):

```yaml
data:
  trustDomain: boxe.local              # SPIFFE trust domain of every component and Sandbox
  ingressDomain: sandboxes.internal    # Sandboxes are https://<port>-<sandbox>.<namespace>.<ingressDomain>/
  ingressAudience: boxe-ingress        # audience of the Sandbox Tokens boxe-egress attaches for boxe-ingress
  sandboxRuntimeClasses: kata-qemu     # the RuntimeClasses a Sandbox pod may run under, comma-separated
  sandboxInitImage: localhost:5001/boxe/sandbox-base:dev  # the trust init container of every Sandbox pod boxe-controller renders
  credentialProviders: |               # the Credential Provider registry (D90): URI host -> address, SPIFFE ID, RPCs
    - {name: k8s.boxe.dev, address: boxe-credprovider-k8s.boxe-system.svc:9443,
       spiffeId: spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-k8s, rpcs: [FetchSecret, FetchAWSCredentials]}
    - {name: aws.boxe.dev, address: boxe-credprovider-aws.boxe-system.svc:9443,
       spiffeId: spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-aws, rpcs: [FetchAWSCredentials]}
```

`credentialProviders` lists the providers a credential URI (`boxe-secret://<provider>/<path>`) may name; boxe-egress pins each to its SPIFFE ID, which must be in this trust domain and in `boxe-system`, so change it with `trustDomain` ([registering a provider](operator-guide.md#registering-a-third-party-credential-provider)). The bundled Kubernetes provider grants nothing until an admin fills its grant table ([granting a namespace](operator-guide.md#granting-a-namespace)).

These are the values to choose before installing. Every component reads them as required environment variables (a missing key keeps the pods from starting), any authenticated user may read them, and `boxectl sandbox` uses them to name SPIFFE IDs and hostnames. They are hard to change later: the ConfigMap is immutable, a new trust domain needs new CAs, and a new ingress domain needs a new ingress serving CA (its root is name-constrained to the domain).

- **Trust domain.** If you choose anything other than `boxe.local`, also change the three literal SPIFFE IDs in the Envoy configurations, which cannot read environment variables: `deploy/boxe/boxe-egress.yaml` (one, `.../sa/boxe-egress`) and `deploy/boxe/boxe-ingress.yaml` (two, `.../sa/boxe-node` and `.../sa/boxe-ingress`). `go test ./internal/installsettings/ -run TestEnvoyTrustDomain` fails until they agree. Find them with `grep -n 'spiffe://' deploy/boxe/boxe-egress.yaml deploy/boxe/boxe-ingress.yaml | grep matcher`.
- **Ingress domain.** It must be a domain you control the DNS of ([DNS](#dns-for-the-ingress-domain)). Policies name hostnames under it (`*.research.sandboxes.internal` in the examples). `boxectl test` and `boxectl lint` decide with the default `sandboxes.internal` and have no flag for another domain, so example policies for another domain cannot be tested offline yet.
- **Audience.** Policies with a `sandboxToken` credential must name exactly this audience.
- **Sandbox init image.** The image of container `trust`, which boxe-controller renders into every Sandbox pod made from a SandboxClass. It joins the two projected trust bundles into `/etc/boxe/trust/ca-bundle.pem`, as UID 1000 with a read-only root filesystem, so any image with `sh`, `cat` and `cp` will do; the default is boxe's base image as the kind test VM's local registry serves it (`make sandbox-base-image`); on any other cluster set your own build of `images/sandbox-base`. Required: boxe-controller does not start without it (P8.4). It is a key here, not a flag, so that it has one source (provisional, open point 10 of [Q188](decisions/Q188-sandbox-api-ruling.md)).
- **Sandbox RuntimeClasses.** The Kata RuntimeClasses Sandboxes may use, comma-separated with no spaces (`kata-qemu` on kind; your Cloud Hypervisor class on EKS). The admission policy `boxe-sandbox-pod` reads this ConfigMap as its parameter and refuses any Sandbox pod on another RuntimeClass, with a service account token, with a non-exec probe or hook, in a host namespace or with a hostPath volume ([contract](contracts/sandbox-pod-admission.md)); boxe-node and boxe-identity refuse to register or certify one on another RuntimeClass. While this ConfigMap does not exist the policy refuses **every** pod in the cluster, so recreate it at once when you replace it (`kubectl create --dry-run=client -f deploy/boxe/namespace.yaml -l app.kubernetes.io/part-of=boxe -o yaml | kubectl replace --force -f -` deletes and creates it, and only it: `replace` has no selector, so the ConfigMap is picked out first, and a bare `replace --force` of the file would delete the namespace), and delete the `boxe-sandbox-pod` binding before you delete the ConfigMap for good. After replacing it, a kubelet that still runs a pod referencing the old ConfigMap keeps the old copy cached and hands it to new pods on that node (`couldn't find key sandboxRuntimeClasses`): delete, rather than roll, the pods that read it, or restart the kubelets.

Then:

```sh
kubectl apply -f deploy/boxe/namespace.yaml
```

## 2. The CRDs

```sh
kubectl apply --server-side -f deploy/crd/
kubectl wait --for=condition=Established crd --all --timeout=60s
```

The CRDs are `egresspolicies`, `ingresspolicies`, `sandboxes` and `sandboxclasses`, all in `boxe.samueltorres.github.io`. Only ever apply the CRDs of the tree whose components you install, or a newer one, never an older one ([why](operator-guide.md#upgrades)).

## 3. The components

```sh
kubectl apply -k deploy/
```

[`deploy/kustomization.yaml`](../deploy/kustomization.yaml) applies, in this order: the EgressPolicy and IngressPolicy schema sentinels (`boxe-system/boxe-schema-sentinel`), the CRD revision guard `boxe-crd-revision` (D82: it refuses lowering the EgressPolicy CRD's schema revision, so an older, pruning CRD is not applied by accident), then boxe-podcert, boxe-identity, boxe-controller, the two Credential Providers, boxe-egress, boxe-ingress, boxe-node, the creator-stamp admission policies, `boxe-sandbox-pod` and [`deploy/boxe/boxe-sandbox-class.yaml`](../deploy/boxe/boxe-sandbox-class.yaml), which holds the admission policy `boxe-sandbox-class-use` (a Sandbox of a class needs the verb `use` on it, D113), the guard `boxe-class-label` on the selection label `boxe.dev/class` (D117), and ClusterRole `boxe-sandboxclass-reader`, bound to `system:authenticated`, so every user may read the classes. Without it, nothing checks `use` and anyone who may create a Sandbox may use every class. Each component's init Job creates its CA or key Secret once and never touches an existing one; the Deployments wait for it. Until the EgressPolicy sentinel is listed intact, boxe-egress denies all egress, so a different order only delays egress. Never delete the sentinels.

`make deploy` runs the same steps against `kind-boxe` from the plain files (`kubectl apply -f deploy/boxe/`).

### Images and placement

The manifests are the kind build: images `localhost:5001/boxe/<name>:dev` with `imagePullPolicy: IfNotPresent`, platform pods on node `boxe-control-plane`. `localhost:5001` is the local registry of the kind test VM (Q213): on kind, every node's containerd resolves it to the registry container `kind-registry` (`hack/registry-up.sh`), and `make images` refreshes the nodes that hold a rebuilt `:dev` tag (`hack/image-push.sh`). No other cluster can pull these names, and the install settings' `sandboxInitImage` names the same registry, so set both for yours. For another cluster use an overlay instead of editing `deploy/`. [`examples/install-overlay/kustomization.yaml`](../examples/install-overlay/kustomization.yaml) sets the images from a registry, sets `imagePullPolicy` on every container (`IfNotPresent`; `Always` for a moving tag), and moves every Deployment and Job to another node. Copy it, point its resource at your checkout's `deploy/`, and use it in step 3:

```sh
kubectl kustomize my-overlay/ | less      # check what it renders
kubectl apply -k my-overlay/
```

## 4. After the components

- **Public roots for Guests.** Sandboxes trust one bundle: Mozilla's roots plus the boxe MITM root. Publish the roots with `BOXE_CONTEXT=<context> hack/public-roots.sh` (ClusterTrustBundle `boxe.dev:public-roots:mozilla`, from a pinned curl.se extract). The MITM root's bundle, `boxe.dev:egress-mitm:primary`, is published by Job `boxe-egress-init`.
- **People at the Ingress Gateway** are off by default. To let people log in through the organisation's OIDC issuer, add the `--oidc-*` flags to `boxe-ingress-extproc run` in an overlay ([the contract's People section](contracts/ingress-gateway.md#people) lists them; register `https://login.<ingress-domain>/callback` at the issuer).
- **AWS.** `boxe-credprovider-aws` calls `--sts-endpoint=https://sts.amazonaws.com`. AWS can verify Sandbox Tokens only once the issuer's discovery document and JWKS are at a public HTTPS URL, which is phase 6 work; until then the AWS path works only against the in-cluster simulator (`docs/findings/P3.G-simulator.md`).
- **SandboxClasses** are cluster-scoped, admin-only objects; there is none by default, so no Sandbox can be made until you write one and grant its `use` to the Team namespaces: see [the operator guide](operator-guide.md#sandbox-classes) and `examples/classes/`.

## Check the install

```sh
for d in ds/boxe-node deploy/boxe-podcert deploy/boxe-identity deploy/boxe-controller deploy/boxe-egress deploy/boxe-ingress deploy/boxe-credprovider-k8s deploy/boxe-credprovider-aws; do
  kubectl -n boxe-system rollout status $d --timeout=300s
done
kubectl get clustertrustbundles        # component-identity, sandbox-identity, token-issuer, egress-mitm, ingress-serving, public-roots
kubectl get nodes -l boxe.dev/sandbox-node=true -o custom-columns=NAME:.metadata.name,TAINTS:.spec.taints[*].key
```

Every sandbox node should list `boxe.dev/sandbox-node` and no longer `boxe.dev/not-enforcing`. A node that keeps `boxe.dev/not-enforcing` has no enforcing rule set: read `kubectl -n boxe-system logs` of the boxe-node pod on it. boxe-node cannot start without its component certificate, so a node also stays tainted while boxe-podcert is down (fails closed).

The controller's gauges say whether the CRD skew guard is denying everything (both must be 0):

```sh
kubectl -n boxe-system port-forward deploy/boxe-controller 9091:9091 &
curl -s localhost:9091/metrics | grep -E '^boxe_(egress_policy_crd_schema_outdated|egress_policy_schema_sentinel_invalid|ingress_policy_schema_sentinel_invalid) '
```

## DNS for the ingress domain

Every Sandbox port is reached at `https://<port>-<claim>.<namespace>.<ingress-domain>/` (a Sandbox created directly, without a claim: `<port>-<name>.direct.<namespace>.<ingress-domain>`), and People log in at `https://login.<ingress-domain>/`. All of them are served by the `boxe-ingress` Service on port 443, which picks the Sandbox from the TLS server name. boxe sets up no DNS for this domain. Two resolvers need it:

- **The cluster's DNS, for Guests calling other Sandboxes.** A Guest's DNS relay forwards a name in the ingress domain only when a `sandboxToken` rule covers it, to the cluster resolvers. The Guest's connection is then redirected to its Tunnel whatever the address, and boxe-egress sends the request to the `boxe-ingress` Service by name, so the answer only has to exist; pointing it at the Service's address is the natural choice. With CoreDNS, add a server block for the domain (this is what `TestSandboxToSandbox` does on kind):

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

  Without it, a Guest's call to another Sandbox fails to resolve even when its policy allows it.
- **Your organisation's DNS, for People and Services outside the cluster.** A wildcard record `*.<ingress-domain>` (a DNS wildcard covers names of any depth below it) to an address that reaches the `boxe-ingress` Service on 443 as plain TCP: TLS is terminated by boxe-ingress itself, with a per-hostname certificate from the ingress serving CA, so a load balancer in front must pass TLS through. The manifest's Service is `ClusterIP`; exposing it (a LoadBalancer Service, a TCP-mode proxy) is left to the install. Callers must trust the ingress serving CA (ClusterTrustBundle signer `boxe.dev/ingress-serving`). Locally, `kubectl -n boxe-system port-forward svc/boxe-ingress 8443:443` and `curl --resolve <hostname>:8443:127.0.0.1` reach it.

The ingress domain is one browser site: a page served by one Sandbox can make a browser send a request carrying another Sandbox's session cookie to that Sandbox (cross-site request forgery between Sandboxes; `SameSite=Lax` limits it to top-level navigations). Until the domain is on the public suffix list (phase 6), do not use one ingress domain for Sandboxes whose creators must be protected from each other's pages (architecture section 11).

## Uninstall

`kubectl delete -k deploy/`, then the CRDs, then `kubectl delete -f deploy/boxe/namespace.yaml`. Deleting boxe-node leaves its nftables rules enforcing on each sandbox node (deliberately); remove them on each node with `nft delete table inet boxe`. Deleting the namespace deletes every CA and key Secret: a reinstall gets new roots, and anything that trusted the old ones stops working.
