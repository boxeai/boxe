---
title: Install settings
weight: 6
description: The boxe-install ConfigMap, the credential provider registry and grant table, the component flags an operator sets, and every label, annotation and taint boxe uses.
---

# Install settings

An install of boxe is configured in three places:

- **ConfigMap `boxe-system/boxe-install`**: six install-wide values every component shares. Set once at install time.
- **ConfigMap `boxe-system/boxe-credprovider-k8s-grants`**: which namespaces' Secrets each Team's Sandboxes may read. Edited live.
- **Component flags** in the manifests under [`deploy/boxe/`](../../deploy/boxe/), for the few limits and integrations that differ between installs.

The last section lists every label, annotation and taint boxe sets, reads or requires.

## `boxe-install`

The install's published settings, in one immutable ConfigMap. Every component that needs one of these values reads it from here, so no two components can disagree. Any authenticated user may `get` it (Role `boxe-install-reader`), and `boxectl` reads it to name SPIFFE IDs and ingress hostnames.

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: boxe-install
  namespace: boxe-system
  labels: {app.kubernetes.io/part-of: boxe}
immutable: true
data:
  trustDomain: boxe.local
  ingressDomain: sandboxes.internal
  ingressAudience: boxe-ingress
  sandboxRuntimeClasses: kata-qemu
  sandboxInitImage: localhost:5001/boxe/sandbox-base:dev
  credentialProviders: |
    - name: k8s.boxe.dev
      address: boxe-credprovider-k8s.boxe-system.svc:9443
      spiffeId: spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-k8s
      rpcs: [FetchSecret, FetchAWSCredentials]
    - name: aws.boxe.dev
      address: boxe-credprovider-aws.boxe-system.svc:9443
      spiffeId: spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-aws
      rpcs: [FetchAWSCredentials]
```

This is the ConfigMap shipped in [`deploy/boxe/namespace.yaml`](../../deploy/boxe/namespace.yaml). Edit that file before the first install; see [Install](../install.md).

### Keys

Every key is required. There are no built-in defaults: the values above are the shipped ones.

| Key | Type | Shipped value | What it does | Read by |
|---|---|---|---|---|
| `trustDomain` | string: lower-case letters, digits, `.`, `-`, `_` | `boxe.local` | The SPIFFE trust domain of every Sandbox and component identity (`spiffe://<trustDomain>/ns/<namespace>/sandbox/<name>`). | Every component (`--trust-domain`); `boxectl` |
| `ingressDomain` | DNS name, lower case, at least two labels | `sandboxes.internal` | The domain of ingress hostnames, `<port>-<sandbox>.<namespace>.<ingressDomain>`. Reserved for `sandboxToken` rules in Egress Policies: the Egress Gateway sends requests for it only to `boxe-ingress`. The ingress serving CA is name-constrained to it. | `boxe-controller`, `boxe-egress`, `boxe-ingress`, `boxe-node` (`--ingress-domain`); `boxectl` |
| `ingressAudience` | 1 to 256 printable ASCII characters, no spaces | `boxe-ingress` | The audience of the Sandbox Tokens the Ingress Gateway accepts. The only audience a `sandboxToken` rule may name. | `boxe-controller`, `boxe-egress`, `boxe-node` (`--ingress-audience`); `boxe-ingress` (`--token-audience`) |
| `sandboxRuntimeClasses` | comma-separated RuntimeClass names, no spaces, no repeats, at least one | `kata-qemu` | The only RuntimeClasses a Sandbox pod may run under. A SandboxClass naming another is not accepted; a Sandbox pod under another (or none) is refused at admission, gets no certificate, and is never registered by `boxe-node`. | Admission policy `boxe-sandbox-pod` (live, as its parameter); `boxe-controller`, `boxe-identity`, `boxe-node` (`--sandbox-runtime-classes`) |
| `sandboxInitImage` | image reference, 1 to 512 bytes, no whitespace | `localhost:5001/boxe/sandbox-base:dev` | The image of the trust init container in every class-made Sandbox pod. It joins the trust bundles into `/etc/boxe/trust` as UID 1000. Any image with `sh`, `cat` and `cp`. | `boxe-controller` (`--sandbox-init-image`) |
| `credentialProviders` | YAML list (see [below](#credential-provider-registry)); `[]` for none | `k8s.boxe.dev` and `aws.boxe.dev` | The Credential Provider registry: which provider serves each credential URI host. | `boxe-egress` (`--credential-providers`) |

### How components read it

Each manifest sets an environment variable from a key (`valueFrom.configMapKeyRef`) and expands it into a flag, for example `--trust-domain=$(BOXE_TRUST_DOMAIN)`. A component validates its flags at start and exits on a bad value.

- **Read at start.** Components read the values once, when the container starts. Nothing watches the ConfigMap.
- **Immutable.** To change a value, delete and recreate the ConfigMap, then restart every boxe component. A new trust domain also means new CAs, and every `spiffeId` in `credentialProviders` must change with it.
- **Missing ConfigMap or key.** New boxe pods do not start (the kubelet cannot resolve the variable). The admission policy `boxe-sandbox-pod` refuses every Sandbox pod outside `kube-system` and `boxe-system`.
- **`boxectl`** reads the ConfigMap on each command, with the user's own credentials. If it cannot, it warns and shows the trust domain as unknown.

### Credential Provider registry

The `credentialProviders` key maps the host of a credential URI (`boxe-secret://<name>/<path>`) to the provider that serves it. The Egress Gateway calls only providers listed here.

```yaml
credentialProviders: |
  - name: k8s.boxe.dev
    address: boxe-credprovider-k8s.boxe-system.svc:9443
    spiffeId: spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-k8s
    rpcs: [FetchSecret, FetchAWSCredentials]
  - name: vault.example.com                       # a third-party provider
    address: vault-credprovider.boxe-system.svc:9443
    spiffeId: spiffe://boxe.local/ns/boxe-system/sa/vault-credprovider
    rpcs: [FetchSecret]
```

| Field | Type | Rule |
|---|---|---|
| `name` | string | The URI host it serves. A lower-case DNS-1123 subdomain, unique in the list. |
| `address` | string | `<DNS name>:<port>`. The gateway dials it over mTLS. |
| `spiffeId` | string | The SPIFFE ID the provider's server certificate must carry exactly. It must be `spiffe://<trustDomain>/ns/boxe-system/sa/<service account>`: a component in the install namespace, where only cluster admins run workloads. |
| `rpcs` | list | `FetchSecret`, `FetchAWSCredentials`, or both, each once. `replaceHeaders` with a `credentialUri` needs `FetchSecret`; `resignAwsSigV4` needs `FetchAWSCredentials`. |

Unknown fields are refused. An empty value is refused; write `[]` for an install with no provider.

At request time:

- A URI whose host is not in the registry is refused with `403 credential_provider_unknown` (`credential.failure: PROVIDER_NOT_REGISTERED`). No provider is called.
- A provider that does not list the RPC the effect needs is refused with `403 credential_refused` (`PROVIDER_RPC_NOT_SERVED`). No call is made.

See [Credentials](../guides/credentials.md) for writing credential URIs and adding a provider.

## Kubernetes Credential Provider grants

The Kubernetes Credential Provider (`k8s.boxe.dev`, `boxe-credprovider-k8s`) serves a Secret to a Sandbox only when **both** hold:

1. The grant table lets the Sandbox's namespace read the Secret's namespace.
2. The Secret carries the label `boxe.dev/credential: "true"`.

The grant table is ConfigMap `boxe-system/boxe-credprovider-k8s-grants`. Each key is a Sandbox namespace; its value is a YAML list of the namespaces whose labelled Secrets that namespace's Sandboxes may read.

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: boxe-credprovider-k8s-grants
  namespace: boxe-system
data:
  research: |
    - research
    - shared-keys
  billing: "[billing]"
```

Here Sandboxes in `research` may read labelled Secrets in `research` and `shared-keys`; Sandboxes in `billing` only in `billing`.

| Behaviour | Detail |
|---|---|
| Default deny | The install does not create this ConfigMap. While it is absent, nothing is granted, not even a Sandbox's own namespace. A namespace with no key, or an empty list, is granted nothing. Re-applying the install manifests never touches it. |
| Live | The provider watches the ConfigMap and applies each change from the next request, without a restart. A deleted ConfigMap grants nothing from that moment. Each load is logged as `grant table loaded`. |
| Malformed entries | A key that is not a DNS-1123 label, or a value that is not a YAML list of DNS-1123 labels, grants nothing and is logged at error level (`grant table entry refused`). The other entries stay in force. `binaryData` is ignored. |
| Who may edit it | Only cluster admins: nothing grants Teams access to `boxe-system`. The provider itself may only `get`, `list` and `watch` this one ConfigMap by name. |
| Not loaded yet | Until the first load, every fetch is refused as unavailable (`503 credential_unavailable`) and the provider is not ready. |

Grant and revoke one namespace with a merge patch on its key:

```sh
kubectl --context <ctx> -n boxe-system create configmap boxe-credprovider-k8s-grants 2>/dev/null || true
kubectl --context <ctx> -n boxe-system patch configmap boxe-credprovider-k8s-grants \
  --type merge -p '{"data":{"research":"[research, shared-keys]"}}'
kubectl --context <ctx> -n boxe-system patch configmap boxe-credprovider-k8s-grants \
  --type merge -p '{"data":{"research":null}}'      # revoke
```

A refused fetch shows in the decision event as `credential_refused` with `credential.failure` `NAMESPACE_NOT_GRANTED` (no grant) or `SECRET_NOT_ENABLED` (no label). See [Decision events](./decision-events.md).

## Component flags

The manifests set every flag an install needs. Most flags take their value from `boxe-install` and are not listed again here. These are the ones an operator may want to change, with an overlay on [`deploy/boxe/`](../../deploy/boxe/).

| Component | Flag | Manifest value (code default) | What it does |
|---|---|---|---|
| `boxe-egress` (`extproc`) | `--sigv4-body-limit` | `1048576` | Largest request body buffered to re-sign an AWS SigV4 request without a payload hash header. Larger ones get `413 body_too_large`. |
| | `--ingress-new-host-rate`, `--ingress-new-host-burst` | `0.1`, `16` | New ingress hostnames per second, and at once, each Sandbox may open per gateway replica. Past it: `429 ingress_rate_limited`. |
| | `--credential-timeout`, `--aws-credential-timeout`, `--token-timeout` | code defaults | Deadline of one provider or `boxe-identity` call. Bounded above by Envoy's ext_proc timeout. |
| | `--event-rate`, `--event-burst`, `--event-summary-interval` | `100`, `1000`, `10s` | The per-Sandbox decision event budget. See [Decision events](./decision-events.md#event-budget). `--event-rate=0` writes every event. |
| `boxe-ingress` (`extproc`) | `--oidc-issuer`, `--oidc-client-id`, `--oidc-client-secret-file`, `--oidc-ca`, `--oidc-username-claim`, `--oidc-username-prefix`, `--oidc-groups-claim`, `--oidc-audiences`, `--oidc-scopes`, `--oidc-emails-verified`, `--session-ttl` | unset: People are off | Lets People log in through the one OIDC issuer the API server trusts. `--oidc-username-claim` and `--oidc-username-prefix` are required with `--oidc-issuer` and must match the API server's claim mappings. |
| | `--event-rate`, `--event-burst`, `--event-summary-interval` | `100`, `1000`, `10s` | Decision event budget, per target Sandbox. |
| `boxe-ingress` (`certs`) | `--max-leaves`, `--new-name-rate`, `--new-name-burst` | `1024`, `1`, `64` | Bounds on the serving certificates minted per replica. |
| | `--login-host` | unset (`login.<ingressDomain>` on `extproc`) | The People login host to certify. Set it when People are configured. |
| `boxe-node` | `-exempt-namespaces` | `kube-system,local-path-storage` | Namespaces whose non-Sandbox pods on a sandbox node keep full connectivity. Every other non-Sandbox pod there is dropped. |
| | `-node-interfaces` | empty | Extra node uplink interfaces, beyond those of the default routes. |
| | `-port-range` | `20000-29999` | Node port range for Tunnel and DNS relay listeners, two per Sandbox. |
| | `-dns-upstreams` | empty (the node pod's `resolv.conf`) | Resolvers the DNS relay forwards covered names to. |
| | `-event-rate`, `-event-burst`, `-event-summary-interval` | `100`, `1000`, `10s` | Decision event budget for the DNS relay and ingress delivery, separately. |
| `boxe-credprovider-aws` | `--sts-endpoint`, `--sts-ca-file` | `https://sts.amazonaws.com` | The STS endpoint, for example a regional one. |
| | `--sts-duration`, `--refresh-before` | `1h`, `5m` | Lifetime asked of `AssumeRoleWithWebIdentity`, and when cached role credentials are renewed. |
| `boxe-podcert` | `--max-lifetime` | `24h` | Cap on component certificate lifetime (1h to 24h). |
| `boxe-controller` | `--resync` | `30s` | How often every policy's status is recomputed without a change. |
| every Deployment and Job | `nodeSelector` (not a flag) | `kubernetes.io/hostname: boxe-control-plane` | Where the gateways and controllers run. Change it for any cluster other than the local kind one. |

Metrics listen addresses: `boxe-controller`, `boxe-identity`, `boxe-extproc` and `boxe-ingress-extproc` on `:9091`, the ingress `certs` container on `:9092`, `boxe-node` on `:9465` (the node's address). See [Operations](../guides/operations.md).

## Labels, annotations and taints

Policies select Sandboxes only on pod labels with the prefix `boxe.dev/`. Any other label on a Sandbox pod is ignored by boxe.

### On Sandbox pods and nodes

| Key | Kind, on | Meaning | Set by | Who may set it, and what stops anyone else | Read by |
|---|---|---|---|---|---|
| `boxe.dev/class` | label, on class-made pods (and their SandboxTemplate and agent-sandbox Sandbox pod templates) | The name of the SandboxClass the Sandbox was made from. Policies select a class's Sandboxes on it. | `boxe-controller` writes it into the SandboxTemplate it renders; the agent-sandbox controller copies it onto the Sandbox and pod. | Only those two. Admission policy `boxe-class-label` refuses anyone else adding or changing it on a SandboxTemplate, an agent-sandbox Sandbox or a pod. A class's `labels` may not name it (CRD validation). | `EgressPolicy` and `IngressPolicy` selectors (`boxe-egress`, the DNS relay in `boxe-node`, `boxe-ingress`); `boxectl` |
| `boxe.dev/<any>` | label, on class-made pods | A selection label from the class's `labels` (at most 8, each key `boxe.dev/...`). | `boxe-controller`, from the SandboxClass. | Whoever may write SandboxClasses (cluster admins; the install grants no one else). A Sandbox's spec has no field that reaches the pod's labels; a SandboxClaim may add pod labels only in agent-sandbox's allowlisted domain. A hand-written SandboxTemplate's author sets them directly. | Policy selectors, as above |
| `boxe.dev/sandbox` | label | Reserved. Nothing sets it today. | — | A class's `labels` may not name it (CRD validation). | — |
| `boxe.dev/creator` | annotation, on boxe Sandboxes, SandboxClaims, directly created agent-sandbox Sandboxes, and Sandbox pods | The Kubernetes username of whoever created the Sandbox. The `creator` entry of an `IngressPolicy` matches a Person with this username. | The API server, at admission (MutatingAdmissionPolicies in [`boxe-creator.yaml`](../../deploy/boxe/boxe-creator.yaml)): the requesting user. `boxe-controller` copies a boxe Sandbox's stamp onto its claim; the agent-sandbox controller copies it onto the pod. | Nobody chooses it. A request may only name its own user; nobody may change or remove it once set; only the agent-sandbox controller puts it on a pod; a SandboxTemplate may not carry it. Acting for someone else takes Kubernetes impersonation. | `boxe-ingress` (the `creator` match, and which Person is told the precise refusal reason); `boxectl sandbox get` |
| `boxe.dev/sandbox-node` | node label, value `"true"` | The node runs Sandboxes. | The cluster admin, when the node joins. | Cluster admins. `boxe-node` cannot change node labels (admission policy `boxe-node-own-node-taint`). | The scheduler (every class-made pod has `nodeSelector` `boxe.dev/sandbox-node: "true"`); the `boxe-node` DaemonSet's `nodeSelector` |
| `boxe.dev/sandbox-node` | node taint, `boxe.dev/sandbox-node=true:NoSchedule` | Keeps other workloads off sandbox nodes. | The cluster admin, when the node joins. | Cluster admins. | The scheduler. Class-made pods and `boxe-node` tolerate it. A class's `placement.nodeSelector` may not set the label. |
| `boxe.dev/not-enforcing` | node taint, `NoSchedule` | The node's `boxe-node` has no enforcing rule set yet, so no Sandbox may be scheduled there. | The cluster admin, when the node joins; `boxe-node` puts it back whenever it finds its rule set missing or damaged. | `boxe-node` removes it from its own node once its rule set is applied and the node's connectivity check passes. Admission policy `boxe-node-own-node-taint` lets `boxe-node` change only this taint, only on the node its token is bound to. A class may not tolerate it, and no class toleration may be a wildcard. | The scheduler; `boxectl console` |

A node that keeps `boxe.dev/not-enforcing` is not enforcing: read the logs of the `boxe-node` pod on it.

### On Secrets

| Key | Kind | Meaning | Set by | Who may set it | Read by |
|---|---|---|---|---|---|
| `boxe.dev/credential` | label, value `"true"`, on a Team Secret | Offers the Secret to the Kubernetes Credential Provider. Without it the provider refuses with `SECRET_NOT_ENABLED`, even in a granted namespace. | The Team. | Anyone who may update Secrets in that namespace. It is one of two locks: the grant table, which only cluster admins edit, is the other. | `boxe-credprovider-k8s`; `boxectl console` |

### On boxe's own objects

These are set by boxe on objects in `boxe-system` or cluster-scoped objects it owns. Only cluster admins can write there.

| Key | On | Meaning |
|---|---|---|
| `boxe.dev/credential-client: "true"` | `boxe-egress` pods | The only pods the Credential Providers' NetworkPolicies admit. The RPC also checks the caller's SPIFFE ID, so this narrows reach and is not the only check. |
| `boxe.dev/trust-bundle` | ClusterTrustBundles | Which trust bundle this is: `component-identity`, `sandbox-identity`, `token-issuer` or `egress-mitm`. |
| `boxe.dev/ca-pool`, `boxe.dev/token-key-pool` | Secrets in `boxe-system` | A CA pool or the Sandbox Token signing key pool. |
| `app.kubernetes.io/part-of: boxe` | most boxe objects | Marks boxe's objects. |
| `boxe.samueltorres.github.io/schema-sentinel`, `boxe.dev/schema-sentinel`, `boxe.samueltorres.github.io/schema-revision` | the schema sentinel policies `boxe-system/boxe-schema-sentinel` and the CRDs | The CRD skew guard. Not settings: leave them as shipped. See [Operations](../guides/operations.md). |
