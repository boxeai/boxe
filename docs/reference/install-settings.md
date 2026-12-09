---
title: Install settings
weight: 8
description: The boxe-install ConfigMap, the component flags an operator sets, and every label, annotation and taint boxe uses.
---

# Install settings

An install of boxe is configured in two places:

- **ConfigMap `boxe-system/boxe-install`**: install-wide values every component shares, from the `boxe` chart's `settings` values. Set once at install time.
- **Component flags** in the `boxe` chart's templates under [`deploy/charts/boxe/templates/`](../../deploy/charts/boxe/templates/), for the few limits and integrations that differ between installs. The ones most installs change are chart values.

The last section lists every label, annotation and taint boxe sets, reads or requires.

The Kubernetes provider's grants are not an install setting: they are its [namespace policy](./credential-providers.md#the-namespace-policy), a ConfigMap the install does not ship.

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
```

This is the ConfigMap the `boxe` chart renders with its default values ([`values.yaml`](../../deploy/charts/boxe/values.yaml), `settings`). Set the values before the first install; see [Install](../install.md). Each key has the value of the same name (`settings.trustDomain` and so on); `sandboxRuntimeClasses` is a list there, and `credentialProviders` YAML the chart writes as JSON.

### Keys

Every key is required. There are no built-in defaults: the values above are the shipped ones.

| Key | Type | Shipped value | What it does | Read by |
|---|---|---|---|---|
| `trustDomain` | string: lower-case letters, digits, `.`, `-`, `_` | `boxe.local` | The SPIFFE trust domain of every Sandbox and component identity (`spiffe://<trustDomain>/ns/<namespace>/sandbox/<name>`). | Every component (`--trust-domain`); `boxectl` |
| `ingressDomain` | DNS name, lower case, at least two labels | `sandboxes.internal` | The domain of ingress hostnames, `<port>-<sandbox>.<namespace>.<ingressDomain>`. Reserved for `sandboxToken` rules in Egress Policies: the Egress Gateway sends requests for it only to `boxe-ingress`. The ingress serving CA is name-constrained to it. | `boxe-controller`, `boxe-egress`, `boxe-ingress`, `boxe-node` (`--ingress-domain`); `boxectl` |
| `ingressAudience` | 1 to 256 printable ASCII characters, no spaces | `boxe-ingress` | The audience of the Sandbox Tokens the Ingress Gateway accepts. The only audience a `sandboxToken` rule may name. | `boxe-controller`, `boxe-egress`, `boxe-node` (`--ingress-audience`); `boxe-ingress` (`--token-audience`) |
| `sandboxRuntimeClasses` | comma-separated RuntimeClass names, no spaces, no repeats, at least one | `kata-qemu` | The only RuntimeClasses a Sandbox pod may run under. A SandboxClass naming another is not accepted; a Sandbox pod under another (or none) is refused at admission, gets no certificate, and is never registered by `boxe-node`. | Admission policy `boxe-sandbox-pod` (live, as its parameter); `boxe-controller`, `boxe-identity`, `boxe-node` (`--sandbox-runtime-classes`) |
| `credentialProviders` | JSON object or array of `{enabled, name, address, serviceAccount}` | `[{"name":"k8s.boxe.dev"},{"name":"aws.boxe.dev"}]` | The Credential Providers the Egress Gateway calls, as Agent Substrate's `--credential-provider`; `{"enabled":false}` turns injection off. See [Selecting providers](./credential-providers.md#selecting-providers-credentialproviders). A value that does not parse stops `boxe-egress`. | `boxe-egress` (`--credential-providers`) |

### How components read it

Each manifest sets an environment variable from a key (`valueFrom.configMapKeyRef`) and expands it into a flag, for example `--trust-domain=$(BOXE_TRUST_DOMAIN)`. A component validates its flags at start and exits on a bad value.

- **Read at start.** Components read the values once, when the container starts. Nothing watches the ConfigMap.
- **Immutable.** The chart refuses an upgrade whose settings differ from the ConfigMap's, naming the keys. To change a value, delete the ConfigMap and upgrade with the new values, then restart every boxe component. A new trust domain also means new CAs. See [Operations](../guides/operations.md#upgrades-and-the-crd-skew-guard).
- **Missing ConfigMap or key.** New boxe pods do not start (the kubelet cannot resolve the variable). The admission policy `boxe-sandbox-pod` refuses every Sandbox pod outside `kube-system` and `boxe-system`.
- **`boxectl`** reads the ConfigMap on each command, with the user's own credentials. If it cannot, it warns and shows the trust domain as unknown.

## Component flags

The chart sets every flag an install needs. Most flags take their value from `boxe-install` and are not listed again here. These are the ones an operator may want to change. Where the chart has a value for one, it is named in the second column; the others are changed in a copy of the chart's template. The gateways' Envoy settings, such as the stream idle timeouts, are not flags: they are changed in a copy of the chart's [`envoy/`](../../deploy/charts/boxe/envoy/) files, one directory per gateway.

| Component | Flag | Chart value (code default) | What it does |
|---|---|---|---|
| `boxe-egress` (`extproc`) | `--sigv4-body-limit` | `1048576` | Largest request body buffered to re-sign an AWS SigV4 request without a payload hash header. Larger ones get `413 body_too_large`. |
| `boxe-egress` and `boxe-ingress` (`extproc`) | `-stale-after`, `-heartbeat-interval`, `-heartbeat-timeout` | values `timing.staleAfter`, `timing.heartbeatInterval`, `timing.heartbeatTimeout`: `30s`, `10s`, `5s` | When the gateway's view of the API is stale, and how it proves it fresh (a GET of its policy CRD); while stale it refuses every decision ([Operations](../guides/operations.md#runbook-gateway-api-stale)). The same values as `boxe-node`'s. Keep the defaults. |
| | `--ingress-new-host-rate`, `--ingress-new-host-burst` | `0.1`, `16` | New ingress hostnames per second, and at once, each Sandbox may open per gateway replica. Past it: `429 ingress_rate_limited`. |
| | `--credential-timeout`, `--aws-credential-timeout`, `--token-timeout` | code defaults | Deadline of one provider or `boxe-identity` call. Bounded above by Envoy's ext_proc timeout. |
| | `--event-rate`, `--event-burst`, `--event-summary-interval` | `100`, `1000`, `10s` | The per-Sandbox decision event budget. See [Decision events](./decision-events.md#event-budget). `--event-rate=0` writes every event. |
| `boxe-ingress` (`extproc`) | `--oidc-issuer`, `--oidc-client-id`, `--oidc-client-secret-file`, `--oidc-ca`, `--oidc-username-claim`, `--oidc-username-prefix`, `--oidc-groups-claim`, `--oidc-audiences`, `--oidc-scopes`, `--oidc-emails-verified`, `--session-ttl` | values `ingress.oidc.*`; unset: People are off | Lets People log in through the one OIDC issuer the API server trusts. `--oidc-username-claim` and `--oidc-username-prefix` are required with `--oidc-issuer` and must match the API server's claim mappings. |
| | `--event-rate`, `--event-burst`, `--event-summary-interval` | `100`, `1000`, `10s` | Decision event budget, per target Sandbox. |
| `boxe-ingress` (`certs`) | `--max-leaves`, `--new-name-rate`, `--new-name-burst` | `1024`, `1`, `64` | Bounds on the serving certificates minted per replica. |
| | `--login-host` | value `ingress.oidc.loginHost`, on both sidecars; unset (`login.<ingressDomain>`) | The People login host to certify. Set it when People are configured. |
| `boxe-node` | `-exempt-namespaces` | value `node.exemptNamespaces`: `kube-system,local-path-storage` | Namespaces whose non-Sandbox pods on a sandbox node keep full connectivity. Every other non-Sandbox pod there is dropped. |
| | `-table-owner` | value `node.tableOwner`: `auto` | Whether `boxe-node` owns table `inet boxe`, so that no other process can change it: `auto` (when the kernel supports owned, persistent tables, 6.9 and later), `require` (a node whose kernel does not stays tainted `boxe.dev/not-enforcing`) or `never`. |
| | `-table-check` | `2s` | How often the table and the pod interfaces are checked besides the kernel's change events. |
| | `-networkpolicy-check` | `10s` | How often NetworkPolicies are checked against the node's Sandbox pods for the Warning Event that says a policy has no effect on them, besides on each NetworkPolicy change. |
| | `-node-interfaces` | empty | Extra node uplink interfaces, beyond those of the default routes. A name here is outside the standing drop and the bypass scan, and gets no head programs, so no to-Guest check: name only the node's own uplinks (on kind the uplink is itself a veth). |
| | `-port-range` | `20000-29999` | Node port range for Tunnel and DNS relay listeners, two per Sandbox. |
| | `-listener-address` | `$HOST_IP` | IPv4 address of the node that Sandboxes' connections and DNS are sent to (DNAT), so IP-less pod veths (as under Cilium) work. |
| | `-dns-upstreams` | empty (the node pod's `resolv.conf`) | Resolvers the DNS relay forwards covered names to. |
| | `-event-rate`, `-event-burst`, `-event-summary-interval` | `100`, `1000`, `10s` | Decision event budget for the DNS relay and ingress delivery, separately. |
| | `-stale-after`, `-heartbeat-interval`, `-heartbeat-timeout` | values `timing.staleAfter`, `timing.heartbeatInterval`, `timing.heartbeatTimeout`: `30s`, `10s`, `5s` | When `boxe-node`'s view of the API is stale, and how it proves it fresh ([Operations](../guides/operations.md#runbook-boxe-node-api-stale)). The same values go to both gateways' processors. Keep the defaults; the kind test cluster shortens them to run its failure tests faster. |
| | `-narrowing-window` | value `timing.narrowingWindow`: `90s` | After a policy narrows, tunnels opened this long after it are reset too. It must exceed how long a gateway can admit on a stale view, its stale-after. Keep the default. |
| | `-resync` | value `timing.resync`: `30s` | How often `boxe-node` reconciles its whole node besides the watch events it reacts to. Keep the default; the kind test cluster shortens it. |
| every component that watches the API | `HTTP2_READ_IDLE_TIMEOUT_SECONDS`, `HTTP2_PING_TIMEOUT_SECONDS` (client-go's environment, not flags) | values `timing.apiReadIdleSeconds`, `timing.apiPingTimeoutSeconds`: unset (`30`, `15`) | How fast a component's API client notices a dead connection. Keep the defaults. |
| `boxe-credprovider-aws` | `--sts-endpoint`, `--sts-ca-file` | value `credproviderAws.stsEndpoint`: `https://sts.amazonaws.com` | The STS endpoint, for example a regional one. Every flag: [Credential Providers](./credential-providers.md#boxe-credprovider-aws-flags). |
| | `--sts-duration`, `--refresh-before` | `1h`, `5m` | Lifetime asked of `AssumeRoleWithWebIdentity`, and when cached role credentials are renewed. |
| `boxe-podcert` | `--max-lifetime` | `24h` | Cap on component certificate lifetime (1h to 24h). |
| `boxe-controller` | `--resync` | `30s` | How often every policy's status is recomputed without a change. |
| every Deployment and Job | `nodeSelector`, `tolerations`, `affinity` (not flags) | values `platform.*`: no selector, tolerate the control-plane taint (`kubernetes.io/hostname: boxe-control-plane` on kind) | Where the gateways and controllers run. Never on sandbox nodes. |
| every boxe container | image, `imagePullPolicy` (not flags) | values `image.registry`, `image.tag`, `image.pullPolicy`: `localhost:5001/boxe` (a released chart: its release's registry), the chart's appVersion, `IfNotPresent`; Envoy from `envoy.image` | Where the images come from. |

Metrics listen addresses: `boxe-controller`, `boxe-identity`, `boxe-extproc` and `boxe-ingress-extproc` on `:9091`, the ingress `certs` container on `:9092`, `boxe-node` on `:9465` (the node's address). See [Operations](../guides/operations.md).

## Labels, annotations and taints

Policies select Sandboxes only on pod labels with the prefix `boxe.dev/`. Any other label on a Sandbox pod is ignored by boxe.

### On Sandbox pods and nodes

| Key | Kind, on | Meaning | Set by | Who may set it, and what stops anyone else | Read by |
|---|---|---|---|---|---|
| `boxe.dev/class` | label, on class-made pods (and their SandboxTemplate and agent-sandbox Sandbox pod templates) | The name of the SandboxClass the Sandbox was made from. Policies select a class's Sandboxes on it. | `boxe-controller` writes it into the SandboxTemplate it renders; the agent-sandbox controller copies it onto the Sandbox and pod. | Only those two. Admission policy `boxe-class-label` refuses anyone else adding or changing it on a SandboxTemplate, an agent-sandbox Sandbox or a pod, and everyone setting it in a SandboxClaim's `spec.additionalPodMetadata.labels`. A class's `labels` may not name it (CRD validation). | `EgressPolicy` and `IngressPolicy` selectors (`boxe-egress`, the DNS relay in `boxe-node`, `boxe-ingress`); `boxectl` |
| `boxe.dev/<any>` | label, on class-made pods | A selection label from the class's `labels` (at most 8, each key `boxe.dev/...`). | `boxe-controller`, from the SandboxClass. | Whoever may write SandboxClasses (cluster admins; the install grants no one else). A Sandbox's spec has no field that reaches the pod's labels; a SandboxClaim may add pod labels only in agent-sandbox's allowlisted domain. A hand-written SandboxTemplate's author sets them directly. | Policy selectors, as above |
| `boxe.dev/sandbox` | selection label, never on an object | The Sandbox's name (its identity name), to select exactly one Sandbox. A name over 63 characters gets none. | Derived from the pod's binding by every component that selects policy; no object carries it. | Nobody. Admission policy `boxe-sandbox-label` refuses it on a SandboxTemplate, an agent-sandbox Sandbox, a SandboxClaim's `spec.additionalPodMetadata.labels` or a pod, from anyone; a class's `labels` may not name it (CRD validation); a pod's own value would be ignored. | `EgressPolicy` and `IngressPolicy` selectors (`boxe-egress`, the DNS relay in `boxe-node`, `boxe-ingress`); `boxectl` and a boxe Sandbox's `status.labels` |
| `boxe.dev/team` | label, on Team namespaces, value `"true"` | Marks a Kubernetes namespace as a boxe Team namespace to be fenced by `boxe-controller`. | Cluster admins. | Cluster admins (cluster-scoped `Namespace` write). | `boxe-controller` (fence reconciler); admission policy `boxe-fence-netpol-writers` |
| `boxe.dev/fenced` | label, on fenced Team namespaces and on Sandbox pods, value `"true"` | On a Namespace: `boxe-controller` has written NetworkPolicy `boxe-fence`. On a Pod: selects the pod into `boxe-fence` from creation; ignored by EgressPolicy/IngressPolicy selectors. | On a Namespace: `boxe-controller`. On a Pod: MutatingAdmissionPolicy `boxe-fence-pod-stamp` at `CREATE`. | On a Namespace: only `boxe-controller` (`boxe-fence-namespace-label`). On a Pod: stamped at `CREATE` and immutable on `UPDATE` for everyone (`boxe-fence-pod-label`); a class's `labels` may not name it. | Cilium (`boxe-fence` NetworkPolicy); admission policies `boxe-fence-pod-label` and `boxe-fence-netpol-writers` |
| `boxe.dev/creator` | annotation, on boxe Sandboxes, SandboxClaims, directly created agent-sandbox Sandboxes, and Sandbox pods | The Kubernetes username of whoever created the Sandbox. The `creator` entry of an `IngressPolicy` matches a Person with this username. | The API server, at admission (MutatingAdmissionPolicies in [`boxe-creator.yaml`](../../deploy/charts/boxe/templates/boxe-creator.yaml)): the requesting user. `boxe-controller` copies a boxe Sandbox's stamp onto its claim; the agent-sandbox controller copies it onto the pod. | Nobody chooses it. A request may only name its own user; nobody may change or remove it once set; only the agent-sandbox controller puts it on a pod; a SandboxTemplate may not carry it. Acting for someone else takes Kubernetes impersonation. | `boxe-ingress` (the `creator` match, and which Person is told the precise refusal reason); `boxectl sandbox get` |
| `boxe.dev/sandbox-node` | node label, value `"true"` | The node runs Sandboxes. | The cluster admin, when the node joins. | Cluster admins. `boxe-node` cannot change node labels (admission policy `boxe-node-own-node-taint`). | The scheduler (every class-made pod has `nodeSelector` `boxe.dev/sandbox-node: "true"`); the `boxe-node` DaemonSet's `nodeSelector` |
| `boxe.dev/sandbox-node` | node taint, `boxe.dev/sandbox-node=true:NoSchedule` | Keeps other workloads off sandbox nodes. | The cluster admin, when the node joins. | Cluster admins. | The scheduler. Class-made pods and `boxe-node` tolerate it. A class's `placement.nodeSelector` may not set the label. |
| `boxe.dev/not-enforcing` | node taint, `NoSchedule` | The node's `boxe-node` has no enforcing rule set yet, so no Sandbox may be scheduled there. | The cluster admin, when the node joins; `boxe-node` puts it back whenever it finds its rule set missing or damaged. | `boxe-node` removes it from its own node once its rule set is applied and the node's connectivity check passes. Admission policy `boxe-node-own-node-taint` lets `boxe-node` change only this taint, only on the node its token is bound to. A class may not tolerate it, and no class toleration may be a wildcard. | The scheduler; `boxectl console` |

A node that keeps `boxe.dev/not-enforcing` is not enforcing: read the logs of the `boxe-node` pod on it.

### On boxe's own objects

These are set by boxe on objects in `boxe-system` or cluster-scoped objects it owns. Only cluster admins can write there.

| Key | On | Meaning |
|---|---|---|
| `boxe.dev/credential-client: "true"` | `boxe-egress` pods | The only pods the Credential Providers' NetworkPolicies admit. The RPC also checks the caller's SPIFFE ID, so this narrows reach and is not the only check. |
| `boxe.dev/trust-bundle` | ClusterTrustBundles | Which trust bundle this is: `component-identity`, `sandbox-identity`, `token-issuer` or `egress-mitm`. |
| `boxe.dev/ca-pool`, `boxe.dev/token-key-pool` | Secrets in `boxe-system` | A CA pool or the Sandbox Token signing key pool. |
| `app.kubernetes.io/part-of: boxe` | most boxe objects | Marks boxe's objects. |
| `boxe.boxeai.github.io/schema-sentinel`, `boxe.dev/schema-sentinel`, `boxe.boxeai.github.io/schema-revision` | the schema sentinel policies `boxe-system/boxe-schema-sentinel` and the CRDs | The CRD skew guard. Not settings: leave them as shipped. See [Operations](../guides/operations.md). |
