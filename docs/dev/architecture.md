---
title: Architecture
weight: 2
description: How boxe works inside, component by component, and the rules each one keeps.
---

# Architecture

This page describes how boxe works inside. For what boxe does from a user's point of view, read [the overview](../overview.md); for the guarantees and residual risks, [security](../security.md). Field-level wire formats are in [the contracts](contracts/README.md), which win over this page where they go into more detail. Terms in capitals are defined in [`GLOSSARY.md`](../../GLOSSARY.md).

## 1. What boxe is built from

boxe runs untrusted agent workloads in microVMs on Kubernetes. A Guest may have root, run Docker and run any harness. Everything it sends out is authenticated, policed and credentialed from outside the VM, and real credentials never enter it.

| Taken from | What | How |
|---|---|---|
| [agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox) | Sandbox lifecycle: claims, templates, warm pools | Unmodified, as a backend behind boxe's own `Sandbox` and `SandboxClass` |
| [Kata Containers](https://github.com/kata-containers/kata-containers) | The microVM, as a RuntimeClass | Unmodified |
| [Agent Substrate](https://github.com/agent-substrate/substrate) | The security model: identity held outside the VM, a node-side tunnel, a shared gateway that authenticates by certificate, interception with credential injection | Reimplemented without its scale machinery |
| [ate-gress](https://github.com/ate-tooling/ate-gress) | Method and path matching, the offline policy test tooling | Copied into `internal/pathmatch`, `internal/policy`, `internal/ctl` |
| [cert-manager](https://cert-manager.io) | Issuing and renewing boxe's CA roots | Unmodified, a prerequisite; boxe rotates its signers onto each root |

The design rests on these constraints:

- **The Guest is hostile at all times.** Nothing inside the VM is an enforcement point.
- **No policy-enforcing CNI or service mesh.** Confinement holds with any CNI that gives each pod a veth whose host end is in the node's root network namespace and delivers to it through the kernel's routing or the veth's transmit queue (kind's default CNI, the AWS VPC CNI, Cilium with legacy host routing).
- **One organisation, Teams as namespaces.** Team members are trusted; hard multi-tenancy is not a goal.
- **Tens to low hundreds of concurrent Sandboxes**, cold starts of a few seconds, shared gateways rather than a proxy per Sandbox.
- **Kubernetes 1.37 or later**, where PodCertificateRequest, ClusterTrustBundle and MutatingAdmissionPolicy are GA and on by default.

Not supported: raw TCP and UDP egress, IPv6, protocol-aware rules (MCP, GraphQL), per-program rules, RAM snapshots, VM reuse across Sandboxes, GPU passthrough.

## 2. Components

```
                    ┌──────────────────────── control plane nodes ────────────────────────┐
                    │  agent-sandbox controller      boxe-identity      boxe-controller   │
                    │  boxe-podcert                  credential providers (k8s, aws)      │
                    └──────────────────────────────────────────────────────────────────────┘
   Callers                                                                      Internet / AWS
      │                                                                               ▲
      ▼                                                                               │
┌─────────────┐                                                               ┌──────────────┐
│ boxe-ingress│  Envoy + ext_proc + cert minter         Envoy + ext_proc      │ boxe-egress  │
└──────┬──────┘                                         + cert minter         └──────▲───────┘
       │ mTLS CONNECT                                                                │ mTLS CONNECT,
       │                                                                             │ Sandbox Certificate
┌──────▼──────────────────────── sandbox node (dedicated, tainted) ──────────────────┴───────┐
│  boxe-node (DaemonSet, root network namespace)                                              │
│    nftables per Sandbox interface · Tunnel per Sandbox · DNS relay · ingress delivery       │
│         ▲ host end of the pod's veth                                                        │
│  ┌──────┴───────────────── Kata pod ─────────────────┐                                      │
│  │  microVM                                           │                                     │
│  │    Guest: root, dockerd, harness, anything         │                                     │
│  └────────────────────────────────────────────────────┘                                     │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
```

| Component | Runs as | Role |
|---|---|---|
| `boxe-node` | DaemonSet on sandbox nodes, privileged, host network | Programs nftables on each Sandbox's host-side interface. Runs each Sandbox's Tunnel and DNS relay. Delivers ingress to Sandbox ports. Holds Sandbox Certificates in memory. Removes the node's startup taint. |
| `boxe-egress` | Deployment, 2+ replicas | Stock Envoy, `boxe-extproc` and `boxe-certminter`. `boxe-extproc` is the decision engine, the xDS server that pushes each policy's server-name table into Envoy, and the reader of Envoy's per-connection log, from which it writes decision events for verdicts Envoy makes alone (resuming without loss after a restart). `boxe-certminter` serves interception leaf certificates over SDS. |
| `boxe-ingress` | Deployment, 2+ replicas | Stock Envoy and `boxe-ingress-extproc` as two sidecars: `run` authenticates Callers and applies IngressPolicies; `certs` mints serving certificates per hostname over SDS. Forwards to `boxe-node`. |
| `boxe-identity` | Deployment | Mints Sandbox Certificates and Sandbox Tokens. Serves the token issuer's discovery document and JWKS. Holds the signing keys. |
| `boxe-controller` | Deployment | Renders each `Sandbox` from its `SandboxClass` into agent-sandbox objects and writes its status; writes `Accepted` on classes and both policy kinds; copies the creator stamp onto the claims it creates. |
| `boxe-podcert` | Deployment | Signs component certificates through the PodCertificate API (signer `boxe.dev/component-identity`). |
| `boxe-ca rotate` | CronJob `boxe-ca-rotate`, every minute | Moves each CA pool onto the root cert-manager issues, with overlap, and publishes every boxe ClusterTrustBundle ([CA roots](#ca-roots-and-rotation)). |
| Credential Providers | Deployments | `boxe-credprovider-k8s` reads Kubernetes Secrets of the namespaces its namespace policy grants; `boxe-credprovider-aws` exchanges a Sandbox Token for role credentials. Only providers touch secret stores. |
| `boxectl` | CLI | Tests, explains and lints policy files offline with the gateway's own code; creates and inspects Sandboxes on the user's kubeconfig; serves the local console. |

The gateways and the control plane run on nodes separate from sandbox nodes. Sandbox nodes are dedicated and tainted.

## 3. Identity

There are two tiers.

### Component identity

Every boxe component gets an X.509 certificate from the Kubernetes PodCertificate API, signed by `boxe-podcert`, with SPIFFE ID `spiffe://<trust-domain>/ns/<ns>/sa/<service-account>`. The kubelet requests it and the API server attests it. Each certificate also carries a pod identity extension naming the pod and its node, which is how `boxe-identity` knows which node a `boxe-node` caller runs on. All component-to-component traffic is mTLS with these certificates. See [component certificate](contracts/component-certificate.md).

A Sandbox pod never gets a `podCertificate` volume, because that would put a private key in the Guest. `boxe-podcert` refuses any pod owned by a Sandbox, and the `boxe-sandbox-pod` admission policy refuses the volume.

### Sandbox identity

A Sandbox's SPIFFE ID is `spiffe://<trust-domain>/ns/<namespace>/sandbox/<name>`, after the `SandboxClaim` that binds it. A boxe `Sandbox`'s claim has the Sandbox's own name, so the SPIFFE ID, the audit log and every policy see one name. An agent-sandbox Sandbox created directly without a claim (admins only) is `.../ns/<namespace>/direct/<name>`, so it can never collide with a claim's name.

The name is stable on purpose: a re-created Sandbox of the same name gets the same SPIFFE ID, so IAM trust policies and audit follow the name. The UIDs tell instances apart: the certificate carries the Sandbox's UID, the claim's UID and the pod's UID. How a pod maps to its Sandbox is the [Sandbox binding](contracts/sandbox-binding.md).

Rules that hold everywhere:

- The identity belongs to the Sandbox object, not to the pod or VM. A restarted Sandbox is the same identity with a fresh certificate.
- No private key, certificate or Sandbox Token ever enters the Guest.
- **The Egress Gateway checks the Sandbox's UID and pod UID from the certificate against the live Sandbox on every connection**, so a certificate stops working the moment its Sandbox or pod is replaced, not when it expires.
- An unclaimed warm-pool VM has no identity and no egress. It gains both when a claim binds it.
- Only agent-sandbox's controller may give a pod an owner reference to an agent-sandbox Sandbox, at create or by update (`boxe-sandbox-owner`), so nobody else can write a pod that binds as a Sandbox and takes its identity.

### Sandbox Certificate issuance and renewal

1. `boxe-node` sees a bound Sandbox whose pod runs on its node and generates a key pair.
2. It calls `MintSandboxCertificate` on `boxe-identity` over mTLS.
3. `boxe-identity` checks that the caller is `boxe-node`, that the caller's node (from its own component certificate) is the pod's node, that the pod UID matches, that the pod is bound to a Sandbox with an identity, that the pod runs under an allowed RuntimeClass, and that it is not in `kube-system` or `boxe-system`. It ignores everything in the request but the public key.
4. It returns a certificate valid for one hour carrying the SPIFFE ID and an extension with the namespace, Sandbox name and UID, pod UID, and claim name and UID.

`boxe-node` renews at 90% of the lifetime, measured on the wall clock, so a node that was suspended renews as it wakes. If renewal is refused, that Sandbox's egress stops. Each issue and renewal is recorded as an `events.k8s.io/v1` Event on the Sandbox's pod (SPIFFE ID, serial and expiry only), for the Sandbox status and `boxectl`; nothing enforces on it. See [Sandbox Certificate](contracts/sandbox-certificate.md) and [identity service](contracts/identity-service.md).

### CA roots and rotation

boxe has five CAs, and publishes a sixth bundle, the Guest's ([section 9](#9-tls-interception-and-trust-in-the-guest)): component, Sandbox, token issuer serving, ingress serving and interception (MITM). cert-manager issues each root, self-signed, into a source Secret `<pool>-source`, and renews it with a new key before it expires. No signer reads that Secret. Each signer reads a CA pool Secret (`internal/localca`): one CA signs, every CA in the pool is trusted.

`boxe-ca rotate` (`internal/carotation`), run every minute by a CronJob, keeps each pool in step with its source:

1. A root the pool does not hold joins it, inactive. The ClusterTrustBundle is published with the old and new roots before the pool is written, so no signer ever signs with a root the bundle lacks.
2. After the CA's age-in, long enough for every verifier to load the new bundle, it signs and the previous CA retires.
3. After the age-out, longer than any certificate the retired CA signed, the retired CA leaves the pool and the bundle.

A source that is missing, unparseable, not a self-signed CA, not valid now, has a key that does not match, or (for the ingress serving CA) lacks the exact name constraints, never changes the pool; nor is a pool that cannot be parsed ever overwritten. The rotation job is the only holder of `attest` on boxe's five signer names, so it is the only writer of their bundles.

A Guest's processes load their trust roots at start ([section 9](#9-tls-interception-and-trust-in-the-guest)); the bundle file, the base image's system store and nested containers follow a new root, but a process already running does not. So the interception CA has a long age-in (7 days), and a process older than that fails inspected TLS once the new root signs. The job writes a Warning Event, reason `TrustBundleStale`, on every pod that mounts the interception bundle and started before the new root was published, when it is added and when it signs.

### Sandbox Tokens and the issuer

`boxe-identity` also mints Sandbox Tokens: RS256 JWTs with a `kid`, 5 to 60 minutes, with `sub` set to the Sandbox's SPIFFE ID, a claim with its UIDs, and one audience. Only `boxe-egress` and `boxe-credprovider-aws` may request them, naming the Sandbox by UID, so a re-created Sandbox is refused a token for its predecessor.

The issuer is `https://boxe-identity-issuer.boxe-system.svc` locally, served by `boxe-identity` on its own port with its own serving CA (signer `boxe.dev/token-issuer`). Signing keys rotate by add, activate and retire. For AWS and other outside parties to verify tokens, the discovery document and JWKS must be published at a public HTTPS URL. See [Sandbox Token](contracts/sandbox-token.md).

## 4. Confinement on the node

Kata's default networking mirrors packets between the pod's `eth0` and the VM's TAP device with tc. That bypasses netfilter in the pod's network namespace, and every container of a Kata pod runs inside the VM, so neither pod-namespace rules nor a sidecar can confine a Guest. The host end of the pod's veth, in the node's root network namespace, is the one place the Guest cannot reach and the mirroring does not bypass. boxe enforces there.

### The rule set

`boxe-node` owns one nftables table, `inet boxe`. Its chains are fixed (`ingress_from_pods`, `pod_interface`, `redirect_sandboxes`, `input_from_sandboxes`, `forward_sandboxes`, `output_to_sandboxes`); everything that varies lives in its sets and maps (Sandbox interfaces with their pod IP, Tunnel port and DNS port; node uplinks; exempt interfaces). Every change is one nftables transaction, so a packet never sees a half-applied state. See [node listeners](contracts/node-listeners.md).

| Traffic from a Sandbox's interface | Action |
|---|---|
| Source address is not the pod's IP | Drop |
| TCP, any destination | Sent to this Sandbox's Tunnel listener on the node's address, original destination preserved |
| UDP or TCP port 53 | Sent to this Sandbox's DNS relay on the node's address |
| Everything else (other UDP, ICMP, IPv6) | Drop |
| At the node, anything but a redirected packet to this Sandbox's own listeners or a reply to a connection the node opened | Drop, whatever its connection state |

| Traffic to a Sandbox's interface | Action |
|---|---|
| From `boxe-node`'s ingress delivery socket (socket mark `0x0b0e`), to the pod IP of the Sandbox whose interface it leaves by | Accept |
| Replies to redirected connections | Accept |
| Everything else, including other pods and forwarded traffic | Drop |
| At the interface's egress hook: anything but ARP that the output chain did not accept (a packet a BPF program or tc filter on another device redirected into the interface) | Drop |

| Anything the node sends | Action |
|---|---|
| Source address is a Sandbox's pod IP (a copy of a Sandbox's packet another table made, an IPVS connection on its behalf) | Drop |

- **Standing drop.** All traffic from any pod interface `boxe-node` has not registered is dropped, so there is no window between a pod starting and its rules existing. System pods on sandbox nodes are registered as exempt by namespace. The node's uplinks are named explicitly, because on kind the uplink is itself a veth.
- **Listener address.** The redirection is a destination NAT to the node's own address (`-listener-address`, by default the node's `status.hostIP`) and the Sandbox's port, not an nftables `redirect`: a `redirect` rewrites to the first address of the interface the packet arrived on and drops the packet when that interface has none, and the host end of a pod's veth has none under Cilium and the AWS VPC CNI. The address is part of the table's shape. With no address configured the rule set redirects.
- **Listener ports.** The listener range (default 20000–29999) is closed to every interface that is not a Sandbox's: a Sandbox reaches only its own listeners, and only by redirection.
- **Safety of changes.** A wrong rule cuts the kubelet off and takes down every pod on the node, so each change is one transaction checked against the node's own connectivity.
- **Ownership.** On kernels 6.9 and later the table is built with the nftables flags `owner` and `persist`: only `boxe-node`'s netlink socket can change or delete it, so no other process on the node, root's `nft` included, can replace a rule, set the table dormant, add an element or delete it, and `nft flush ruleset` passes it by. When `boxe-node` exits the table stays, unowned and still enforcing, and the next `boxe-node` rebuilds it. `-table-owner` chooses `auto` (owned when the kernel allows it), `require` (the node stays tainted without it) or `never`.
- **Exact check.** `boxe-node` compares the table in the kernel with the one it builds: the table's flags and owner, every chain's type, hook, priority and policy, every rule expression by expression with its comment (expressions the decoder does not know are counted, so none hides), every set's definition, and no other chain, set, flowtable or named object (counter values are ignored). Elements other than those it applied are a difference too. Any difference taints the node and rebuilds the table in one transaction.
- **Head programs.** On kernels with TCX (6.6 and later) `boxe-node` attaches its own TCX program first on the ingress and egress hooks of every pod veth the standing drop covers (all but uplinks and exempt pods), when the hook lacks it. Neither ever returns `TCX_NEXT`: the kernel stops the TCX chain at the first other verdict and runs the legacy tc hook only after `TCX_NEXT`, so no later TCX program and no tc filter sees a packet. A CNI's tc programs (the AWS VPC CNI's network policy agent puts them on every pod veth) are then unreachable. The ingress program (`boxe_head`) returns `TCX_PASS`, and the packet goes on to the stack and the inet hooks. The egress program (`boxe_to_guest`) is the to-Guest check below. The programs are attached without a BPF link, so they outlive `boxe-node`; `boxe-node` recognises each by the kernel's tag, a hash of its instructions, so a restarted `boxe-node` finds those an earlier one attached and adds no second. A failed attach is logged; the scan then judges the veth without the program. `boxe-node` detaches its programs from a veth it treats as exempt or as an uplink (a system pod's veth can appear before `boxe-node` knows whose it is).
- **To-Guest check.** The forward and output chains see only what the kernel routes into a Sandbox veth. A packet handed to the veth by something else (a BPF program on an uplink, a tunnel device or a CNI's host device calling `bpf_redirect`, a tc `mirred`, a packet socket) passes neither. So the output chain stamps every packet it accepts towards a Sandbox interface: it sets the packet's priority (`skb->priority`) to `0x0b0e0001`. The egress program passes ARP and packets carrying the stamp, whose priority it sets back to 0, and drops everything else. Whatever reaches the veth's egress hook without the output chain's verdict goes no further. The forward chain accepts nothing towards a Sandbox, so it stamps nothing. A veth that is not registered gets no stamp at all: its pod receives only ARP. With the table missing or dormant nothing is stamped, and no Guest receives anything. A packet received from the network or sent by an unprivileged socket has a priority of 0 to 7, so the stamp is only ever set on the node, with `CAP_NET_ADMIN`. The check does not see what never crosses the hook: `bpf_redirect_peer`, which delivers into the pod end of the veth, an XDP redirect into the veth, and a packet socket that bypasses the qdisc layer. Kernels without TCX have no check.
- **Bypass scan.** A few hooks act on a pod's packets before the inet hooks see them with the pod's interface as input: an XDP program, a TCX program ahead of boxe's head program (or any TCX program on a hook without it), a tc `ingress` or `clsact` qdisc unless boxe's programs run first on both TCX hooks, a master device (bridge, bond, VRF), an upper device (macvlan, ipvlan, VLAN, which take the packet under their own name), MPLS input (`net.mpls.conf.<veth>.input`: MPLS forwarding passes no netfilter hook; without module `mpls_router` there is none, and a value that cannot be read counts as on), and a netdev-family or inet ingress chain or flowtable bound to the interface. `boxe-node` looks for each on every pod veth the standing drop covers. On a kernel with TCX, an egress hook that does not have the to-Guest check first (it could not be loaded or attached) counts as one too. Attaching never moves a program already on the hook, so one ahead of the head program stays a bypass. A veth with one is quarantined: set down, which no hook gets past, and marked in its ifalias (`boxe-quarantine …`). `boxe-node` keeps the routes the kernel removed with the link in memory, and records them in the mark too. The node is tainted while any is found, or while the scan fails. When the hook is gone, `boxe-node` scans the veth again just before releasing it (the rule set was applied and checked since the first scan), sets it up, restores its routes and removes the taint. A veth quarantined by an earlier `boxe-node` gets back only the routes in its mark that are host routes in the main table, without a gateway, to an address of a pod on the node that is not registered to another interface: any process with `CAP_NET_ADMIN` can write an ifalias. `boxe-node` never removes another tool's hook. A table owned by another process cannot be rebuilt, so then every such veth is quarantined.
- **Other tables and routing.** Other tables and the node's routes are not compared: no check tells a CNI's rules (kindnet's queues, kube-proxy's marks, the AWS VPC CNI's per-pod rules and connection marks) from a bypass, and iptables-legacy is not visible over nftables' netlink. The rule set stops depending on them instead. Routing chooses only between the input and forward hooks for a Sandbox's packets, and boxe holds both. From a Sandbox's interface the input chain admits only replies to connections the node opened (`ct direction reply`) and packets of connections redirected to that Sandbox's own listeners, so a conntrack helper or expectation another table sets, or a rewrite of an established flow after the redirect, reaches nothing. The output chain drops every packet with a Sandbox's source address, which no packet the node sends has, so a `dup` or `TEE` copy of a Sandbox's packet does not leave. Ingress delivery's socket is bound to the Sandbox's veth (`SO_BINDTODEVICE`), so no route or rule on the delivery mark sends it elsewhere, and the output chain admits the mark only towards that veth's pod IP. What other tables can still do is in [security](../security.md#residual-risks).
- **When it checks.** On every reconcile, on the kernel's change events (anything in `inet boxe`, a chain or flowtable created or deleted in any table, a link changed, a tc qdisc or filter changed), and every 2 seconds (`-table-check`). A TCX program attached through a BPF link sends no event, so only the periodic check finds it. A subscription to the events that breaks is made again, with a backoff from 1 second to 1 minute.
- **When it cannot tell.** A table that cannot be read (a rule the decoder does not know, a dump that fails) is treated as not as built: the node is tainted, the table is deleted and built whole, the bypass scan still runs, and the taint stays until a read succeeds. Uplinks that cannot be found taint the node too; `boxe-node` goes on with the last uplinks it found, or those in the table, and touches nothing when it knows none. Under `-table-owner=auto`, a table built unowned after the kernel refused the flags is tried owned again on every rebuild; the probe that tells an unsupported kernel apart uses a fresh table name each time.
- **Persistence.** Deleting `boxe-node` leaves the rules enforcing; uninstalling removes `inet boxe` from each node explicitly, after `boxe-node` is gone.

Consequences:

- A Sandbox is identified by the interface its packets arrive on, which the Guest cannot forge. The source IP is checked, never trusted for identity.
- The instance metadata service, the kubelet, the Kubernetes API and other pods are unreachable: every TCP connection goes to the Egress Gateway, which has no rule for them.
- Docker containers nested in the Guest leave through the Guest's own interface and are confined identically.
- NetworkPolicy is not relied on. Rendered templates set agent-sandbox's `networkPolicyManagement: Unmanaged`. A CNI that enforces NetworkPolicy with tc programs on the host veth does not apply it to Sandbox pods: the head program skips those programs.
- **NetworkPolicy notice.** `boxe-node` watches NetworkPolicies in every namespace. Every 10 seconds (`-networkpolicy-check`) and on each NetworkPolicy change, it reads, on the veth of each Sandbox pod registered on its node, the TCX programs behind its head program and the tc filters on each side whose TCX hook it heads. For each NetworkPolicy whose `podSelector` selects such a pod with any, it creates a Warning Event regarding the policy (reason `NotAppliedToSandboxes`, reportingController `boxe.dev/boxe-node`, reportingInstance the node, the first such pod as related object) naming the pods and what is skipped. It writes again every 30 minutes while that holds, so the Event stays listed under the policy within the API server's one-hour Event TTL, at once when it holds again after it stopped, and at most 20 per check. Only `boxe-node` sees what its head program skips, so each node reports its own pods: a policy selecting Sandbox pods on three such nodes gets three Events. A Sandbox pod whose veth has nothing behind the head program gives none, nor does a pod that is not a registered Sandbox pod, so boxe's own NetworkPolicies in `boxe-system` never do. A failed read or write is logged and leaves the policy unreported; nothing reads the Event to decide.
- The kubelet cannot open connections into a Sandbox, so Sandbox pods use exec probes only.

### Finding the interface

`boxe-node` finds a Sandbox's host-side interface from the pod's network namespace and interface index, not from any CNI's naming. It asks the CRI for the namespace through the mounted directory `/run/containerd`, not a mount of the socket file: a containerd restart (kata-deploy restarts it at boot) replaces the socket, and a file mount would keep pointing at the deleted one, leaving every Sandbox on the node behind the standing drop.

### Which pods are registered

`boxe-node` registers a Sandbox pod only when all of these hold:

- it is bound to a Sandbox with an identity (an unclaimed warm-pool pod is not; it is registered in place when the claim label `agents.x-k8s.io/claim-uid` appears);
- it runs under one of the install's `sandboxRuntimeClasses`;
- it is not in `kube-system` or `boxe-system`;
- if any container is privileged, the node's CRI runtime reports `privileged_without_host_devices = true` for the pod's RuntimeClass handler. `boxe-node` reads the handler, asks the CRI for its verbose status, and caches the answer for a minute. A runtime that does not report it, an unknown handler, `false` or any error leaves the pod unregistered (reason `privileged_host_devices`). Without that setting, `privileged: true` would expose the host's devices to the VM.

An unregistered pod stays behind the standing drop: no Tunnel, no certificate, no egress.

### Startup taint

Sandbox nodes join with the taint `boxe.dev/not-enforcing:NoSchedule`. `boxe-node` removes it only after its first successful apply and health check, re-checks the table and the pod interfaces on every kernel change event and every 2 seconds, and puts the taint back while the table is missing or not as built, or a pod interface has a bypass. It also keeps the taint, and records a Warning Event `CiliumNotSupported` on the node, while a device named `cilium_host`, `cilium_net` or `cilium_vxlan` exists in the node's network namespace (or it cannot tell), whatever `-node-interfaces` names: Cilium delivers to pods with BPF redirects, and with its eBPF host routing by `bpf_redirect_peer`, which the to-Guest check does not see. Nothing in enforcement changes. The one exception is [Cilium with legacy host routing](#cilium-with-legacy-host-routing). The `boxe-node-own-node-taint` admission policy lets `boxe-node` touch only that taint, on its own node. `boxe-node` cannot start without its component certificate, so a node whose enforcement never came up stays tainted and gets no Sandboxes.

After a reboot nothing re-taints the node before pods restart, so the taint does not order `boxe-node`'s first rule set before a Sandbox's first packet; what holds until a Sandbox is registered is the standing drop.

### Cilium with legacy host routing

With legacy host routing Cilium hands a pod's packets to the kernel's routing and delivers to a pod's veth by `bpf_redirect` into its transmit queue, never by `bpf_redirect_peer`, so every delivery crosses the to-Guest check. With per-endpoint routes the node reaches a pod through the pod's own veth, so the output chain sees and stamps what it accepts. The install says so with `node.cilium: legacyHostRouting` (`-cilium=legacy-host-routing`), and then:

- `boxe-node` does not take the install's word for how Cilium runs. It asks the node's cilium-agent over its API socket (`/var/run/cilium/cilium.sock`, `GET /v1/healthz`), at most every 10 seconds, and removes the taint only while the agent reports host routing `Legacy`. Any other answer, or none (the agent is down or restarting), keeps the node tainted, with the `CiliumNotSupported` Event naming what the agent said.
- Cilium's own veths in the node's namespace (`cilium_host`, `cilium_net`, `lxc_health`) are treated as uplinks: outside the standing drop, the head programs and the bypass scan. They belong to no pod, and Cilium's datapath runs on them.
- Nothing else changes. On a Sandbox's veth boxe's programs run first, so Cilium's programs there (`cil_from_container`, `cil_to_container`) never see a packet: Cilium enforces no policy on a Sandbox pod, and a pod's or another node's packet that Cilium redirects into the veth is dropped by the to-Guest check. The Guest's ARP for its gateway is answered by the node's kernel.

Without per-endpoint routes the node would reach a pod through `cilium_host`, the output chain would stamp nothing, and no Sandbox would receive an answer: that fails closed, so `boxe-node` does not check for it.

### Sandbox pod admission

The `boxe-sandbox-pod` admission policy applies to every pod that is, or claims to be, a Sandbox's: an allowed RuntimeClass, `automountServiceAccountToken: false` and no projected token or pod-certificate volume, exec-only probes and exec or sleep lifecycle hooks, no host namespaces and no hostPath. It reads `sandboxRuntimeClasses` from `boxe-install` and denies when the ConfigMap is missing. It does not police `kube-system` and `boxe-system`, so that the cluster's own pods and boxe's components, which restore `boxe-install`, still start while it is missing; in exchange `boxe-node` and `boxe-identity` refuse any Sandbox pod there. Pods rendered from a `SandboxClass` meet these rules by construction, and the policy still checks them, because the renderer is not trusted to be right. See [Sandbox pod admission](contracts/sandbox-pod-admission.md).

## 5. Egress

### The path of one connection

1. **DNS.** nftables sends every port-53 packet from the Sandbox to its relay, whatever the Guest's resolver says, including Docker's embedded DNS. The relay forwards to the cluster resolvers only names that some rule in the Sandbox's EgressPolicies covers, and answers NXDOMAIN (root SOA, TTL 0) for the rest, so search lists keep working and no denial is cached past a policy change. When the policy cannot be determined, or `boxe-node` cannot prove its view of the API fresh, it answers SERVFAIL for every name. Every answer is a decision event.
2. **Tunnel.** The Guest opens a TCP connection. nftables redirects it to the Sandbox's Tunnel, which opens an mTLS HTTP/2 CONNECT to `boxe-egress` with the Sandbox Certificate and the original IP and port as target. One tunnel stream per Guest connection. See [tunnel to gateway](contracts/tunnel-to-gateway.md).
3. **Authenticate.** The gateway verifies the certificate chain and the UIDs against the live Sandbox, and refuses a Sandbox that no EgressPolicy selects.
4. **Classify.** The gateway reads the first bytes inside the tunnel:
   - TLS with a server name covered by an `https` rule: terminate TLS with a leaf minted for that name (15 minutes), then decide each request;
   - TLS with a server name covered by a `tlsPassthrough` rule: connect and copy bytes, no inspection, no credentials;
   - cleartext HTTP covered by an `http` rule: decide each request;
   - anything else, including TLS without a server name: close.
5. **Decide each request** on host, port, method and path. Paths an upstream could read differently from the matcher (encoded slashes, dot segments, empty segments, non-ASCII) are denied, not normalised.
6. **Inject.** If the matched rule has an effect, the gateway fetches the credential and applies it (section 8).
7. **Connect upstream.** The gateway resolves and dials the policed hostname itself, never the IP address the Guest dialled.

Streaming responses (server-sent events) pass through. WebSocket upgrades are allowed when the handshake request passes policy; frames after it are opaque.

### Envoy details that matter

- **Fixed filter chains, policy only in the matcher.** Chains are selected by nested `filter_chain_matcher`s (transport protocol, then policy ID from filter state, then server name). A policy change re-pushes only the internal listener's matcher over LDS; Envoy applies a matcher-only change in place and keeps open tunnels, whereas changing a chain would drain its connections. Wildcard server names are RE2 regex predicates, because Envoy marks `domain_matcher` as work in progress.
- **Connection-pool key.** Envoy reuses connections to its internal listener, and their filter state belongs to whichever tunnel opened them. Every filter-state value that affects routing or identity (Sandbox identity, policy, dialled authority) is part of the connection-pool key, or one Sandbox's requests could be routed under another tunnel's state.
- **Upstream TLS session resumption is off** on the re-origination cluster (`max_session_keys: 0`). Envoy keeps one session cache per cluster, not per server name, so a CDN that shares ticket keys across names would resume one name's session for another and break every later connection to the second name. Any future upstream cluster with automatic SNI needs the same.
- **No ext_proc mode overrides.** Envoy 1.39.5 ignores ext_proc mode overrides when `allowed_override_modes` is set, so it is not set. The `ext_proc` is headers-only by default and asks for the buffered body only where SigV4 needs it.

### Narrowing resets tunnels

The gateway keeps open tunnels, so a stream that outlives a narrowing of its policy would be re-decided only at its next request, and a passthrough or WebSocket stream never. The Tunnel closes that gap per Sandbox.

`boxe-node` keeps each Sandbox's compiled slots (pattern, leg, port, verdict, audit) and compares them 1 s after the last change to any EgressPolicy or to the Sandbox's labels, and no later than 5 s after the first change of a burst, so constant churn cannot postpone the check. A change is additive when every old slot survives unchanged and no added slot is a Deny or is more specific than an old slot with a different verdict. An additive change resets nothing. Any other change, including a policy turning Invalid, resets every tunnel of that Sandbox with a TCP RST at once (t0), and at t0 + 90 s (`-narrowing-window`) resets the tunnels opened in between, because a gateway replica that has not yet seen the change can admit on its stale view until it judges that view stale, at most its stale-after (30 s) after it lost the API ([Freshness](#freshness)). Each reset is logged and counted (`boxe_node_tunnel_policy_resets_total{phase}`).

There is no maximum connection duration; tunnels idle out after one hour. Slots do not include routes, so a WebSocket survives a narrowing that changes only routes while its host stays inspected.

### Freshness

client-go reports no error when a watch dies with its connection, so every component that decides from its view of the API judges that view's freshness from positive proof (`internal/freshness`): `boxe-node` and both gateways' processors. Each informer's watch counts as established from a successful List or Watch until its channel closes, and a heartbeat GET runs every 10 s with a 5 s timeout: `boxe-node` reads its own Node, a gateway its policy CRD (which its ClusterRole already grants by name). One informer without an established watch for 30 s, or no successful heartbeat for 30 s, makes the view stale. The three timings are flags of all three components (chart values `timing.*`), as is `boxe-node`'s narrowing window; the defaults are these, and only a test cluster changes them ([design decision](design-decisions.md#fail-closed-timings-are-flags-and-only-test-clusters-shorten-them)). A view is stale from start-up until both proofs hold, and fresh again once every watch is re-established and a heartbeat has succeeded since it went stale.

While `boxe-node` is stale (`boxe_node_api_stale` 1, alert `BoxeNodeAPIStale`), the DNS relay answers SERVFAIL for every name and ingress delivery refuses new streams. The rule set is untouched and tunnels continue, because the gateway decides each CONNECT. Once fresh, the narrowing comparison runs against the re-listed policies.

While a gateway is stale (`boxe_egress_api_stale` or `boxe_ingress_api_stale` 1, alert `BoxeGatewayAPIStale`), its readiness fails and it refuses every decision as if its caches were failing: `boxe-egress` every CONNECT and every request on an open tunnel, `boxe-ingress` every request to a Sandbox. Its watches are Pods, Sandboxes, its policy CRD and its policies (`boxe-ingress` also Nodes). The reason names the part that is stale: `policy_unknown` while only the policy watches are not established (the heartbeat succeeding and the identity watches established), `identity_state_unknown` otherwise. So a gateway decides on a view at most stale-after old, whatever its API client notices. `boxe-controller` reads EgressPolicies with the same watcher but no freshness tracker: it only writes status, under the [status guards](#7-the-crd-skew-guard).

## 6. The policy engine

An `EgressPolicy` is namespaced and selects Sandboxes by label in its own namespace. Rules only allow. A Sandbox's effective policy is the union of every policy that selects it; a Sandbox no policy selects has no egress, DNS included. The user-facing semantics (host patterns, verdicts, routes, specificity, Audit mode, conflicts) are in the [EgressPolicy reference](../reference/egresspolicy.md) and the [egress guide](../guides/egress.md). What matters inside:

- **Slots.** Each rule compiles to slots keyed by host pattern, leg (`https`, `http`, `tlsPassthrough`) and port. The most specific matching pattern decides the verdict; routes add up across every rule, of any policy, naming that same slot, and a less specific pattern's routes add nothing.
- **One object per host decision.** Verdicts, routes and credential effects live in one object, so a passthrough rule cannot silently take a host away from route rules.
- **Conflicts reject.** Two rules for the same slot with different credential effects, or `https` against `tlsPassthrough`, reject every policy involved. A rejected policy allows nothing and keeps denying its hosts.
- **Audit relaxes requests, not hosts.** Enforce policies, and rejected policies of either mode, decide first wherever they name any matching pattern on the slot's leg and port; Audit rules decide only where none does. A request an Audit rule's routes would refuse is forwarded without any credential and logged as would-deny.
- **Undeterminable means deny.** The gateway caches policy briefly and denies when it cannot determine it.
- **Status reports, never decides.** `boxe-controller` writes `Accepted` (`True`, or `False` with `Invalid` or `Conflict`) from the gateway's own decode and compile. `Accepted=True` means no conflict among the Sandboxes running now. The gateway rejects and denies by itself.

`boxectl test`, `explain` and `lint` and the console run the same `internal/policy` code offline; for IngressPolicies, `boxectl` runs `internal/ingresspolicy`, the Ingress Gateway's decision code.

## 7. The CRD skew guard

An API server holding an older CRD prunes the fields it does not know, on read and on every write. If a pruned field is one whose absence allows more (`routes`, `paths`, a selector's `matchExpressions`), the policy is served, or stored for good, allowing more than was written, and nothing downstream can tell. These rules prevent that:

- **API rule.** A field whose absence allows more is never added to a released API version; it ships in a new version. Every field of `Sandbox` and `SandboxClass` is shaped so that its absence allows less, held by a unit test over their schemas, so those kinds need no guard.
- **Schema revision.** Until v1alpha1 is released, the EgressPolicy CRD carries the annotation `boxe.boxeai.github.io/schema-revision`, now 7. It is bumped with every widening field, and a unit test holds the bump to a golden list of fields.
- **Non-pruning schemas.** Every object node under `spec` of the EgressPolicy and IngressPolicy CRDs carries `x-kubernetes-preserve-unknown-fields: true` (added by `hack/crd-preserve` in `make generate`; a unit test checks every node). An API server holding such a CRD, or a later one stripped of fields but not of its markers, keeps unknown fields on read and on every write, whoever writes. Known fields are still validated, CEL rules included. So a field the schema does not know is accepted and stored; the components reject such a policy as Invalid and `boxectl lint` reports it.
- **CRD revision guard.** The `boxe-crd-revision` admission policy refuses an update of the EgressPolicy CRD that lowers its revision, removes the annotation or makes it unreadable, so an older, pruning CRD is not applied by accident. A same-revision re-apply and an upgrade pass; a fresh install is not checked; removing the guard or deleting the CRD takes a cluster admin.
- **Older CRD at the gateway.** `boxe-extproc` reads the EgressPolicy CRD (RBAC by name). While its revision is missing, unreadable or lower than its own, every policy is undeterminable and all egress is denied. On every change of the CRD's generation the gateway re-opens its watch, because objects already watched were decoded under the old schema.
- **Schema sentinel and the LIST gate.** Trust in the policy cache rests on data decoded in the same response, not on time. The install creates `boxe-system/boxe-schema-sentinel`, an EgressPolicy that sets every widening field at every schema path where it exists to fixed values defined in Go (`v1alpha1.SchemaSentinel`), and an unknown field `boxeSchemaCanary` at every preserved object node it can reach (`v1alpha1.SchemaCanaryNodes`). Every EgressPolicy LIST is one unpaged request (no `limit`, no `continue`, no streamed WatchList), trusted only if the sentinel and every canary in it are intact; otherwise nothing of it enters the cache, all egress is denied and the gateway lists again with backoff. One response comes from one decoder, so an API server still decoding under an old schema prunes the sentinel along with every policy. The cached sentinel must also stay intact, which catches its deletion or a pruned watch event. A missing sentinel denies all egress until it is re-applied. Only the fields a build knows are checked, so an older gateway runs under a newer sentinel, whose rules are append-only.
- **The sentinel is never a policy.** Every component drops it by namespace and name, and its selector, which requires one key both to exist and not to exist, matches no Sandbox.
- **Strict decoding everywhere.** Every component that decides from or reports on EgressPolicies (`boxe-extproc`, `boxe-controller`, `boxe-node`, the console, `boxectl`) decodes them with `policy.Decode`, never a typed client that would silently drop an unknown field. A misspelled or newer field makes the policy Invalid: the gateway denies its hosts, the DNS relay answers none of them, and the Tunnel counts it as a narrowing.
- **Status writes.** `boxe-controller` writes policy status only from a trusted state (current CRD revision, last LIST passed the gate, cached sentinel intact), and every write is a JSON patch whose first op tests `/spec` against the spec of the trusted LIST, so the API server refuses (422) a write the controller has not yet seen to be unsafe. Otherwise it writes nothing and the conditions go stale; `boxe_egress_policy_crd_schema_outdated`, `boxe_egress_policy_schema_sentinel_invalid` and its log say why.
- **IngressPolicy.** The same guard (`policyschema.Watch`, shared by both gateways and `boxe-controller`) protects IngressPolicies with their own sentinel and canaries. While the IngressPolicy LIST or cached sentinel is not intact, or a watch was opened under an older CRD generation, `boxe-ingress` refuses every resolved request (`ingress_policy_untrusted`) and fails readiness. The IngressPolicy CRD has no revision annotation, so the revision guard does not cover it.
- **Install order.** The CRDs (the chart's `crds/`), then the rest of the chart: settings, components and both sentinels, in Helm's order. Until a sentinel is listed intact its gateway denies everything, so another order only delays traffic.

Not covered: a deliberate downgrade below revision 7 with the guard removed, where third parties' writes prune as before; and a CRD whose markers were removed by hand, where the canaries deny all egress but writes made in that window still prune.

## 8. Credentials

The Guest sends a Placeholder wherever a real credential belongs. The gateway never reads a secret store: it calls a Credential Provider over mTLS with a credential URI and the Sandbox's verified SPIFFE ID, and the provider decides. Every failure denies the request. See [Credential Provider](contracts/credential-provider.md).

### Provider selection

A rule names a credential as `boxe-secret://<provider>/<path>`. The host picks one of the providers the install setting `credentialProviders` selects, as Agent Substrate's `--credential-provider`: `{enabled, name, address, serviceAccount}` objects, read by `boxe-extproc` at start. The gateway pins each provider to the component SPIFFE ID of its service account in `boxe-system`, so no Team can present it; this key is boxe's, because component certificates carry no DNS name. A value that does not parse stops the gateway from starting.

- A host no selected provider serves: 500 `credential_provider_unknown`, no call. A provider called with an RPC it does not serve refuses it.
- A provider refusal is a plain gRPC code, mapped as in Agent Substrate: `UNAVAILABLE` or `DEADLINE_EXCEEDED` (including a down provider or the 4 s timeout) is 503 `credential_unavailable`; every other code is 403 `credential_refused`.

The policy compiler checks only the URI grammar, so a policy never turns Invalid because of the provider selection; `boxectl lint` checks the bundled providers' path shapes. Only the provider interprets the path. Two layers decide who may call a provider: a NetworkPolicy admits its port only from `boxe-system` pods labelled `boxe.dev/credential-client: "true"` (set on `boxe-egress`), and the RPC refuses every identity but `boxe-egress`'s; the RPC check alone suffices where the CNI ignores NetworkPolicy.

### The k8s provider

`boxe-credprovider-k8s` serves `k8s.boxe.dev`, path `<namespace>/<secret>/<key>`. It keeps no copy: it reads the Secret on every call, so a rotated or deleted Secret takes effect on the next request. It serves a Secret only when its namespace policy, as Agent Substrate's, lets the Sandbox's namespace read the Secret's namespace: ConfigMap `boxe-system/boxe-credprovider-k8s-namespace-policy`, written only by cluster admins and read once at start. Grants add up, and one may narrow itself to Secrets with given labels (`secretSelector`). Nothing is granted by default, not even a Team's own namespace; the install ships no policy; a policy that does not parse stops the provider. A missing Secret is refused as permission denied, like an ungranted one.

So writing a policy reaches no Secret by itself.

### Header replacement

`replaceHeaders` (1 to 8 entries of `{header, prefix, credentialUri | sandboxJwt}`) overwrites each named header with `prefix + secret` on requests that matched the rule and carry the header; the Guest's value is discarded unread. Inside the gateway:

- The credential is the one of the rule that allowed the request, after routes, so a denied request never causes a provider call.
- The header is overwritten: every value the Guest sent for it is replaced. `TRACE` and `CONNECT` never receive a credential, even on a rule without routes.
- The served value is cleaned as in Agent Substrate: trailing CR and LF are trimmed, and a value that is then empty or holds a control character is refused (503).
- The gateway does not inspect or rewrite responses and keeps no copy of a value.
- `http` rules take an effect only with `allowCleartextCredential: true`.

### AWS SigV4

`resignAwsSigV4` re-signs the Guest's AWS requests with real credentials:

1. The Guest's SDK signs with placeholder keys.
2. The gateway reads region and service from the credential scope of the Guest's `Authorization` header and checks them against the hostname (standard, FIPS, dual-stack, S3 virtual-hosted and path-style, STS, VPC endpoints). A custom endpoint needs the rule's `endpoint` scope.
3. It fetches credentials (`FetchAWSCredentials`) from the provider the URI names, passing the Sandbox's name and UID from its certificate.
4. It strips the Guest's signature and re-signs as the last step, after every other header change.

For the role flow (`boxe-secret://aws.boxe.dev/role/<role-arn>`), `boxe-credprovider-aws` mints a Sandbox Token with audience `sts.amazonaws.com` and calls `AssumeRoleWithWebIdentity` with the Sandbox's name as session name, refusing names that are not valid session names rather than truncating them. It caches per (Sandbox UID, role) until shortly before expiry, so a re-created Sandbox never receives its predecessor's credentials, and a failed refresh denies rather than serving credentials close to expiry. A trust-policy change reaches a Sandbox at its next refresh, at most 55 minutes later by default. AWS itself checks the token's `sub` against the role's trust policy, so naming another Team's role gets nothing. A trust-policy refusal and a refused token are both `PERMISSION_DENIED`; the provider's log tells them apart. The gateway also caches role credentials, by (role, SPIFFE ID, Sandbox UID), until expiry minus 5 minutes, and evicts them on a refusal.

For static keys, a `k8s.boxe.dev` URI names a Secret with keys `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, served by the k8s provider under the same grant and label. So `boxe-credprovider-aws` reads no Kubernetes object and has no RBAC and no service account token.

| Request | What the gateway does |
|---|---|
| Carries `x-amz-content-sha256` with a hash, `UNSIGNED-PAYLOAD` or `STREAMING-UNSIGNED-PAYLOAD-TRAILER` | Re-signs from headers and streams the body |
| No hash header | Buffers the body up to `--sigv4-body-limit` (default 1 MiB; above it 413 `body_too_large`), hashes it, re-signs |
| Chunk-signed upload (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`) | Refuses |

A request the signer cannot re-sign faithfully gets 400 `sigv4_invalid`. As a backstop, the headers phase strips the Guest's `Authorization`, `X-Amz-Date` and `X-Amz-Security-Token`, so a request whose body phase never runs leaves unsigned. Presigned URLs made in the Guest and SigV4A are not supported. The signer, `internal/sigv4`, is pure and checked against AWS's published test suite and the Go, Python and JavaScript SDKs.

### Sandbox Tokens as credentials

- **`sandboxToken: {audience}`** (sandbox-to-sandbox): only for hosts in the ingress domain and only with the install's ingress audience. `boxe-egress` strips any `boxe-sandbox-token` header the Guest sent, on every request to every destination, mints a 15-minute token (cached per Sandbox until 2 minutes before expiry), attaches exactly one, and sends the request to the `boxe-ingress` Service, trusting only the ingress serving CA, with no client certificate.
- **`sandboxJwt: {audiences, expirationSeconds}`** in a `replaceHeaders` entry: a token for the calling Sandbox in any header, for outside parties that trust the boxe issuer. One audience, 300 to 3600 s; the ingress audience and `sts.amazonaws.com` are refused, and such a rule can never name an ingress hostname. Cached per Sandbox, audience and lifetime until a third of the lifetime is left.

The ingress domain is reserved: any other rule naming it is Invalid and `*` never matches a name in it, so a Guest reaches another Sandbox only through a `sandboxToken` rule. New ingress-domain hostnames are limited per Sandbox (0.1/s, burst 16, per egress replica; refused 429 `ingress_rate_limited`), so one Sandbox cannot make the Ingress Gateway mint certificates without bound.

## 9. TLS interception and trust in the Guest

The interception CA pool lives in Secret `boxe-egress-mitm-ca`, mounted only into `boxe-certminter`, which re-reads it every 30 seconds. Its root is published as ClusterTrustBundle `boxe.dev:egress-mitm:primary` (signer `boxe.dev/egress-mitm`). Mozilla's public roots are published as `boxe.dev:public-roots:mozilla` (signer `boxe.dev/public-roots`) by `hack/public-roots.sh` from a pinned extract; only platform admins may publish to that signer.

- Every Sandbox gets one bundle file, `/etc/boxe/trust/ca-bundle.pem`: the public roots plus the boxe interception roots. The rotation job joins them: on every run it publishes ClusterTrustBundle `boxe.dev:guest-trust:primary` (signer `boxe.dev/guest-trust`) as every certificate of every `boxe.dev/public-roots` bundle plus the interception pool's roots, before the pool is written, so no interception leaf is signed by a root the Guest bundle lacks. Without usable public roots it never publishes one: an existing one keeps its certificates and still gains new interception roots, none is created, and the run fails.
- Container `main` mounts a projected volume of signer `boxe.dev/guest-trust` (`ca-bundle.pem`) and of signer `boxe.dev/egress-mitm` (`boxe-mitm.pem`) at `/etc/boxe/trust`, read-only. No container runs before `main`. Without a Guest bundle the volume cannot be mounted and no Sandbox pod starts. A hand-written template mounts the same volume. boxe guarantees the bundle at start. The kubelet keeps the file current, and with `kata-qemu` a running Guest sees a change within seconds; a process that has loaded its roots keeps what it had.
- Container `main` gets `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `PIP_CERT`, `AWS_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `DENO_CERT`, `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` and `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE`, all pointing at it. Neither a class nor a Sandbox may set these names. Run as root, the base image also installs the interception roots (`boxe-mitm.pem`) into the system store, and a loop in `boxe-guest-init` installs them again within 10 s of the file changing, so the store follows rotations; at `NonRoot` only the variables apply. The source is the same read-only volume, so the store trusts nothing the bundle does not.
- Nested containers get the bundle by default: the base image wraps runc so that every container dockerd or BuildKit starts gets a read-only bind of the trust files at `/dev/boxe` and the trust variables naming `/dev/boxe/ca-bundle.pem`, unless it sets them itself or `BOXE_NESTED_TRUST=off`. A container that mounts anything of its own at or under `/dev/boxe` gets neither, so no variable names a missing bundle. The files bound are `boxe-guest-init`'s copy in `/run/boxe/trust`, mode `0644`: at levels `Root` and `Privileged` every container of the pod runs as UID 0, so the kubelet makes the projected files `0600`, owned by root, and a nested container running as another user could not read them. The same loop that refreshes the system store copies a changed file again within 10 s, by rename; without the copy (the entrypoint replaced) the shim binds `/etc/boxe/trust` itself. The directory is bound, not the file: a file bind would keep the version it was made from, so a running nested container reads the current bundle. This is a convenience, not enforcement: the buildx `docker-container` driver and tools that ignore both the variables and the system store need the bundle passed by hand.
- Clients that pin certificates need a `tlsPassthrough` rule and get no credential.

## 10. Ingress

A Sandbox is reachable only through `boxe-ingress`. Shell and exec stay on the Kubernetes API under RBAC.

Each exposed port has the hostname `<port>-<sandbox>.<namespace>.<ingress-domain>`.

| Caller | Authenticated by |
|---|---|
| Person | The organisation's OIDC login: a browser flow through one login host, `login.<ingress-domain>`, that sets a host-only `__Host-` session cookie per Sandbox hostname, or a bearer token for CLIs. The username is derived as the API server would derive it (same issuer, claim and prefix). A Person's credential is never forwarded to the Guest. |
| Service | mTLS with its component certificate |
| Sandbox | A Sandbox Token attached by the Egress Gateway |

### Path and delivery

The gateway authenticates the Caller, resolves the target Sandbox from the hostname, checks its IngressPolicies, and forwards over mTLS (HTTP/2 CONNECT to `boxe-node:9444`) to the Sandbox's node. `boxe-node` accepts only the Ingress Gateway, re-checks the live binding and UIDs, and dials the Sandbox's port from its marked socket. See [ingress gateway](contracts/ingress-gateway.md) and [ingress delivery](contracts/ingress-delivery.md).

- **Ports.** Only TCP ports the Sandbox's pod declares can be reached, checked by both the gateway and the node. For a class-made Sandbox those are the Sandbox's own `spec.ports`, chosen by its creator. Declaring a port only makes it reachable in principle; an IngressPolicy decides who may reach it, and with none nobody can.
- **Uniform refusals.** Every refusal between Caller authentication and admission is the same `403 not_allowed` on the wire, so a Caller learns nothing about Sandboxes it is not admitted to; the reason is in the decision event. A Person whose username matches the target's creator stamp sees the precise reason.
- **Identity headers.** The gateway strips any Caller-supplied identity headers and sets one header, `boxe-caller`, naming the verified Caller, so applications in the Guest can decide for themselves.
- **Idle limit.** The gateway owns the one idle limit on delivered connections. WebSockets (HTTP/1.1) and server-sent events pass through both gateways without buffering.
- Each delivery is a decision event in `boxe-node`'s `delivery` stage.

### Serving certificates

Serving certificates are minted per hostname, on demand, as 15-minute leaves from a CA name-constrained to the ingress domain (cert-manager issues the root with the constraints, and the rotation job refuses a root without them); `boxe-ingress-extproc certs` refuses to sign with an unconstrained CA. Minting is bounded per replica, so a flood of new names cannot exhaust the gateway: at most 1024 names hold a live leaf at once (`--max-leaves`), and new names are minted at 1/s with a burst of 64 (`--new-name-rate`, `--new-name-burst`). The login host's certificate is minted the same way.

### Creator stamp

The `creator` source in an IngressPolicy rule needs to know who made a Sandbox. Admission stamps annotation `boxe.dev/creator` (the API server's username of the requester) on a boxe `Sandbox`, on a `SandboxClaim` written directly, and on an agent-sandbox Sandbox created directly; agent-sandbox propagates it to the pod. A MutatingAdmissionPolicy fills it in and ValidatingAdmissionPolicies forbid forging, changing or removing it, all inside the API server with no webhook. If the mutating policy is missing, the validating ones refuse the unstamped object.

- Only the agent-sandbox controller may add the stamp where none exists (on a warm-pool Sandbox it adopts for a claim, and on pods).
- `boxe-controller` creates a boxe Sandbox's claim as itself and copies the Sandbox's stamp onto it. It is the only writer allowed to name someone other than itself, and only on a claim that has a controller owner reference to the same-named boxe `Sandbox`. Only `boxe-controller`, at create, may put such an owner reference on a claim, so nobody can plant a claim that the reconciler would take for its own.
- Any other controller that creates claims or agent-sandbox Sandboxes for a user must impersonate that user, so the stamp names the user and the audit log both identities.

See [creator stamp](contracts/creator-stamp.md).

### Sandbox to sandbox

Sandbox A calls `https://8080-b.research.sandboxes.internal/`:

1. A's DNS relay answers only if A's EgressPolicies cover the name.
2. A's Tunnel carries the connection to `boxe-egress` under A's certificate.
3. The Egress Gateway applies A's policy and attaches a Sandbox Token naming A.
4. `boxe-ingress` validates the token and checks B's IngressPolicies for A.
5. `boxe-node` delivers to B's port.

There is no direct pod-to-pod path: all Sandbox TCP goes to the Tunnel, so a connection to another pod or a node gets the Egress Gateway's `not_covered` 403, and other UDP and ICMP are dropped. A2A between agents uses this path; it is HTTP with server-sent events, which both gateways pass.

## 11. Sandboxes and their rendering

### The objects

A `Sandbox` (`sandboxes.boxe.boxeai.github.io`, shortName `box`) is namespaced and made from a `SandboxClass` (cluster-scoped, shortName `boxclass`, written only by platform admins). The class holds typed fields and never a pod template, so an admin cannot give a Sandbox a host path or a probe the node cannot serve, and boxe owns the node-protecting parts of every pod. The Sandbox's name is its identity name (a DNS label, at most 63 characters), its spec is immutable, and it has no lifetime fields. A Sandbox chooses, within its class's bounds, its image, command, args, env (add-only) and resources, and declares its own ports; it sets no labels, annotations, security or policy. Field-level detail is in the [Sandbox](../reference/sandbox.md) and [SandboxClass](../reference/sandboxclass.md) references.

Creating a Sandbox or a SandboxPool of class `x` in namespace `n` needs the verb `use` on `sandboxclasses`, resource name `x`, in `n`. The `boxe-sandbox-class-use` admission policy asks the authorizer as the requesting user, with live groups, so a Role and RoleBinding in the Team's namespace grant it.

### Security levels

What agent code may do to its own Guest is the class's level, chosen by the admin, never by the Sandbox. The levels decide nothing about the node; the rules of section 4 hold at every level, because nothing inside the VM enforces anything.

| Level | Container `main` |
|---|---|
| `NonRoot` (default) | The class's `runAsUser` and `runAsGroup` (default 1000, never 0; also `fsGroup`), `runAsNonRoot`, no privilege escalation, every capability dropped, seccomp `RuntimeDefault` |
| `Root` | UID 0, the runtime's default capabilities plus the class's `addCapabilities` (only additions), seccomp `RuntimeDefault`, not privileged |
| `Privileged` | `privileged: true`, UID 0, seccomp `Unconfined`; registered only where the runtime sets `privileged_without_host_devices` (section 4) |

### Rendering

`boxe-controller` reads the class once, when it first renders the Sandbox's backend, and records the class's name, UID and generation in the status. It checks the Sandbox's choices against the class (`internal/sandboxrender`), renders the pod with the fixed rules of section 4 and the class's level, and creates two objects in the Sandbox's namespace, both named `boxe-<Sandbox UID>` and controlled by the Sandbox:

- a `SandboxTemplate` holding the pod;
- a `SandboxWarmPool` with no replicas that names it.

Then it creates a `SandboxClaim` with the Sandbox's name that names that pool, as itself, with the Sandbox's creator stamp copied into both places a claim carries it and a controller owner reference to the Sandbox by UID. From the empty pool agent-sandbox creates the Sandbox cold. The claim is the backend and the identity anchor, so everything that reads the binding is unchanged.

### Warm starts

A `SandboxPool` (namespaced, shortName `boxpool`) is `{className, replicas}`. `boxe-controller` renders its class with none of a Sandbox's choices (`sandboxrender.PoolSandbox`) into a `SandboxTemplate` and a `SandboxWarmPool` of `replicas`, both named `boxe-<SandboxPool UID>` and controlled by the pool. The template carries `boxe.dev/rendered`, a hash of its spec. The warm pool's update strategy is `Recreate`.

- **The pool follows its class.** It is reconciled on every change to itself, its template, its warm pool and its class, and reads the class live each time. A different render replaces the template's spec; `Recreate` makes agent-sandbox delete the warm VMs whose pod spec differs from it and refuse them to claims. Pod labels are not part of that comparison: at adoption agent-sandbox replaces the VM's pod metadata with the template's current one (plus the claim's), so a warm VM from before a label-only change is selected by the class's current labels once claimed (`TestSandboxPool/label-change-reaches-a-claimed-warm-vm`). A class that is gone or does not render scales the warm pool to zero and sets `Ready=False`. A warm VM is not a Sandbox, so this does not contradict reading a Sandbox's class once.
- **Which Sandboxes claim from it.** A Sandbox whose spec is exactly `{className}` (`sandboxrender.Exact`), with no claim yet, looks for pools of its class in its namespace (first by name). It reads the class live, renders the pool template's hash, and takes the first pool whose template carries that hash and whose warm pool names the template, both controlled by the pool. It never reads a pool's status. It then renders nothing of its own and creates its claim naming the pool's warm pool; agent-sandbox adopts a warm VM or, with none ready, creates one from the pool's template. Any other Sandbox, or no current pool, takes the cold path above.
- **Once claimed.** A claim the Sandbox controls that names a warm pool other than its own marks the Sandbox as pooled: it is never rendered on its own afterwards. If that warm pool is gone before agent-sandbox gave the claim a VM, `boxe-controller` deletes the claim (by UID) and the next reconcile starts again, cold. A claim with a VM is kept: the pool's deletion does not touch it.
- **No identity before the claim.** An unclaimed warm VM is binding state `Unclaimed`, so `boxe-node` gives it no certificate and its traffic no Tunnel. The claim's creator stamp reaches the pod at adoption, as for any warm pool.
- **Only boxe claims from boxe's pools.** `boxe-backend-claim` lets only `boxe-controller` write a claim naming a warm pool called `boxe-…`, and `boxe-backend-warm-pool` lets only it write a warm pool naming a template called `boxe-…`, so the `use` check on the Sandbox (and on the pool) cannot be bypassed by a direct claim, nor by a warm pool of one's own on a rendered template and a claim on that.
- **No adoption.** A template or warm pool named `boxe-<SandboxPool UID>` that the pool does not control is left alone (`BackendNotOwned`), and is never claimed from.

The pool's status (class read, warm pool name, `replicas`, `readyReplicas`, condition `Ready` with reason `Rendered` or the failure) reports; nothing reads it to decide.

Rendering rules:

- Commands, args and env are literal: every `$` is escaped, so the kubelet's `$(VAR)` expansion never applies.
- The pod carries no annotations of the class's or the Sandbox's, so no `io.katacontainers.*` setting can be asked for; the creator stamp reaches the pod through the claim.
- The pod carries `boxe.dev/class: <class>` beside the class's `labels`, boxe's node selector and toleration, and the trust volume. The Sandbox object's own labels and annotations are never copied down.
- A later change to the class, or its deletion, does not touch a Sandbox already rendered. A backend object someone deletes is rendered again against the class as it is then, and the Sandbox fails closed if it no longer fits.
- A Sandbox outside its class gets no backend objects.

Ownership and failure:

- **No adoption.** A same-named claim, template or pool that `boxe-controller` did not create for this Sandbox is left alone, and the Sandbox reports `Failed` (`ClaimNotOwned` or `BackendNotOwned`), so that object survives the Sandbox's deletion.
- **No stamp, no claim.** No claim is made while the controller cannot read the Sandbox's stamp, or the Sandbox has none; a refused create leaves the Sandbox `Failed` with the API server's reason.
- **Deletion.** Deleting the Sandbox deletes the claim, the template and the pool; agent-sandbox then deletes its Sandbox and the pod.
- **One seam.** agent-sandbox's kinds and keys are named only in `internal/sandboxbinding` and `internal/sandboxrender`, and reached only through them and the reconciler (`internal/sandboxreconcile`), so the backend can be replaced without a new API.

### Status

The status reports what the claim, the agent-sandbox Sandbox, the pod, the selecting policies and `boxe-node`'s certificate Events say: phase (`Pending`, `Ready`, `Failed`), the class as read, the conditions `Claimed` and `Ready`, the SPIFFE ID, the binding, the `boxe.dev/` labels, each selecting EgressPolicy and IngressPolicy with its `Accepted` condition, the ingress hostnames and warnings. `Claimed=False` says why there is no claim (`ClassNotFound`, `ClassNotAccepted`, `ImageNotAllowed`, `ResourcesNotAllowed`, `EnvNotAllowed`, `BackendNotOwned`, `BackendRefused`, `ClaimNotOwned`, `CreatorMismatch`, `ClaimRefused`, `NoCreator`, `SandboxUnreadable`). The status reports; it never decides. The gateways and `boxe-node` enforce from their own reads and never read the boxe Sandbox. Status writes are JSON patches that test the object's UID.

### Who selects policy

Policies select Sandboxes by the pod labels the class gives (`boxe.dev/class` and the class's `labels`), and one Sandbox by `boxe.dev/sandbox`, which the [binding](contracts/sandbox-binding.md#selection-labels) derives from the identity name and nobody may set on a pod, a template or a claim (`boxe-sandbox-label`). Only `boxe-controller` may set `boxe.dev/class` on a `SandboxTemplate`, only the agent-sandbox controller on an agent-sandbox Sandbox or a pod, and nobody in a `SandboxClaim`'s `spec.additionalPodMetadata.labels`, which agent-sandbox copies onto the claimed pod (`boxe-class-label`). A directly written claim can only add labels in agent-sandbox's allowlisted domain and cannot choose its policy. So whoever may write a `SandboxClass`, a `SandboxTemplate` or an agent-sandbox `Sandbox` chooses policy, and those are reserved for platform admins; whoever creates a boxe Sandbox or a claim does not.

A hand-written `SandboxTemplate` with its own warm pool and a direct claim, none of them named `boxe-…`, stays the admins' escape hatch; `boxe-sandbox-pod` polices its pods like any other.

## 12. Admission policies

All of them run inside the API server (no webhook) and are in the `boxe` chart (`deploy/charts/boxe/templates/`).

| Policy | Kind | Guards |
|---|---|---|
| `boxe-sandbox-pod` | Validating | Every Sandbox pod: allowed RuntimeClass, no service account token or pod certificate, exec-only probes and hooks, no host namespaces or hostPath |
| `boxe-sandbox-class-use` | Validating | Creating a `Sandbox` or a `SandboxPool` needs `use` on its class in the namespace |
| `boxe-backend-claim` | Validating | Only `boxe-controller` writes a claim naming a warm pool it rendered (`boxe-…`) |
| `boxe-backend-warm-pool` | Validating | Only `boxe-controller` writes a warm pool naming a template it rendered (`boxe-…`) |
| `boxe-sandbox-owner` | Validating | Only agent-sandbox's controller gives a pod an owner reference to an agent-sandbox Sandbox |
| `boxe-class-label` | Validating | Who may set `boxe.dev/class` on templates, agent-sandbox Sandboxes and pods; nobody in a claim's pod labels |
| `boxe-sandbox-label` | Validating | Nobody sets `boxe.dev/sandbox` on templates, agent-sandbox Sandboxes, claims' pod labels or pods |
| `boxe-creator-stamp-boxe-sandbox`, `boxe-creator-stamp-claim`, `boxe-creator-stamp-sandbox` | Mutating | Fill in `boxe.dev/creator` from the requester |
| `boxe-creator-boxe-sandbox`, `boxe-creator-claim`, `boxe-creator-sandbox`, `boxe-creator-template`, `boxe-creator-pod` | Validating | The stamp is present, true and unchanged; only `boxe-controller` copies another's, only onto its own claims; templates carry none; only agent-sandbox stamps pods |
| `boxe-node-own-node-taint` | Validating | `boxe-node` changes only the `boxe.dev/not-enforcing` taint, on its own node |
| `boxe-node-certificate-events` | Validating | Only `boxe-node`, for its own node, creates certificate Events; nobody updates them |
| `boxe-crd-revision` | Validating | No downgrade of the EgressPolicy CRD's schema revision |

## 13. Install settings

The trust domain, ingress domain, ingress audience, allowed Sandbox RuntimeClasses and trust init image live in one immutable ConfigMap, `boxe-system/boxe-install`, applied with the namespace before anything else. Every component reads the keys it needs as required environment variables from it, so a missing key keeps pods from starting and components cannot disagree. It also holds `credentialProviders`, the Credential Providers the Egress Gateway calls (section 8). The k8s provider's grants are not a setting: they are its namespace-policy ConfigMap. Any authenticated user may `get` it, and only it, which is how `boxectl` builds SPIFFE IDs and hostnames. See the [install settings reference](../reference/install-settings.md).

## 14. Observability

- **Decision events.** Every decision is exactly one structured event: accepted and refused tunnels, each inspected or passthrough connection, each request, each DNS answer, each ingress decision and delivery. Each carries the Sandbox identity, the rule that decided, host, method and path, and for credentials the URI, never the value. Events from all gateway replicas and nodes are read together. See [decision event](contracts/decision-event.md) and the [user reference](../reference/decision-events.md).
- **No flooding.** Each Sandbox has an event budget (100/s, burst 1000). Beyond it decisions are still enforced and counted, and the suppressed events are replaced by periodic summaries with counts, so no deny disappears silently.
- **Metrics.** `boxe_decisions_total` by component, stage, decision and reason (never hostnames or Sandbox names as labels), suppression and log-health counters, on `boxe-extproc`, `boxe-ingress-extproc` and `boxe-node`. `boxe-controller` exports `boxe_egress_policies` by state, reason and mode, the skew-guard gauges, and `boxe_sandbox_reconciles_total` by result.
- **Alerts.** Optional Prometheus rules in `deploy/monitoring/prometheus-rules.yaml` cover the ingress minting limits and `boxe-node` freshness; a test holds every metric and label in them to the code. The [operations guide](../guides/operations.md) lists the other conditions worth alerting on.
