---
title: Design decisions
weight: 3
description: The lasting design choices behind boxe, why they were made, and what was rejected.
---

# Design decisions

Each section is one choice that shapes boxe and would look odd without its reason. They describe the design as it stands. A new lasting decision gets a section here in the same commit that builds it; a decision that changes rewrites its section.

## The install is one Helm chart, CRDs in crds/

**Decision.** boxe installs as one Helm chart, `deploy/charts/boxe`, released as `boxe` in `boxe-system` only. The CRDs are in its `crds/` directory; everything else is a template, with the install's choices (settings, images, placement, OIDC for people) as schema-checked values. The gateways' Envoy configuration is plain files in the chart's `envoy/` directory, rendered into their ConfigMaps. The chart is the only source of the install. Its behaviour is tested with `helm-unittest`; Go tests hold the install, as `helm template` renders it, to the code; the kind cluster runs it as a release.

**Why.** Helm is how Kubernetes software is installed, and Flux and Argo CD consume charts directly. A chart can derive what plain manifests forced an operator to keep in step by hand, such as the trust domain in the gateways' Envoy configuration. CRDs belong in `crds/`: Helm establishes them before the templates, so the schema sentinels (policies) install in the same chart, and Helm never deletes them, so uninstalling the release cannot delete every Sandbox and policy.

**Consequences.**
- Helm never upgrades `crds/`. Flux (`crds: CreateReplace`) and Argo CD apply them on every sync; with Helm alone the operator applies them before each upgrade. Components on older CRDs deny all egress (the skew guard), so a forgotten step fails closed.
- `boxe-install` is immutable, so the chart looks it up and refuses an upgrade whose settings differ, before applying anything, naming the keys.
- A Job's pod template is immutable, so each init Job is named by a hash of its spec: the same values keep it, a changed spec replaces it and it runs again.
- The release namespace is fixed: SPIFFE IDs, Secret names and the admission policies name `boxe-system`.
- Flags without a value are changed in a copy of the chart's template, and Envoy settings in a copy of its `envoy/` files.

**Alternatives rejected.**
- A separate CRD chart, so plain `helm upgrade` upgrades the CRDs: a second release to order and keep in step, and its uninstall deletes every user object; GitOps tools already upgrade `crds/`.
- CRDs in `templates/`: the sentinels in the same chart cannot be mapped before the CRDs exist, and uninstalling deletes every user object.
- Init Jobs as Helm hooks: post-install hooks deadlock with `--wait`, since components need the keys; pre-install hooks run before the service accounts and settings they need.
- Keeping kustomize manifests beside the chart: two sources of one install drift.
- Rendering the chart in Go with the Helm SDK for tests: some thirty modules in `go.mod` for what `helm template` and `helm-unittest` do. The cost is that the Go tests read `make render`'s output, which must be rendered again after a chart change.

## The fence: Cilium NetworkPolicy guarded by admission

**Decision.** `boxe-controller` writes one NetworkPolicy (`boxe-fence`) into every Team namespace (`boxe.dev/team: "true"`): pods labelled `boxe.dev/fenced: "true"` may open TCP connections only to `boxe-egress`'s port (`8443`) and accept connections only from `boxe-egress` and `boxe-ingress`. Only after `boxe-fence` is in place does `boxe-controller` set `boxe.dev/fenced: "true"` on the namespace. Four admission policies enforce the boundary inside kube-apiserver: `boxe-fence-pod-stamp` stamps `boxe.dev/fenced: "true"` on every Sandbox pod at `CREATE` (rendered classes, warm pools and directly created agent-sandbox Sandboxes alike), `boxe-fence-pod-label` requires that label and a fenced namespace at `CREATE` and locks `boxe.dev/fenced` immutable on `UPDATE` for every pod, `boxe-fence-netpol-writers` lets only `boxe-controller` write NetworkPolicies or Cilium policy kinds in Team or fenced namespaces (whatever RBAC grants), and `boxe-fence-namespace-label` lets only `boxe-controller` touch `boxe.dev/fenced` on a Namespace. Cilium is the supported CNI, with `socketLB.hostNamespaceOnly=true` (required for ClusterIP Services from Kata VMs) and `endpointRoutes.enabled=true` (required while `boxe-node` runs beside the fence).

**Why.** Relying on Cilium's NetworkPolicy with admission guarding who writes it replaces `boxe-node`'s privileged nftables table, TCX head/to-Guest programs, bypass scan and per-CNI refusal list with a single standard Kubernetes policy primitive. Stamping `boxe.dev/fenced: "true"` at pod creation and forbidding changes on `UPDATE` avoids the relabelling window where a pod runs unfenced while the CNI catches up. Matching `boxe-fence-netpol-writers` on `boxe.dev/fenced: "true"` (which only `boxe-controller` can change) in addition to `boxe.dev/team: "true"` means removing the Team label cannot open the guard. Using `boxe.dev/fenced` instead of `boxe.dev/sandbox` avoids colliding with the derived per-Sandbox policy selection label.

**Consequences.**
- Team namespaces must carry `boxe.dev/team: "true"` (and wait for `boxe-controller` to set `boxe.dev/fenced: "true"`) before Sandbox pods are admitted there. Non-Team namespaces remain untouched.
- While `boxe-node` still runs (before the Guest forwarder and direct ingress land), `boxe-node` DNATs Sandbox redirects to `$HOST_IP` (`boxe-ruleset/v5`), treats Cilium's own host veths (`cilium_host`, `cilium_net`, `lxc_health`) as uplinks, and keeps its TCX head program ahead of `cil_from_container` so Stage 1 Guests without a forwarder still reach their Tunnel. `TestFenceThreatMatrix` removes `boxe-node` and `table inet boxe` on the Guest's node to prove the Cilium fence alone.
- `boxe.dev/fenced` is reserved like `boxe.dev/class` and `boxe.dev/sandbox`: `SandboxClass` refuses it and `sandboxbinding.SelectionLabels` drops it so it never enters EgressPolicy or IngressPolicy selectors.

**Alternatives rejected.**
- Reusing `boxe.dev/sandbox` on pods: it is already the derived per-Sandbox selection label forbidden on pods by `boxe-sandbox-label`.
- Fencing every non-system namespace automatically: blocks unrelated workloads in `default` or other namespaces on a shared cluster from managing their own NetworkPolicies.
- Relying on kindnet for NetworkPolicy: kindnet's policy agent fails open while down and leaks packets at pod start.

## Enforce on the node, at the host end of the pod's interface

**Decision.** `boxe-node` confines each Sandbox with nftables rules keyed on the host end of its pod's veth, in the node's root network namespace, with a standing drop for every unregistered pod interface. Kata is used unmodified.

**Why.** Kata's default networking mirrors packets between the pod's `eth0` and the VM with tc, bypassing netfilter in the pod's namespace, and every container of a Kata pod runs inside the VM. So neither pod-namespace rules nor a sidecar can confine a Guest. The host end of the veth is the one place the Guest cannot reach and the mirroring does not bypass.

**Consequences.**
- Works only with CNIs that give each pod a veth whose host end is in the root namespace (kind's default CNI, the AWS VPC CNI without security groups for pods), and must coexist with the CNI's and kube-proxy's rules.
- A wrong rule takes down the whole node, so every change is one transaction checked against the node's own connectivity.
- The kubelet cannot reach Sandboxes, so Sandbox pods use exec probes only.
- Nested Docker containers are confined like the Guest itself.

**Alternatives rejected.**
- Kata's `l3forwarding` networking model: experimental, IPv4-only, one interface, Rust runtime only. Kept as the fallback.
- Launching the VM from an ordinary pod, as Substrate does: a VM launcher to maintain, and no agent-sandbox RuntimeClass path.
- A NetworkPolicy-enforcing CNI: boxe must not depend on one.

## boxe-node owns its table and quarantines bypassed pod interfaces

**Decision.** `boxe-node` builds `inet boxe` with the nftables flags `owner` and `persist` when the kernel supports them (6.9 and later), compares the whole table with the one it builds on every check, and sets a pod veth down when it finds a hook on it that acts before the inet hooks. It never removes another tool's hook.

**Why.** Comparing rule counts misses a drop replaced by an accept, and no comparison stops a process from changing the table between two checks. An owned table refuses every change from any other netlink socket, root's included, and `persist` keeps it enforcing when `boxe-node` exits; owning it without `persist` would delete it then, so older kernels get an unowned table checked exactly. The table cannot see packets that XDP, tc or TCX redirect, a bridge forwards, or an upper device takes under its own name, and setting the link down is the one action that stops them all, is undone exactly (`boxe-node` keeps the routes it removed) and destroys nobody else's state.

**Consequences.**
- Nobody but `boxe-node` can change the table while it runs. To remove it by hand, stop `boxe-node` first; the threat matrix's `nft` red run does the same.
- On a restart or upgrade the table is unowned until the new `boxe-node` rebuilds it, which it does from scratch, so a change made meanwhile does not survive.
- A table held by another owner cannot be rebuilt, so every pod veth on the node is quarantined.
- CNIs that put XDP programs on pod veths, or TCX programs ahead of boxe's head program, cannot run on sandbox nodes: boxe cannot tell a program that passes packets on from one that redirects them. tc programs behind the head program are allowed (see the next decision).
- Bridge-based CNIs (Flannel's `cni0`, the `bridge` plugin) and Docker's `docker0` enslave pod veths to a bridge, so they cannot run on sandbox nodes either.
- A quarantine mark is an ifalias, which any process with `CAP_NET_ADMIN` can write. It only marks the veth; the routes a release restores come from `boxe-node`'s memory, and after a restart only the host routes to the pod's own address are taken from the mark.
- google/nftables gained the table flags after its last release, so `go.mod` pins a commit on its main branch.

**Alternatives rejected.**
- eBPF (tc, TCX, XDP) in place of nftables: the hooks are per interface, so a new pod veth would be open until boxe attached to it, where the nftables standing drop holds from its first packet; redirection and conntrack would have to be rebuilt; and root can detach a program as easily as it can edit a table.
- Removing the hook found: it breaks the tool that put it there, and may be wrong.
- An allowlist of programs: names can be spoofed, and the program's behaviour is what matters.
- A flag that turns the check off for red runs: a switch to disable confinement in every install.

## boxe-node heads each pod veth's TCX chain

**Decision.** On kernels with TCX (6.6 and later), `boxe-node` attaches its own program first on the TCX ingress and egress hooks of every pod veth it covers. Neither program ever returns `TCX_NEXT`: the ingress one returns `TCX_PASS`, the egress one passes or drops (the next decision). The bypass scan then accepts a tc qdisc, and TCX programs behind the head program, since no packet reaches them; it still quarantines a veth with any program ahead of the head program, and every hook that acts before TCX (XDP, a master or upper device, an nftables device hook). On older kernels a tc qdisc stays a bypass.

**Why.** The AWS VPC CNI's network policy agent attaches its tc programs to every pod veth on every CNI ADD, whether or not a NetworkPolicy selects the pod, and it runs in every `aws-node` pod, so it cannot be turned off for a node pool. Without the head program every Sandbox on such a node was quarantined. The kernel runs the legacy tc hook only when the TCX chain returns `TCX_NEXT`, so a program that is first and returns `TCX_PASS` makes everything behind it unreachable, whatever it does.

**Consequences.**
- NetworkPolicy does not apply to Sandbox pods on a CNI that enforces it with tc or appended TCX programs. boxe's policies replace it there. `boxe-node` writes a Warning Event on each NetworkPolicy that selects a Sandbox pod whose veth has programs behind its head program: it alone sees what the head program skips, so the Event is written per node and only where it is true, not cluster-wide for every NetworkPolicy that selects a Sandbox pod.
- The head program is first only until another program attaches with `BPF_F_BEFORE`. `boxe-node` does not move itself back ahead: the veth is quarantined until that program is gone. A TCX attach sends no kernel event, so that is found by the 2-second check.
- Between a veth's creation and the attach, the CNI's tc programs run. They see packets before the inet hooks for that time, as before.
- The head program outlives `boxe-node` (it is attached without a BPF link), so a restart leaves no gap. It stays on the veths of pods that outlive an uninstall.
- The programs make a pod unreachable where nothing is stamped for it, so `boxe-node` detaches them from exempt pods' veths and uplinks.
- Cilium is not supported. It attaches at the tail of the TCX chain, behind the head program, but with eBPF host routing it delivers to pods by `bpf_redirect_peer`, which no hook on the veth's host end sees, so `boxe-node` keeps a node with Cilium's devices tainted.

**Alternatives rejected.**
- Trusting known programs by name or pin path: tied to one CNI, broken when it renames its programs, and the agent's programs can redirect (its TCP-reset-on-deny path calls `bpf_redirect`), behind a runtime flag.
- Analysing a program's bytecode to prove it only filters: the agent's programs carry that redirect even when the flag is off, so they would be refused.
- Moving the head program back ahead of a program that took its place: a race with whoever attached it, and that program ran meanwhile.

## The veth's egress hook passes only what the output chain stamped

**Decision.** The output chain of `inet boxe` sets the packet priority `0x0b0e0001` on every packet it accepts towards a Sandbox interface, and `boxe-node`'s program on the egress hook of each pod veth passes only ARP and packets with that priority. A veth whose egress hook cannot hold the program is quarantined. Cilium stays refused by its device names.

**Why.** The inbound drop was two netfilter chains, which see only packets the kernel routes. A CNI with a BPF datapath hands packets to a pod's veth from its own devices, past both: with Cilium, the host of a Guest's node could read a port in the Guest, and other nodes' packets reached it. The veth's egress hook is the one place every packet sent through the veth's queue crosses, whoever sent it, and boxe already holds it. A stamp ties that hook to the rule set's verdict without a second copy of the rules in BPF: nftables decides, the hook only asks whether it decided.

**Consequences.**
- Inbound confinement no longer depends on the CNI routing through the kernel, for every delivery that crosses the hook.
- A pod `boxe-node` has not registered receives nothing but ARP, and with the table gone no pod on the node whose veth has the program receives anything. A non-system pod that outlives an uninstall has no inbound traffic until it is recreated.
- A failed attach of the egress program used to be logged only; it now quarantines the veth. The check is the last thing between a redirect and the Guest, so a veth without it is not known to be confined.
- An upgrade replaces the earlier pass-only egress program in place. An older `boxe-node` started afterwards attaches its pass-only program ahead of the check and behaves as it did.
- The priority is reset to 0 at the hook, so a qdisc on the veth never classifies by the stamp.
- Not covered: `bpf_redirect_peer`, XDP redirects into the veth, packet sockets that bypass the qdisc, ARP, and kernels without TCX. Root on the node can set the stamp, as it can the delivery mark.

**Alternatives rejected.**
- The packet mark as the stamp: its 32 bits are shared with kube-proxy and the CNI, and a redirecting datapath writes them (Cilium uses all 32), so a redirected packet could carry the bit and a legitimate one could lose it. Nothing in the CNIs boxe runs with writes the priority.
- Re-implementing the output chain's decision in the BPF program (conntrack lookups, the delivery mark, the per-interface address): two rule sets to keep equal, and conntrack from BPF needs kernel type information the bare program does without.
- Detecting redirecting programs on other devices instead of dropping what they deliver: boxe cannot tell from a program whether it redirects, and a CNI may run without ever doing so to a Sandbox.
- Dropping the Cilium refusal now that redirects are checked: the refusal covers the peer redirect, which the check cannot see.
- A check on the pod end of the veth, which the peer redirect does cross: the stamp does not survive the crossing (the kernel clears mark and priority between namespaces), and the pod's namespace is where Kata's own tc mirroring lives.

## Gateways are Envoy with a Go ext_proc

**Decision.** Both gateways are stock Envoy with Go sidecars: an `ext_proc` for decisions, a certificate minter over SDS, and, for egress, an xDS server that pushes each policy's server-name table into Envoy's listener matcher.

**Why.** The most dangerous bugs in an intercepting proxy are HTTP parsing disagreements with the upstream, and Envoy's codec is hardened against them. ate-gress is already an Envoy `ext_proc` with a fuzzed path matcher and test tooling, and Substrate's Apache-2.0 egress gateway can be forked.

**Consequences.**
- Envoy does not remove the hard part: authentication, policy, credential fetching and SigV4 signing all live in Go.
- Filter chains stay fixed and only the matcher changes with policy, because Envoy applies a matcher-only change in place and keeps open tunnels.
- Every filter-state value that affects routing or identity must be in the connection-pool key, or connections opened by one tunnel serve another.
- SigV4 for services that send no payload hash needs the body, so the `ext_proc` asks for a buffered body for those requests, with a cap.
- The Envoy version is pinned; wildcard server names use regex predicates rather than Envoy's work-in-progress `domain_matcher`.
- Only the egress server-name table is dynamic (the internal listener `mitm_listener`, over LDS). Everything else is a static bootstrap, so the listeners and their fail-closed `ext_proc` exist whenever Envoy runs.

**Alternatives rejected.**
- A single Go proxy: fewer parts, but its HTTP parser would be the weak point.
- Substrate's Rust dynamic module for chain selection: nested `filter_chain_matcher`s do the same on stock Envoy.
- Every listener and cluster over xDS from the sidecars: it moves the static configuration into Go without removing the bootstrap, leaves no listener (and no `extproc_unavailable` decision event) when a sidecar is down as Envoy starts, and a state-of-the-world LDS push carrying the `egress` listener risks draining every tunnel on a policy change.
- A bootstrap embedded in the sidecar image and written by an init container: an init container per gateway, and Envoy settings such as the idle timeouts no longer in the chart.

## Substrate's identity model, not SPIRE

**Decision.** Identities are SPIFFE-shaped, but there is no SPIRE. Components get certificates from the Kubernetes PodCertificate API through boxe's own signer; `boxe-identity` mints Sandbox Certificates and Sandbox Tokens and serves the issuer's discovery document.

**Why.** No SPIRE server and agents to operate, and the issuance checks (is this pod on the calling node, do the UIDs match) stay in code boxe controls.

**Consequences.**
- Kubernetes 1.37 is the floor: PodCertificateRequest and ClusterTrustBundle are GA there and need no feature gates.
- boxe owns its token signing keys, their rotation, and the JWKS that AWS reads. Its CA roots come from cert-manager ([below](#ca-roots-come-from-cert-manager-boxe-rotates-its-signers-onto-them)).
- No SPIFFE federation or Workload API; nothing in the Guest ever needs one.

**Alternatives rejected.**
- SPIRE: another stateful system to run, for checks boxe has to customise anyway.
- `podCertificate` volumes for Sandboxes: they would put a private key in the Guest.

## CA roots come from cert-manager; boxe rotates its signers onto them

**Decision.** cert-manager is a prerequisite. It issues and renews each of boxe's five CA roots into a source Secret. The signers never read those: each reads a CA pool, which the CronJob `boxe-ca-rotate` keeps in step with the source by overlapping rotation (a new root is trusted for an age-in before it signs; a retired one stays trusted for an age-out). The leaves themselves are still minted by boxe, per request.

**Why.** cert-manager is the standard way a Kubernetes install gets and renews a CA, and it gives operators the tools they already know (`cmctl renew`, its status and metrics). It cannot mint boxe's leaves: component certificates come from the PodCertificate API with a pod identity extension, Sandbox Certificates need per-request checks and keys that never touch storage, and interception and ingress leaves are minted on demand in the gateways. Renewing in place, as cert-manager does, would have signers use a new root before verifiers trust it; the pool's overlap prevents that.

**Consequences.**
- The install needs cert-manager 1.17 or later (the ingress root's name constraints are on by default from 1.17).
- One CronJob holds `attest` on boxe's signer names and writes every boxe ClusterTrustBundle; the signers hold no write access to Secrets or bundles. It runs every minute, so a step lands up to a minute after its time.
- A Guest's processes load their trust at start ([below](#a-guests-trust-bundle-is-one-clustertrustbundle-joined-by-the-rotation-job)), so the interception CA's age-in is 7 days and a process older than that, when a new root signs, fails inspected TLS until it restarts or the Sandbox is recreated. Such pods get a `TrustBundleStale` Warning Event when the root is added and when it signs.
- The Sandbox Token signing keys and the People session key are not certificates: init Jobs still create them.

**Alternatives rejected.**
- Signers reading cert-manager's Secret directly: they would sign with a new root the moment it is renewed, before any verifier trusts it.
- Rotation inside each signer: `boxe-egress` and `boxe-ingress` read their CA from a mounted file and have no Secret API access; giving them write access to their own CA Secret widens what a gateway compromise reaches.
- trust-manager for the bundles: its `Bundle` writes ConfigMaps and Secrets, not ClusterTrustBundles, which boxe's pods project.
- cert-manager as optional, beside boxe's own CA creation: two paths to keep and test for one job.

## A Guest's trust bundle is one ClusterTrustBundle, joined by the rotation job

**Decision.** A Guest trusts one file, `/etc/boxe/trust/ca-bundle.pem`: the public roots plus boxe's interception roots. `boxe-ca-rotate` joins them: on every run it reads every ClusterTrustBundle of signer `boxe.dev/public-roots`, adds the roots of the interception pool, and publishes the result as `boxe.dev:guest-trust:primary` (signer `boxe.dev/guest-trust`). Container `main` mounts a projected volume of that signer, with the interception roots alone beside it as `boxe-mitm.pem`. No container runs before `main`.

**Why.** Start-up time. A projected volume takes one signer per file, so joining two bundles in the pod needed an init container, and the kubelet took about two seconds to notice it had exited and start the next container: a quarter of a cold start on the test cluster. Joined once in the cluster, the bundle costs a Sandbox nothing. The rotation job is the publisher because it already writes every boxe bundle and already decides which interception roots a Guest must trust; whoever controls it could already add a root to every Guest through `boxe.dev/egress-mitm`, so the new signer gives it no new power.

**Consequences.**
- Public roots reach Guests through the rotation job: a change to a `boxe.dev/public-roots` bundle is in the Guest bundle after the next run. That signer stays the platform admins'; boxe only reads it.
- The job never publishes a Guest bundle without public roots. When they are missing, empty or unreadable, the Guest bundle keeps its certificates and still gains every root the interception pool gains, and the run fails. With no Guest bundle, no Sandbox pod starts.
- The Guest bundle is published before the interception pool is written, as the CA's own bundle is, so no certificate is signed by a root the Guest bundle lacks.
- boxe guarantees the bundle at start. The kubelet keeps the file current, and with `kata-qemu` a running Guest sees a change within seconds, but whether it does depends on how the runtime shares volumes. The base image's system store and nested containers follow the file, but a process that has loaded its roots keeps what it had. So the interception CA keeps its 7-day age-in and the `TrustBundleStale` warning.
- A mistake in the public roots reaches running Sandboxes, not only new ones.
- The trust files are readable by root only at levels `Root` and `Privileged`. The kubelet makes a ClusterTrustBundle file `0600`, owned by that user, whenever every container of the pod runs as one UID, whatever the volume's `defaultMode`, and `main` runs as UID 0 there. So the base image's `boxe-guest-init` keeps a copy readable by every user in `/run/boxe/trust`, copied again within 10 s of a change, and its runc shim binds that copy into nested containers, which may run as any user. The copy holds the same public certificates; root in the Guest, who could already change it, controls dockerd and every nested container anyway.
- No install setting names an init image. A hand-written template mounts the same volume.

**Alternatives rejected.**
- Keeping the init container: its cost is the kubelet's, not the join's, and nothing boxe controls shortens it.
- A sidecar that keeps joining: one more process in every Guest for a file that changes a few times a year, and `main` would still wait for it to start.
- Joining in the image's entrypoint: a Sandbox's `command` replaces the entrypoint, and a class may allow any image.
- Making the trust files readable to all at the volume, for nested containers: `defaultMode` does not count once the kubelet chooses `0600`, and avoiding that means either no fixed UID for `main` at levels `Root` and `Privileged` (the image's user would decide) or a container that runs as another UID, which is what dropping the init container removed.
- Two files and `SSL_CERT_DIR`: most of the trust variables take one file.
- The admins' public-roots bundle carrying boxe's root: every rotation would need the admins' hand.
- `boxe-controller` publishing the bundle: a second holder of `attest`, and a second writer of boxe bundles.
- A ConfigMap per namespace: writable by whoever may write ConfigMaps in the Team's namespace, and one object per namespace to keep in step.

## Identity follows the name; UIDs tell instances apart

**Decision.** A Sandbox's SPIFFE ID is built from its namespace and name (`.../ns/<ns>/sandbox/<name>`), and the Sandbox Certificate also carries the Sandbox's, claim's and pod's UIDs, which the Egress Gateway checks against the live objects on every connection.

**Why.** IAM trust policies and audit logs are written by people, who name Sandboxes, not generated warm-pool names or UIDs. The UID check makes a certificate useless the moment its Sandbox or pod is replaced, rather than when it expires; Substrate documents this check but does not perform it.

**Consequences.**
- A re-created Sandbox of the same name matches the same trust policies; that is intended.
- Caches of credentials and tokens are keyed by Sandbox UID, so a re-created Sandbox never inherits its predecessor's.
- An unclaimed warm-pool VM, a SandboxPool's included, has no identity and no egress.

**Alternatives rejected.**
- Identity by pod or VM: changes on every restart, and warm pods have meaningless names.
- Identity by UID alone: unreadable in IAM policies and audit.

## One EgressPolicy holds hosts, routes and credentials

**Decision.** One namespaced `EgressPolicy` carries the host verdict, the method and path routes and the credential effect together, selects Sandboxes by label, and combines with other policies as a union of allow rules. Rules that cannot be merged reject the policies involved and deny the host.

**Why.** With separate objects for host verdicts and routes (Substrate plus ate-gress), a passthrough rule in one silently removes a host from the other. One object makes every decision about a host visible in one place.

**Consequences.**
- ate-gress's matcher and route compiler are copied into boxe, not imported: its packages are internal and written against its own types. Copied files carry their source header and are listed in `NOTICE`; a fix in either copy is carried to the other by hand.
- Conflicting rules for one host (different credentials, or inspect against passthrough) are rejected, not merged.
- Whoever chooses a Sandbox's labels chooses its policy. That is acceptable because Team members are trusted and labels come only from admin-written classes and templates.

**Alternatives rejected.**
- Substrate's `EgressPolicy` plus ate-gress's `EgressRoutePolicy`: the gap above.
- A separate credential binding object: a second object deciding what leaves a Sandbox, with the same gap.

## Credentials are named by URI and resolved by pluggable providers

**Decision.** A rule names a credential as `boxe-secret://<provider>/<path>`. The host picks a provider the install selects; the gateway calls it over mTLS with the URI and the Sandbox's verified SPIFFE ID, and the provider decides by its own default-deny policy. The bundled `k8s` provider requires an admin's grant for the Sandbox's namespace. The provider API, the refusal codes and the gateway's handling of them follow Agent Substrate: a refusal is a plain gRPC code, the gateway answers 403 or 503 by it, and trims trailing CR and LF from a served value.

**Why.** Naming Secrets directly in the API means every new secret store changes the API and the gateway, and the access rule lives invisibly in code. URIs let stores plug in, and make access a visible admin decision. Matching Substrate keeps one model to learn and lets a Substrate provider port with a rename; finer refusal reasons, a per-Secret opt-in label and stricter value checks were each extra surface that the grant and the codes already cover.

**Consequences.**
- Writing a policy reaches no Secret by itself, not even in its own namespace: it needs the grant. A grant covers every Secret of the granted namespace, so Secrets no Sandbox should use stay out of granted namespaces.
- A refusal says only 403 or 503 and the provider's message in the gateway's log; there is no stable reason per failure.
- Vault or a cloud secret manager plugs in as a provider, with no gateway or API change.
- A URI naming no selected provider fails closed (500).

**Alternatives rejected.**
- Keep naming Secrets, add providers by name: every store needs an API field, and access stays invisible.
- A `CredentialBinding` object joined with the policy at the gateway: two objects disagreeing about one host again.

## Providers are an install setting and grants a ConfigMap, as in Agent Substrate

**Decision.** The Egress Gateway calls the providers the install setting `credentialProviders` selects: Substrate's `--credential-provider` objects `{enabled, name, address}`, read at start, plus `serviceAccount`, the provider's service account in `boxe-system` that the gateway pins. The k8s provider's grants are Substrate's namespace policy, a ConfigMap of `{namespace, allowedNamespaces, secretSelector}` entries that the install does not ship and the provider reads once at start. There are no CRDs for either.

**Why.** Credential injection follows Agent Substrate, and Substrate keeps both out of its API. Either change is rare and made by a cluster admin, so a restart is an acceptable price for one model to learn and no status controller or watch to run. `serviceAccount` is the one addition: boxe pins a provider by SPIFFE ID because its component certificates carry no DNS name for a TLS server name check.

**Consequences.**
- No Team can select a provider or grant itself a Secret namespace: both live in `boxe-system`, where no boxe component, and only cluster admins, may write ConfigMaps.
- A change applies after a restart: `boxe-egress` for the providers, `boxe-credprovider-k8s` for the grants. A revocation takes effect only then.
- A value that does not parse stops the component from starting, so a typo never grants more. There is no status object: the component's log says what it loaded.
- Re-applying the install never touches the namespace policy, which it does not ship. With no ConfigMap nothing is granted.
- A provider has no declared RPC list: one called with an RPC it does not serve refuses it (403).

**Alternatives rejected.**
- `CredentialProvider` and `CredentialGrant` CRDs, watched live with an `Accepted` status: more API, a status controller and watch failure modes, for changes that are rare and admin-only.
- Namespaced objects: a Team could select a provider or grant itself access.

## boxe owns its resource API as CRDs

**Decision.** Everything boxe offers is a CRD in `boxe.boxeai.github.io`: `Sandbox`, `SandboxClass`, `EgressPolicy`, `IngressPolicy`. There is no aggregated API server and no store of boxe's own. Platforms build on these kinds, never on agent-sandbox's.

**Why.** Platforms need a stable API that does not tie them to agent-sandbox. Kubernetes already provides storage, watches, RBAC and audit.

**Consequences.**
- agent-sandbox is a backend reached only through `internal/sandboxbinding`, `internal/sandboxrender` and the reconciler, so it can be replaced without a new API.
- Every field of a new kind is shaped so that its absence allows less, held by a unit test, so those kinds need no skew guard.
- A Sandbox's spec sets nothing that chooses policy, so a second name for the same identity cannot widen anything.

**Alternatives rejected.**
- A custom API server: a new stateful component and a second source of truth, for nothing CRDs cannot do.
- Platforms writing `SandboxClaim`s directly: ties them to agent-sandbox.
- A `sandboxNames` selector field on policies: its absence widens the selection.

## `boxectl` is the front door, on the user's own credentials

**Decision.** `boxectl sandbox create` writes a boxe `Sandbox` as the user and waits until boxe has wired it (bound, certificate issued, policies listed with their `Accepted` state). `get`, `list`, `shell` and `exec` work on the same summary. The policy commands stay offline.

**Why.** Getting a working Sandbox otherwise means knowing several projects' objects, and nothing says whether the Sandbox can reach anything. Doing it in the client, with the user's kubeconfig, needs no server and no impersonation: the creator stamp and the audit log name the user.

**Consequences.**
- The summary is read from Kubernetes, so it is only as fresh as those objects. It reports and never decides.
- A directly written `SandboxClaim` still works and `boxectl` still reads, enters and deletes it.

**Alternatives rejected.**
- A boxe server that creates Sandboxes for users: it would have to impersonate them and keep state.

## The console is a local web UI

**Decision.** `boxectl console` serves a web UI on `127.0.0.1` from the `boxectl` process, with the user's kubeconfig. It writes what the user could write with `kubectl` or `boxectl`, follows the components' decision events, and decides nothing: explanations and lint use the gateway's own code.

**Why.** Checking boxe by hand means many `kubectl` calls across objects and pod logs; one page shows Sandboxes, policies, credentials and live decisions together, without a new component.

**Consequences.**
- RBAC decides; the UI disables what a `SelfSubjectAccessReview` refuses.
- A local server holding credentials is a target for other pages: it listens on loopback only, refuses foreign `Host` headers, needs a per-run token held in an `HttpOnly`, `SameSite=Strict` cookie and a custom header on every write, and answers no CORS.
- Secrets are watched as metadata only; their data is never read.
- The UI is React and TypeScript built with Vite; the built files are committed and embedded, so building `boxectl` needs no Node.

**Alternatives rejected.**
- An in-cluster console behind the Ingress Gateway: a server that impersonates users, with its own threat model.
- A terminal UI: the editors, request feed and explain trace fit a page better.
- Plain JavaScript modules: too little for editors with live validation.

## Sandboxes are made from admin classes, never from a pod template

**Decision.** A `Sandbox` names a cluster-scoped, admin-only `SandboxClass` that holds typed fields (RuntimeClass, image default and allowlist, size and maximum, security level, labels, env, disk, readiness command, placement) and no pod template. A Sandbox may choose image, command, args, env and resources within the class's bounds and declares its own ports; nothing else. A namespace may use a class only where RBAC grants the verb `use` on it.

**Why.** What a class fixes (runtime, placement, registries, size) is cluster business, which Kubernetes models as a cluster-scoped `*Class`. Typed fields let boxe own every node-protecting part of the pod. The `use` grant keeps a cluster-scoped class from being open to every namespace without a selector field whose absence would match everything.

**Consequences.**
- The security level (`NonRoot`, `Root`, `Privileged`) is the admin's, and governs only the Guest, because nothing in the VM enforces anything.
- The Sandbox's spec is immutable and the class is read once, at first render; a later class change does not touch running Sandboxes.
- Class labels, not the Sandbox, decide which policies select it.
- A Sandbox's creator decides which of its ports may receive ingress; an IngressPolicy decides who.

**Alternatives rejected.**
- A namespaced boxe template kind: lets a Team choose runtime and placement, or needs a third level above it.
- Keeping a pod template beside the class: two ways to make a Sandbox.
- Open classes for every namespace: not fail-closed.

## The claim stays the backend; the controller never adopts

**Decision.** `boxe-controller` renders each Sandbox into a `SandboxTemplate` and an empty `SandboxWarmPool`, both owned by the Sandbox, and a same-named `SandboxClaim` it owns. It never adopts an object it did not create for that Sandbox.

**Why.** The claim is what agent-sandbox binds and what identity already rests on, so keeping it leaves the binding, the SPIFFE ID and every reader unchanged. Refusing to adopt means nobody can pre-plant an object that the controller would then manage or delete.

**Consequences.**
- A Sandbox rendered on its own starts cold; warm starts come from a SandboxPool (below), whose warm pool the claim names instead.
- A conflicting same-named object makes the Sandbox `Failed` and survives its deletion.

**Alternatives rejected.**
- Writing agent-sandbox `Sandbox` objects directly without a claim: a second identity shape.
- Adopting existing objects by name: a planted object would be taken for the Sandbox's own.

## Warm starts only for a Sandbox that is exactly its class

**Decision.** A `SandboxPool` `{className, replicas}` renders its class with no Sandbox choices into a template and a warm pool it owns. Only a Sandbox whose spec is exactly `{className}` claims from it; any other field starts the Sandbox cold from its own rendering. The pool follows its class (Recreate on a new render), and a Sandbox claims from a pool only after checking, live, that the pool's template is the class as it renders now.

**Why.** A warm VM is booted before anyone asks for it, so it can only hold what the class alone decides. Patching a warm VM to a Sandbox's image, command, env or size is not possible without restarting it, and a VM started with one thing and relabelled as another would break the rule that a Sandbox runs what it was rendered from. Checking the template against the class at claim time keeps "the class is read when the Sandbox is rendered" true for pooled Sandboxes too, and never trusts a status field.

**Consequences.**
- Pools suit classes whose default image runs on its own. A Sandbox that declares ports, which ingress needs, starts cold.
- A class change makes pooled Sandboxes start cold until the pool's template catches up.
- Creating a pool needs `use` on its class, and only `boxe-controller` may claim from a warm pool it rendered (`boxe-backend-claim`) or write a warm pool naming a template it rendered (`boxe-backend-warm-pool`), so neither a direct claim nor a warm pool of one's own can skip the `use` check. Admission cannot read the template, so the `boxe-` name is the mark; admins' hand-written templates and warm pools take other names.

**Alternatives rejected.**
- Matching warm VMs to any Sandbox whose rendering equals the pool's: the same outcome, with a rule people cannot see from the spec.
- Reading the pool's `Ready` condition to choose it: status would decide.
- A pool that keeps its first rendering, like a Sandbox: warm VMs of a class an admin tightened would keep being handed out.

## The creator is stamped at admission, without impersonation

**Decision.** Admission policies inside the API server stamp `boxe.dev/creator` with the requesting user on Sandboxes and claims and forbid forging, changing or removing it. `boxe-controller` creates a boxe Sandbox's claim as itself and copies the stamp; it is the only writer allowed to name someone else, and only on a claim owned by the same-named Sandbox.

**Why.** The `creator` Caller in an IngressPolicy rests on this stamp, so it must be the API server's own record of the requester. Admission policies need no webhook and fail closed. Impersonation for the controller cannot be scoped, so a compromised controller would become any user.

**Consequences.**
- Other controllers acting for a user must impersonate that user (scoped by name), so the stamp and the audit log stay true.
- Only `boxe-controller`, at create, may put a Sandbox owner reference on a claim.

**Alternatives rejected.**
- `boxe-controller` impersonating the creator: unscoped impersonation of every user.
- A mutating webhook: a boxe process in the API server's write path.

## Policy CRDs never prune, and the gateways trust only what the sentinel proves

**Decision.** The policy CRDs keep unknown fields under `spec`, the EgressPolicy CRD carries a schema revision that an admission policy refuses to lower, and both gateways trust a policy LIST only when an install-created schema sentinel, with its canaries, comes back intact in the same unpaged response. Every reader decodes policies strictly.

**Why.** An API server with an older CRD prunes fields it does not know, and pruning a field whose absence allows more (routes, paths) silently widens a policy, on read or, after any write, for good. Stopping the pruning covers every writer; the sentinel proves, per response, that the decoder serving it knew every widening field.

**Consequences.**
- A misspelled field is accepted by the API server and stored; the components reject the policy as Invalid (denying its hosts) and `boxectl lint` reports it.
- A field whose absence allows more never enters a released API version.
- A missing or pruned sentinel denies all egress (or ingress) until it is re-applied.
- Not covered: a deliberate downgrade with the guard removed, or markers removed by hand.
- IngressPolicy carries no schema revision and the guard does not cover its CRD: it never shipped a pruning schema, so there is no older CRD to roll back to, and its sentinel checks every field.

**Alternatives rejected.**
- An annotation on every policy listing its widening fields: every author and tool must keep it right forever.
- Guarding the CRD alone: a lagging API server still prunes silently.
- Trusting the cache after a settle time: time proves nothing about which decoder served a response.

## Narrowing a policy resets the Sandbox's tunnels; stale nodes fail closed

**Decision.** When a Sandbox's compiled policy narrows, `boxe-node` resets all of that Sandbox's tunnels at once and again 90 s later. `boxe-node` judges its view of the API fresh only from positive proof, and while stale answers no DNS and refuses new ingress deliveries.

**Why.** The gateway keeps open tunnels, so a passthrough or WebSocket stream would otherwise outlive the policy that allowed it. A watch can die without any error, so the absence of errors proves nothing about freshness.

**Consequences.**
- A narrowing cuts all of the Sandbox's streams, not only the affected ones.
- An API outage longer than 30 s stops DNS for every Sandbox on the node.

**Alternatives rejected.**
- A maximum connection duration: cuts every long stream, and still leaves a window.
- Per-policy filter chains with a drain: breaks the fixed-chain rule, and the drain time is process-wide.
- Connection tracking in the `ext_proc`: lost on restart, which fails open.
- Freshness from watch error handlers or bookmarks: the first is what failed, and bookmarks are neither frequent nor guaranteed.

## Fail-closed timings are flags, and only test clusters shorten them

**Decision.** The freshness timings of `boxe-node` and both gateways' processors (stale after 30 s, a heartbeat every 10 s with a 5 s deadline) and `boxe-node`'s 90 s narrowing window are flags, and the HTTP/2 health check of every component's API client (client-go's 30 s read idle, 15 s ping timeout) is set through its environment, all from the chart's `timing` values. The defaults are production's. The kind test install shortens them (a 5 s HTTP/2 read idle and 5 s ping timeout, stale after 10 s, a 30 s window, three times the gateways' stale admission of at most 10 s on those timings); `make gate GATE_TIMING=production` installs the defaults, and that run is the verdict before a merge.

**Why.** The failure tests wait for these timers to expire, again and again: they made up most of a gate. A shorter timer changes how long a Guest sees a stale decision, not whether the path fails closed, so the failure cases prove the same properties faster. The production run still shows them with the numbers the security claims state.

**Consequences.**
- The narrowing window must stay above how long a gateway admits on a stale view, which its stale-after bounds. The failure suite checks both on every run, with the installed timings. Production's 90 s window is three times the gateways' 30 s.
- An operator can shorten the timings too. The docs say to keep the defaults, and `boxe-node` logs a warning when they differ.
- Suites that wait on a timing read the installed one, so a test does not hard-code 90 s or 30 s.

**Alternatives rejected.**
- Test-only build tags: the gate would test a different binary than the one shipped.
- Shorter defaults: tighter windows under load would refuse legitimate traffic, for a gain only the tests see.

## Ingress serves one certificate per hostname and refuses uniformly

**Decision.** The Ingress Gateway mints a short-lived leaf per exact hostname on demand from a CA name-constrained to the ingress domain, bounded by a cap on live leaves and a rate on new names. Every refusal between Caller authentication and admission is the same `403 not_allowed`.

**Why.** Per-hostname leaves keep host-only cookies and certificates scoped to one Sandbox port; the name constraint means the CA cannot be used beyond the ingress domain; the bounds stop a flood of names from exhausting the gateway. A uniform refusal tells a Caller nothing about Sandboxes it may not reach.

**Consequences.**
- A public CA cannot mint per hostname, so public trust for external Callers is still to be settled.
- The precise refusal reason is only in the decision event.

**Alternatives rejected.**
- Per-namespace wildcard certificates: one key serves every Sandbox in a Team.

## The gate runs a selection; every suite runs on demand

**Decision.** `make gate`, the verdict before a merge, runs the smoke e2e suites plus the suites the change touches (`test/e2e/select.conf`), every suite when a changed path is not in the map, and none for documentation. `make gate-full GATE_TIMING=production` runs every suite, when the maintainer runs it, and before a release.

**Why.** Every suite boots real Kata Guests, and the failure, rotation and skew suites wait out real timeouts and age windows, so the whole set takes about an hour on one test cluster. Run on every change, that hour was the iteration loop. The smoke suites still prove each core claim from inside a Guest on every change, and the map adds what the change can break.

**Consequences.**
- A regression in a suite a change does not map to is found by the next `make gate-full`, not before the merge; a `make gate-full` failure is fixed before the next merge.
- The map must follow the code: a new package or chart file is added with the suites that exercise it, and `hack/e2e-select.sh --check` fails on a path or suite that no longer exists. A path missing from the map runs every suite, so a stale map costs time, not coverage.

**Alternatives rejected.**
- Every suite on every change: the hour-long loop this replaces.
- Selecting suites from Go package dependencies: most suites exercise the whole install through a Guest, so nearly every package reaches nearly every suite, and the chart and scripts have no Go dependencies.
