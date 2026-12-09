---
title: Roadmap
weight: 4
description: Open work and open questions. Nothing here is built.
---

# Roadmap

Everything on this page is open; nothing here is built. When you finish an item, remove it in the same commit. The rest of the docs describe only what exists.

## Before v1

### The fence: Cilium NetworkPolicy instead of `boxe-node`

Decided: Sandboxes are confined by the CNI's NetworkPolicy, with admission deciding who writes it, and `boxe-node` goes. This reverses the constraint "no policy-enforcing CNI" (architecture §1). The supported CNI is Cilium. `hack/fence-spike/run.sh` shows the fence from a root Kata Guest with `NET_ADMIN` and `NET_RAW` on Cilium 1.20 with eBPF host routing:
- the Guest reaches only the gateway;
- forged source addresses reach nothing;
- a pod is fenced from its first packet;
- running Sandboxes stay fenced with the agent stopped, and new pods are not scheduled;
- a Team member with every verb on network policies cannot open the fence;
- only the gateways reach a Guest's port.

Each stage below lands with its docs and e2e tests:

1. **The fence beside `boxe-node`.**
   - `boxe-controller` writes one NetworkPolicy per Team namespace: Sandbox-labelled pods may open connections only to `boxe-egress`'s port and accept them only from the gateways.
   - It then marks the namespace fenced.
   - Admission:
     - only `boxe-controller` writes NetworkPolicies and Cilium's policy kinds in Team namespaces, whatever RBAC grants;
     - the Sandbox label is set at pod creation only (warm-pool pods included) and never added, changed or removed afterwards;
     - Sandbox pods are admitted only in fenced namespaces.
   - The install requires Cilium with `socketLB.hostNamespaceOnly=true`, without which ClusterIP Services do not work from a Guest. The kind clusters and CI move to Cilium.
   - The e2e threat matrix runs with `boxe-node`'s rule set off, proving the fence alone.
2. **The Guest dials out.**
   - An untrusted forwarder in `boxe-guest-init` takes every TCP connection and DNS query through an in-Guest redirect and opens one stream each to `boxe-egress`.
   - The gateway attributes streams with a pod-bound projected token (audience `boxe-egress`, no RBAC), checked against the live pod UID and the connection's source address. The DNS relay moves into the gateway. The tunnel contract is rewritten.
   - At `NonRoot` the redirect is installed by an init container with `NET_ADMIN` inside the VM.
   - Per-Sandbox limits on streams and resets.
3. **Ingress without delivery.** `boxe-ingress` connects to the Sandbox's declared ports itself, re-checking the live binding and UIDs before each connection.
4. **Remove `boxe-node`.**
   - Delete `internal/enforce`, `internal/nodeagent`, `cmd/boxe-node`, `internal/delivery`, Sandbox Certificates for egress, the startup taint, and the node-listeners and ingress-delivery contracts.
   - The `privileged_without_host_devices` check needs a new home.
   - Rewrite the architecture, security and install docs, and record the reason in design decisions.

This makes moot, once stage 4 lands: the google/nftables release, IPVS on the listener range, deliveries the to-Guest check does not see, Cilium on sandbox nodes, and the nftables parts of the EKS suite.

Open:
- the AWS VPC CNI in strict mode, run with the spike suite;
- whether the Team-namespace label the admission guards match on is safe from Team admins;
- abuse of the reply direction;
- a node can reach its own pods (NetworkPolicy allows it for kubelet probes), so root and host-network processes on a Sandbox node can reach a Guest's ports.

### Rotation and operations

- **Processes that outlive an interception root.** A Guest's bundle file, the base image's system store and nested containers follow the Guest bundle, but a process keeps the roots it loaded, so one older than the interception CA's 7-day age-in (`dockerd` among them, for pulls through inspected registries) fails inspected TLS once a new root signs; it is only warned (`TrustBundleStale`), per pod rather than per process.
- **The console's IngressPolicy checks match `boxectl`.** The console's IngressPolicy editor reports the engine's validation and undeclared ports; the `boxectl lint` IngressPolicy checks (selectors that match nothing, explicit nulls, entries that add nothing, email case) and `boxectl explain` for a call to a Sandbox are not in it.

### Hardening

- **google/nftables release.** `go.mod` pins a commit on its main branch for the owned-table flags; move to the first release that has them.
- **IPVS on the listener range.** An IPVS virtual service on a node address and a port in `boxe-node`'s listener range takes a Sandbox's redirected connection at the input hook, after boxe's chain, and sends it to a real server on the node or elsewhere (a remote real server is dropped by the output chain's source-address rule; a local one is not). kube-proxy in IPVS mode creates such services for NodePorts, so today the install must keep the two ranges apart. `boxe-node` could read the IPVS services over generic netlink and treat one on the listener range as a bypass.
- **Flaky failure case.** `TestFailureModes/api-unreachable/boxe-ingress` can fail in a full gate: after the API block is lifted, ingress to the Sandbox does not come back within 3 min, while run alone it recovers in about 8 s. The cause is not known: no part of the recovery path (the processor's freshness tracker and informers, readiness, the Service's endpoints, `boxe-egress`'s route to the Service) is known to stay down that long. The diagnostics are in the failing run's test output: when the case fails after the lift it logs each replica's state, `/readyz` answer, stale gauge and processor log, the Service's endpoints, whether the block is gone, the decisions about the Sandbox after the lift and what the Guest saw.
- **Kata memory outside the parallel suites' shares.** A Guest that finds the huge-page pool short fails to start (`qemu-system-aarch64: unable to map backing store for guest RAM: Cannot allocate memory`), and Kata's shim then does not return the error: the pod waits out the kubelet's 4-minute sandbox deadline before a retry. So any Kata memory held beyond the declared shares costs a parallel suite its whole Ready timeout; `TestDNSRelay`'s `dns-docker` (3 GiB, the largest Guest) failed this way in full gates, and `TestIngressDelivery`'s warm-pool Guest likely did too (not Ready within 4 minutes in a full gate, passing alone). One such hold was `TestGate`'s `sandbox-base` warm pool, which kept a 3 GiB VM beside gate-a until gate-b was Ready; it is scaled to zero once gate-a has its pod. Other suites with warm pools or claims have not been checked for the same. `waitPodReady`, which both suites and most others use, logs the pod's events, the node's huge-page pool, the Kata pods on the node and containerd's log when a pod is not Ready in time. Why the shim hangs after QEMU exits is not known.
- **One allow after expiry in `TestFailureModes/api-unreachable/boxe-identity`.** Once, in a full gate with production timings, one TLS check from the Guest passed more than 2 s after its certificate's `notAfter`, while `boxe-identity` was cut off from the API; the 17 others in that window were refused. The Guest's ticks were then stamped when a check ended, and a check (a CONNECT, the TLS handshake, a request to a public host) can take seconds, so a connection admitted before `notAfter` would look like that; it is the likely cause, not a proven one. The probe now records when each check's TLS handshake completed, which bounds when the gateway admitted its connection: a pass whose handshake completed within 1 s of `notAfter` (on the node's clock) is logged, and any later one fails the case, whenever its check started. Both expiry cases also check the property on the gateway's own clock: no CONNECT allow event for the Sandbox's pod later than `notAfter` (plus 250 ms) until its next certificate, and they log every CONNECT decision near `notAfter` with its `tunnel_id`, the node's clock against the host's, and the Tunnel's gateway connections. If it recurs, those lines say which. A run during which the host sleeps is no evidence either way: the VM's clock falls behind and is stepped on wake.
- **AWS `sub` check, live red run.** The threat matrix row for using another Team's role has not been run with its mitigation removed on the AWS side.
- **A CPU cap on the node.** A Sandbox's CPU limit is enforced inside the Guest only (`TestSandboxCPULimit`): on kind, Kata starts QEMU in a cgroup of its own, outside the pod's, with no CPU quota. No security level lifts the cap (`TestSandboxCPULimit/privileged`), but code that took over the Guest's kernel could use all its vCPUs, one more than its CPU rounded up. The place for a node cap is the EKS work: Cloud Hypervisor without huge pages, with an overhead that covers the VMM. There it is an install prerequisite (`sandbox_cgroup_only = true` in `docs/install.md`) proved by an e2e test from the node (the VMM's threads in the pod's cgroup, whose `cpu.max` is finite; skipped on kind), not a `boxe-node` check: boxe makes no CPU-isolation claim between Sandboxes, and the cap guards capacity, not an enforcement path. Kata's `sandbox_cgroup_only = true` would put QEMU under the pod's quota, but Guests then fail to start on kind, most likely because the pod's cgroup allows no huge pages (`hugetlb.2MB.max` is 0) and Guest memory is huge pages there; Sandbox pods requesting `hugepages-2Mi` for their Guest memory would allow it and let the scheduler see the pool. Why Kata's cgroup lands outside the pod's (the systemd cgroup driver?) is not known.
- **Every suite on amd64.** The weekly full `e2e` run fails `TestCARotation` on the runner, which passes on the local arm64 VM: in two of four runs, at its last step, Sandbox B, whose certificate is from the new CA, got no answer (`000`) right after `boxe-egress` was restarted and A was refused; the cause is not known.
- **`TestCredentialURIs` returns 503.** Its `a_secretSelector_narrows_the_grant_to_labelled_Secrets` and `two_headers_replaced_in_one_request` subtests get `503 credential_unavailable` in some full runs, locally and on the runner, and pass after a fresh deploy; the cause is not known.
- **Install through Flux and Argo CD.** The chart is tested with Helm 4 on kind; no test installs or upgrades it through Flux (`crds: CreateReplace`) or Argo CD.
- **Deliveries the to-Guest check does not see.** For the owner to decide. The check on a Sandbox veth's egress hook drops what a BPF or tc redirect from another device puts on the veth, but `bpf_redirect_peer` (Cilium's eBPF host routing, Calico's eBPF data plane) delivers into the pod end and an XDP redirect into the veth skips the hook too. Only Cilium is refused, by its device names; a node running another CNI that uses the peer redirect is not detected. Two ways to close it, neither explored: refuse by what is attached rather than by name (taint a node where a device other than a pod veth carries an XDP program or a tc or TCX ingress program, the only places those redirects can come from; it needs a check of what EKS add-ons and observability agents attach there), or a second check on the pod end of the veth, which every delivery crosses (the stamp does not survive the crossing, so it needs another carrier, and Kata's own tc mirroring lives on that device).
- **Cilium on sandbox nodes.** For the owner to decide. Today a node with Cilium's devices stays tainted. Supporting it needs Cilium with legacy host routing (no `bpf_redirect_peer`, which the to-Guest check cannot see), Cilium's own devices kept out of the standing drop and the head programs, and an explanation of why a Guest's egress timed out in the `e2e-cilium` run. The `e2e-cilium` workflow is the starting point.
- **Console walk-through.** Walk every console view on kind and add the console e2e to the gate's sign-off.

### EKS and real AWS

Everything so far runs on kind, with AWS simulated by Floci. These need a real cluster and account:

- **EKS cluster.** EKS 1.37+ with a sandbox node group on an Intel family with nested virtualisation, Kata with Cloud Hypervisor, the VPC CNI without security groups for pods, IMDS hop limit 1, PodCertificates served.
- **Suite on EKS.** The full e2e suite and threat matrix, with attention to nftables coexistence with the VPC CNI, including the ingress-delivery packet mark, and to the node kernel: AL2023's 6.1 kernel has no owned, persistent nftables tables, so `boxe-node` runs the table unowned there; 6.12 has them. The VPC CNI's network policy agent puts tc programs on every pod veth; show on a 6.12 node with the agent on (`enableNetworkPolicy: "true"`) that `boxe-node`'s TCX head program skips them both ways, that the current add-on's agent attaches them on CNI ADD in `standard` mode, and that no Sandbox veth is quarantined. The gate's VM-memory secret scan finds Guest RAM through QEMU's huge pages and needs another method on Cloud Hypervisor. Docker storage needs a block-mode PVC there.
- **Real IRSA-style flow.** Publish the issuer's discovery document and JWKS at a public HTTPS URL, register it as an IAM OIDC provider, and show: a Guest lists a bucket with credentials AWS issued for its token; a Sandbox in another namespace naming the same role is refused by AWS; CloudTrail shows the Sandbox name as session name; issuer key rotation keeps working. AWS's own trust-policy evaluation and OIDC fetch rules are unproven until then.
- **Ingress for external Callers.** If per-hostname minting survives on the external path, add a per-source limit on new names before the hostname scheme is called stable.

## After v1

Roughly in order of how soon they pay off.

- **Policy advisor.** Turn denied requests from the decision log into proposed rules for a person to approve.
- **Refreshing credentials.** OAuth refresh, GitHub App installation tokens, token exchange, as new Credential Providers.
- **Protocol-aware rules** for MCP and GraphQL. Needs request bodies and a parser per protocol.
- **Query constraints on routes.** Routes match method and path, never the query string, so `?action=` APIs, S3 subresources (`?acl`, `?delete`) and GraphQL over GET cannot be told apart. The field's absence would allow more, so it can be added to v1alpha1 only before release; after that it needs a new API version.
- **A2A between Sandboxes as a documented pattern.** The transport exists.
- **Egress rate and bandwidth limits, quotas.**
- **Hostname-bound raw TCP** (SSH, databases), with no inspection or injection.
- **RAM snapshot and restore.** The identity model already allows it; needs Kata support or another VM launcher.
- **Policy-aware model router.**
- **Vault and AWS Secrets Manager providers.**
- **Presigned URLs, SigV4A and chunk-signed uploads** (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`).
- **`imagePullSecrets` on classes.** Pulls use the nodes' credentials today.
- **A maximum lifetime on classes.**
- **A narrower NetworkPolicy watch in `boxe-node`.** Every `boxe-node` watches and caches every NetworkPolicy in the cluster for the Warning Event on a policy that has no effect on Sandbox pods, though it reads only the podSelector of policies in namespaces with Sandbox pods on its node. On a large cluster that is one cluster-wide watch per node on the API server and a full copy per node. Cache only the namespace, name, UID and podSelector, or watch only the namespaces that have Sandbox pods on the node.
- **Follow agent-sandbox** if its planned identity association and claim-time network policy land in a compatible shape.

Never possible in this design: per-program rules ("only `curl` may reach this host"), because they would trust something inside the Guest.

## Open questions

- **Ingress hostname scheme.** `<port>-<sandbox>.<namespace>.<ingress-domain>` is a default, not agreed; it depends on the two questions below.
- **Public trust for ingress.** A public CA cannot mint a certificate per hostname, so how external Callers trust the Ingress Gateway is unsettled.
- **Cross-Sandbox request forgery.** The ingress domain is one browser site, so a page served by Sandbox A can make a browser send B's session cookie to B: those requests are same-site, so `SameSite=Lax` does not stop them. Host-only cookies only stop A from reading B's cookie. Options: put the ingress domain on the public suffix list, or serve Sandboxes from per-Sandbox registrable domains.
- **Console scale.** The console holds everything in memory, fine for hundreds of Sandboxes. Whether thousands is a goal would be an architecture question.
- **Rulings awaiting the user's review.** These are built and stand unless the user overturns them:
  - `boxe-controller` copies the creator stamp onto the claims it creates, rather than impersonating the creator;
  - only `boxe-controller`, at create, may put a boxe Sandbox owner reference on a claim;
  - the same-named claim stays the backend and identity anchor, with a rendered template and empty warm pool;
  - the Sandbox status reasons (`ClassNotFound`, `BackendNotOwned` and the rest);
  - a narrowing resets all of a Sandbox's tunnels, at once and after 90 s, and `boxe-node` fails DNS and delivery closed while it cannot prove its API view fresh.
  - a `credentialProviders` entry names a service account in `boxe-system`, not a SPIFFE ID;
  - `boxe-node` builds its table unowned on kernels before 6.9 by default (`-table-owner=auto`), rather than keeping such nodes tainted;
  - a pod veth with a hook that acts before the rule set is set down (quarantined) until the hook is gone, and a table held by another owner quarantines every pod veth on the node;
  - CNIs that put XDP programs on pod veths, or TCX programs ahead of boxe's head program, or enslave them to a bridge (Flannel, the `bridge` plugin, Docker's `docker0`), are not supported on sandbox nodes, with no allowlist;
  - `boxe-node`'s TCX head program makes a CNI's tc programs on pod veths unreachable, so NetworkPolicy does not apply to Sandbox pods there; a program attached ahead of it quarantines the veth rather than `boxe-node` moving back ahead;
  - the Warning Event on a NetworkPolicy that has no effect on a Sandbox pod is written by `boxe-node`, once per node with such pods, and only where its head program actually skips tc or TCX programs on the pod's veth, rather than by `boxe-controller` for every NetworkPolicy that selects a Sandbox pod;
  - the not-enforcing taint stays `NoSchedule`: Sandboxes already running on a node whose table was tampered with are not evicted;
  - the to-Guest stamp is the packet priority (`skb->priority`), not a bit of the packet mark;
  - a pod veth whose egress hook cannot hold the to-Guest check is quarantined, where a failed attach of the head program was only logged; a pod `boxe-node` has not registered receives nothing but ARP, and a pod that outlives an uninstall receives nothing until it is recreated;
  - Cilium stays refused by its device names with the to-Guest check in place, because the check does not see the peer redirect.
