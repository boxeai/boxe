# Phase 0: prototypes

Purpose: prove or disprove the assumptions the architecture rests on, before any product code. Each package delivers a script under `hack/` that reproduces the result from a clean machine, and a finding in `docs/findings/<id>.md` stating what was tried, what held, what failed, and exact versions.

Prototype code is throwaway. A negative result is a valid outcome: record it and stop.

## P0.1 Local cluster

Deliver:
- `hack/lima-up.sh`: starts a Lima VM named `boxe` from the `docker-rootful` template with nested virtualisation, 8 CPUs, 16 GiB, and the arm64 kernel flag `kvm-arm.vgic_v3_group1_trap=1` when the VM kernel is 6.19 or newer. Substrate's `docs/dev/microvm-local.md` (Option B) is the reference.
- `hack/env.sh`: prints the `DOCKER_HOST` export for that VM.
- `hack/kind-up.sh` and a kind config: cluster `boxe`, one control-plane node and two workers labelled and tainted as sandbox nodes, `/dev/kvm` passed into the workers, the `PodCertificateRequest` and `ClusterTrustBundle` feature gates and API group enabled when the node image needs them.
- `make cluster-up` and `make cluster-down`.

Done when:
- `make cluster-up` from a machine with only Homebrew, Lima and kind succeeds twice in a row (idempotent).
- All nodes are Ready and a privileged pod on a sandbox node can open `/dev/kvm`.
- The Docker Desktop context and its `substrate` cluster are unchanged.
- The finding records the Kubernetes, kind, Lima and kernel versions.

## P0.2 Kata in kind, with Docker in the Guest

Deliver: `hack/kata-up.sh` installing Kata through kata-deploy with a Cloud Hypervisor RuntimeClass and `privileged_without_host_devices = true`; a sample pod manifest.

Done when:
- A pod with that RuntimeClass runs and reports a kernel version different from the node's.
- With `privileged: true`, the pod cannot see host devices (for example the node's disks) but has full capabilities in the Guest.
- `dockerd` starts in the Guest with its data directory on a block-backed volume, and `docker build` of a two-layer image and `docker run` of it succeed. Record which volume type worked (block-mode emptyDir or block PVC) and the storage driver in use.
- Cold start time from pod creation to Ready is measured and recorded.
- If the Kata shim cannot run in a kind node on arm64 under nested virtualisation, the finding says exactly where it fails and what was tried (QEMU as hypervisor, a different node image). That blocks the gate.

## P0.3 agent-sandbox object model

Deliver: agent-sandbox installed; a `SandboxTemplate` using the Kata RuntimeClass; a `SandboxClaim`; a `SandboxWarmPool`.

Done when the finding answers each of these with the observed YAML:
- Which object carries the stable name and unique ID that a Sandbox identity can use, before and after a claim adopts a warm pod.
- Which labels and annotations reach the Sandbox object and the pod from the template and from the claim, and which of them the claimer controls.
- What changes on the pod at the moment of claim, and whether a watcher on the node can observe "claimed" reliably.
- What agent-sandbox's managed NetworkPolicy does on kind's CNI, and whether `networkPolicyManagement: Unmanaged` is needed.
- What stop/start does to the pod's unique ID and IP.

## P0.4 Node enforcement

Deliver: `hack/enforce-spike/` with a script that, for one named pod, finds the host-side interface, installs the nftables rules from architecture section 4, and runs a small listener that prints each redirected connection's original destination.

Done when, tested from inside a Kata Guest and again from a Docker container nested in that Guest:
- TCP to an external IP, to the node IP, to the Kubernetes API, to another pod's IP and to `169.254.169.254` all arrive at the listener with the correct original destination, and none reach their target.
- DNS over UDP and TCP arrives at the relay port; other UDP, ICMP and IPv6 are dropped.
- Packets with a spoofed source address are dropped.
- A pod started on the node with no rules registered has no connectivity (the standing drop), and system pods exempted by namespace still work.
- Inbound traffic to the pod from another pod and from another node is dropped; a connection from a host-network process on the same node succeeds.
- kube-proxy Services and the CNI keep working for other pods on the node, across a restart of kube-proxy and of the CNI pod.
- Rules survive the spike process exiting.
- The finding states the nftables hook and priority chosen and why, and how the interface was resolved generically.
- If any leak cannot be closed, the finding says so and evaluates Kata's `l3forwarding` model as the fallback.

## P0.5 PodCertificates on kind

Deliver: a minimal signer (Substrate's `cmd/podcertcontroller` is the reference) and a pod that mounts a certificate from it.

Done when:
- A pod receives a certificate with SPIFFE ID `spiffe://<trust-domain>/ns/<ns>/sa/<sa>` through a `podCertificate` projected volume, and it rotates before expiry.
- A second pod verifies it against a `clusterTrustBundle` projected volume.
- A Kata pod can read both volumes inside the Guest.
- The finding lists the feature gates and API versions required on the node image used.

## P0.6 Envoy tunnel, MITM and body-mode switch

Deliver: `hack/envoy-spike/` with an Envoy bootstrap, a toy `ext_proc` and a toy certificate minter. Substrate's `manifests/ate-install/atenet-egress.yaml`, `cmd/atenet/internal/sdsmint` and `cmd/dataplane/envoy/dynamic-modules/egress-policy` are the reference.

Done when, driven by a test client outside Kubernetes:
- Envoy accepts an mTLS HTTP/2 CONNECT, requires a client certificate, and exposes its URI SAN to the `ext_proc`.
- Inside the tunnel, a TLS ClientHello for a name is answered with a leaf certificate minted on demand for that name; cleartext HTTP is handled on a separate path; a third name is passed through untouched; an uncovered name is closed.
- The `ext_proc` sees each inner request's headers together with the outer tunnel's client identity.
- The `ext_proc` can, per request, ask for the buffered request body after seeing the headers, and gets none otherwise.
- A server-sent-event stream and a WebSocket upgrade pass through the MITM path.
- The upstream connection is made to the hostname, with the client-supplied IP ignored.
- The finding states whether Substrate's Rust dynamic module is required for chain selection or whether stock Envoy configuration suffices, and the Envoy version.

## P0.G Gate

Done when:
- Every finding is written and reviewed with the user.
- `docs/adr/0001-enforce-on-the-node-with-stock-kata.md` is updated to accepted or superseded.
- `docs/architecture.md` is corrected wherever a finding contradicts it, and the "Not yet confirmed" section is current.
