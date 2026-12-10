# Hybrid Firecracker Architecture & Vertical-Slice Plan

- **Target branch:** `feat/firecracker-runner`, branched from current `main` (`7d09395` or later) with the spike commit `db52489` cherry-picked on top. The spike branch itself forked at `aa4d161` and is 26 commits behind `main`; nothing below assumes that older tree.
- **Spike evidence:** [`hack/kind-fork-spike/README.md`](README.md)
- **Status:** Proposal for architectural review before modifying any production code or live documentation under `docs/`. Revised after review; §2 lists what the spike has not yet proven and §8 records the decisions taken in review.

---

## 1. Executive Summary & Measured Spike Baseline

`boxe` on `main` isolates each Sandbox in an unmodified Kata Containers microVM: `boxe-controller` renders a `Sandbox` directly into a same-named Kata `Pod`, a Cilium `NetworkPolicy` (`boxe-fence`) confines it, and `boxe-egress` authenticates it with a projected in-Guest `ServiceAccount` token (`TokenReview`) bound to `pod.Status.PodIP`, pod UID, and `RuntimeClass`.

Kata 4.x and the Kubernetes CRI have no verb to snapshot, restore, or fork live microVM memory. To support sub-second pre-baked `dockerd` + `kind` Sandboxes, pause/resume with live processes intact, and N-way forking of running Sandboxes, this plan proposes a **Hybrid Firecracker** architecture: keep the Kubernetes control plane, CRDs, RBAC, Secrets, Credential Providers, `boxe-identity`, `boxe-egress`, and client-side `boxectl`, and replace Kata and the Cilium pod fence with a privileged **`boxe-runner` DaemonSet** driving jailed Firecracker microVMs.

### Authoritative Bare-Metal `x86_64` Spike Results (`ms01-1`, Linux `7.0.2-6-pve`, Firecracker `v1.18.0`, Guest `6.1.194`, `8192 MiB`, `4` vCPU)

Full harness and raw criteria live in [`hack/kind-fork-spike/`](.). Every Day 1–5 gate passed:

| Capability | Measured on `ms01-1` (`8192 MiB`, `4` vCPU, `prefetch=false`) | Spike Target |
|---|---|---|
| Cold `kind create cluster` (`kindest/node:v1.37.0`) | **25.1–26.5 s** (`0` `kube-system` restarts); warm `docker run`: **227.24 ms** median | Ready |
| 50 `File`-backed restores (incl. `+120 s` clock jump) | First vsock cmd **p50 20.85 ms / p99 26.35 ms**; `kind` Ready **p50 97.11 ms / p99 113.26 ms**; `0/50` crash loops; `50/50` isolated XFS reflink inodes | `p50 <= 50 ms`, `p99 <= 100 ms`, Ready `<= 30 s` |
| 5-way concurrent template fork | Max first cmd **42.65 ms**; max first `docker run` **459.48 ms**; max `kind` Ready **141.71 ms**; `5/5` distinct `getrandom`/`boot_id`/`machine-id`/hostname | Cmd `<= 100 ms`, Docker `<= 2x`, Ready `<= 10 s` |
| Live dirtied Sandbox fork (`spike-app` + `1 GiB` dirty RAM) | `8.00 GiB` snapshot write **3.953 s** (**0.494 s/GiB**); `5/5` forks serve HTTP `200` with `0` restarts, max Ready **152.39 ms** | Record `s/GiB`; `0` restarts |
| Hostile-root per-VM `netns` + `nftables` fence | `11/11` negative vectors blocked across `5/5` clones (`21` drops/clone, `0` host-sink hits, `0` peer-netns hits); rules persist after terminator `SIGKILL` | Fail closed (`0` leaks) |
| Channel-bound identity & secret hygiene | `5/5` distinct `(Sandbox, instance UID)` identities; spoofed `X-Boxe-*` headers ignored; mismatched-node `403`; header inject + `internal/sigv4` 5/5 OK; **0** real secret bytes across all 5 clones' RAM snapshots & disks (positive sentinel matched) | `0` secret bytes in Guest |
| 10-min 5-clone density & `memory.max` OOM containment | Shared `mem_file` page cache (~1.95 GiB/clone) uncharged per clone (`file` `1.4–13.0 MiB`); private CoW `anon` **138 -> 401 MiB/clone** over `600 s` (`-1332.8 MiB` total host `MemAvailable` delta); rogue clone capped at `1024 MiB` contained at **1024.0 MiB** `memory.peak` (`oom_kill=1`, peers healthy) | Contained, peers healthy |

### Hard Scope Guardrails

1. **Replace Kata outright** on `feat/firecracker-runner` — no dual-runtime mode. This removes `SandboxClass.spec.runtimeClassName`, the gateway's `AllowedRuntimeClasses` check, `deploy/kata/`, and `hack/kata-up.sh`. No one uses `boxe` yet, so there is no migration path.
2. **Single-node local CoW storage only:** XFS `FICLONE` reflinks for disks and Firecracker `File` (`MAP_PRIVATE`) backend for memory. **Out of scope:** UFFD remote paging servers, custom NBD/FUSE/ublk block devices, object-storage snapshot streaming, and cross-node VM migration. Consequences, stated as v1 limitations (§5.3): a snapshot exists on one node, a fork fan-out is capped by that node's capacity, and replacing the node loses its snapshots.
3. **Pinned runtime tuple:** `(Firecracker v1.18.0, custom Guest Linux 6.1 with CONFIG_MODULES=n, host x86_64 KVM)`. Snapshots record the tuple they were taken on and are refused, not converted, on any other tuple.
4. **`x86_64` is the only supported architecture.** `arm64` is dropped as a product target and no `arm64` Guest kernel or rootfs is built. The one exception, revisited at the end of Slice 1, is a cold-boot-only development smoke path for the Mac/Lima loop if `boxe-fc-dev` round trips prove too slow (§6.3).
5. **What stays unchanged:** `EgressPolicy` compiler and path matcher (`internal/policy`, `internal/pathmatch`), `boxe-egress` Envoy MITM + `boxe-certminter` + `internal/dnsrelay` + `internal/sigv4`, `boxe-credprovider-k8s`, `boxe-credprovider-aws`, `boxe-identity` OIDC/JWKS, the 2-CA cert-manager hierarchy (`deploy/charts/boxe/templates/boxe-ca.yaml`), strict decoding, immediate narrowing cancellation, API freshness fail-closed behaviour, and client-side `boxectl`.
6. **What this adds, stated plainly:** `boxe` becomes a VMM orchestrator. `boxe-runner` owns VM lifecycle, the Guest kernel and base OS (including their CVE response; 6.1 LTS ends December 2027), OCI-image-to-disk conversion, node storage and its garbage collection, and the exec/log path. It is the largest new component and the most privileged one in the project.

---

## 2. What the Spike Did Not Prove

The spike validates Firecracker snapshot/fork mechanics, the fence rule set, and secret hygiene. Four mechanisms this plan depends on were not exercised, and each is scheduled as the **first** gate of the slice that introduces it, so a failure stops the work early:

| Mechanism in this plan | What the spike actually did | Proven in |
|---|---|---|
| Jailed Firecracker (chroot, UID drop, seccomp) | Ran `firecracker` as root via `ip netns exec`; no jailer | Slice 1, gate 1 |
| VMs outlive a `boxe-runner` restart | Wrote the PID into a cgroup's `cgroup.procs` from a host process; no systemd unit, no container, no restart | Slice 1, gate 1 |
| Shared `boxe-runner-id` certificate + node-bound `ServiceAccount` token | Cross-node `403` used a **distinct client certificate per node** (`node:local` vs `node:other-node`) and a stub gateway | Slice 2, gate 1 (needs two sandbox nodes) |
| Terminator reaching `boxe-egress:8443` over the cluster network | Terminators dialled a host unix socket | Slice 2, gate 1 |

Also untested: in-place pause/resume as a user-facing operation (the spike pauses only around snapshot creation), loop-free XFS on a real disk, and everything in §4.2 (image conversion).

---

## 3. Explicit Design-Decision Reversals

Under the repository rule *"the architecture wins"*, this plan supersedes three recorded choices in [`docs/dev/design-decisions.md`](../../docs/dev/design-decisions.md) and updates the Guest verification rule in [`AGENTS.md`](../../AGENTS.md) ("in a Kata pod on kind" becomes "in a Firecracker Guest").

### Reversal 1: Privileged `boxe-runner` DaemonSet & Host `netns` + `nftables` Fence

- **Supersedes:** *"Cilium NetworkPolicy fence with zero sandbox-node DaemonSets"*. That decision explicitly rejected a privileged per-node DaemonSet; this plan accepts one because nothing else can drive a VMM.
- **New decision:** Dedicated, tainted sandbox nodes (`boxe.ai/sandbox-node=true:NoSchedule`) run one privileged DaemonSet (`cmd/boxe runner`) with `/dev/kvm`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, host network namespaces (`/var/run/netns`), the host systemd D-Bus socket, XFS storage at `/var/lib/boxe-runner`, and `/var/lib/kubelet/pods` access for Anchor Pod sockets.
- **Host fence semantics (as proven in spike Day 4):** Every microVM runs inside its own host `netns` (`fc-<sandboxUID>`) with a point-to-point tap (`10.200.0.2/30` Guest, `10.200.0.1/30` host terminator), static neighbour entry, source MAC + IPv4 anti-spoofing, all IPv6 (including RA/ND) dropped, ARP restricted to the gateway pair, ICMP dropped, `ip_forward=0` and zero NAT/MASQUERADE out of the `netns`, allowing only TCP `10.200.0.1:8443` and UDP/TCP `10.200.0.1:53`. The `nftables` tables live in the kernel inside the `netns`, so a `boxe-runner` crash or rollout fails closed.
- **CNI requirement drops:** Cilium is no longer needed for confinement. The Anchor Pod's deny-all `NetworkPolicy` is defence in depth on a pod that holds nothing.
- **VMM process lifecycle (changed from the first draft):** Each jailed Firecracker runs as a **host systemd transient service** (`boxe-vm-<sandboxUID>.service`), started over D-Bus (`StartTransientUnit`) with `ExecStart` pointing at jailer and Firecracker binaries that `boxe-runner` installs under `/var/lib/boxe-runner/bin/<version>/`, with cgroup v2 `CPUQuota`/`MemoryMax`/`MemorySwapMax=0`. systemd is the parent, in host namespaces.
  - *Why not a transient scope:* a scope adopts a process `boxe-runner` forked. That process stays in the runner container's PID namespace and is killed when the container's init exits, whatever cgroup it sits in, unless the pod runs `hostPID`. A service avoids the dependency.
- **What a runner rollout does and does not preserve:** VMs, Guest processes, and the fence survive; the restarted runner enumerates `boxe-vm-*.service` units and state files and re-adopts them. **Open egress streams, DNS, and exec/log sessions reset**, because the terminator and the exec bridge run inside `boxe-runner` (see Reversal 2). Egress is down, fail closed, for that node while its runner restarts. A `boxe-egress` rollout already resets every stream today, so this is not a new class of event, but it is a new source of it.

### Reversal 2: Channel-Bound Identity + Node-Bound SA Token, Dropping In-Guest Tokens

- **Supersedes:** the in-Guest projected `ServiceAccount` token + `PodIP` authentication in *"SPIFFE-shaped identity without SPIRE or a Sandbox CA"*.
- **Why in-Guest tokens must go:** Any bearer token in Guest RAM at snapshot time is duplicated across every clone, and Firecracker clones share the Guest IP (`10.200.0.2`).
- **New identity protocol:**
  1. **Zero tokens in the Guest:** `boxe-forwarder` redirects TCP and `:53` DNS (`inet boxe_guest`) to `10.200.0.1:8443` without a bearer token.
  2. **Per-VM terminator inside `boxe-runner`:** the runner opens the listening sockets for `10.200.0.1` inside each VM's `netns` (via `setns`) and serves them from its own process, dialling `boxe-egress:8443` from the runner pod's network over HTTP/2 + component mTLS (`boxe-runner-id`, `spiffe://<trust-domain>/ns/boxe-system/sa/boxe-runner`). Each stream carries:
     - `boxe-runner`'s kubelet-projected node-bound `ServiceAccount` token (`audience: boxe-egress`, `expirationSeconds: 3600`), and
     - channel metadata `(namespace, sandboxName, sandboxUID, instanceUID)`, with any `X-Boxe-*` or `Proxy-Authorization` header sent by the Guest stripped.
     - *Rejected alternative:* one terminator process per VM inside the VM's systemd unit would keep streams alive across runner rollouts, but needs the hourly-rotated token and the component key outside the pod.
  3. **Closing the compromised-node impersonation gap without a third CA:**
     - Adding `boxe-runner-id` expands `boxe-ca-issuer-guard` from seven to eight allowed certificates. DaemonSet pods share the `boxe-runner-id` Secret, so mTLS proves *"caller is `boxe-runner`"*, not *"which node"*.
     - `ServiceAccountTokenPodNodeInfo` + kubelet `NodeRestriction` embed `authentication.kubernetes.io/node-name` in every kubelet-projected token and stop a compromised kubelet on `node-A` from obtaining tokens for pods on `node-B`.
     - `boxe-egress` (`internal/egress/authn.go`) verifies:
       1. the client certificate's SPIFFE ID is `boxe-runner`'s;
       2. `TokenReview` (positive-cached by token SHA-256 for `min(exp, 5m)`, existing `internal/egress/tokenreview.go`) authenticates `system:serviceaccount:boxe-system:boxe-runner` and yields `runnerNode`, cross-checked against the live runner Pod's `spec.nodeName`;
       3. live watch caches confirm the `Sandbox` (`UID == sandboxUID`, non-system namespace, not deleting) owns a `Running`, non-deleting Anchor Pod with `pod.Spec.NodeName == runnerNode`.
     - **`instanceUID` is attribution, not authentication (changed from the first draft).** The runner both asserts it and would have written it to status, so checking one against the other proves nothing, and waiting for the gateway's watch cache to see it would put an API round trip in front of every sub-second resume. It is logged in decision events to separate a Sandbox's life before and after a snapshot or resume. Stream tracking and narrowing cancellation stay keyed by Anchor Pod UID, as today.
     - **Inherent limit:** a compromised sandbox node can act as any Sandbox scheduled on that node. It cannot act as a Sandbox on another node.
  4. **`boxe-runner` writes no `Sandbox` status (changed from the first draft).** The first draft had the runner write `sandboxes/status` behind an admission policy keyed on the object's "bound node"; an admission policy cannot look up the Anchor Pod, and the only node field on the object would have been writable by the runner itself. Instead the runner reports through the Anchor Pod: `/boxe anchor` turns Ready when the runner signals Guest readiness over `guest.sock` and exits non-zero when the VM dies, and `boxe-controller` derives `Sandbox` status from the Pod exactly as it does on `main`.
  5. **`boxe-runner` discovers Anchor Pods via a standard `client-go` Pod informer (`fieldSelector=spec.nodeName=<node>`) (revised for stability).** `boxe-controller` renders the resolved VM spec (image, command, args, env, resources, security level, disk, ready command, `fromSnapshot`, `paused`) into Anchor Pod annotations (enforcing a safe byte budget below Kubernetes's 256 KiB metadata limit), and `boxe-runner` watches only Pods scheduled to its node via the versioned Kubernetes API rather than scanning kubelet's private downward-API directory layout. This gives instant watch propagation for `spec.paused` and avoids coupling to kubelet internals.
     - **Authenticity:** the runner acts only on Pods carrying `boxe.ai/class` (and owned by a `Sandbox`). Existing `boxe-class-label` and `boxe-sandbox-owner` admission policies let only `boxe-controller` set that label or own a Pod on behalf of a `Sandbox`, so nobody else can make the runner start a VM.
     - **Accepted tradeoff (documented in `docs/security.md`):** Kubernetes RBAC cannot enforce `fieldSelector=spec.nodeName` server-side, so a compromised sandbox node with `list`/`watch` on `pods` can read Anchor Pod specs (including `Sandbox.spec.env`) of Sandboxes on other nodes. Real credentials never enter `Sandbox.spec.env` (they stay in Credential Providers), and cross-node egress impersonation remains blocked by `boxe-egress`'s node-bound token check.
     - **What the runner's `ServiceAccount` keeps:** `get`/`list`/`watch` on `pods` (filtered by `spec.nodeName` in client-go), read `ClusterTrustBundle` `boxe.ai:guest-trust:primary`, read `SandboxSnapshot`s (their specs hold no user data), and write `sandboxsnapshots/status`. It holds zero read access to `Sandbox`, `SandboxClass`, `EgressPolicy`, or `Secret`, and zero write access to `pods` or `sandboxes/status`.
     - The runner writes `sandboxsnapshots/status` (§5.1) under a node-scoped guard. `boxe-controller` stamps the immutable label `boxe.ai/node` on each `SandboxSnapshot`; the runner holds only the `status` subresource, so it cannot change metadata. A CEL `ValidatingAdmissionPolicy` (`boxe-runner-snapshot-status`) admits a runner status write only when `object.metadata.labels['boxe.ai/node']` equals `request.userInfo.extra['authentication.kubernetes.io/node-name'][0]`, and only if the controller-owned status fields are unchanged.

### Reversal 3: `Sandbox` → Anchor Pod, not `Sandbox` → Kata Pod

- **Amends:** *"CRD-only API, typed `SandboxClass`es, and direct `Sandbox` → `Pod` rendering"*. The controller still renders one same-named Pod per `Sandbox` without adopting existing Pods; the Pod stops being the workload and becomes a zero-privilege anchor for scheduling, quota, exec, and logs (§4.1). `internal/sandboxrender`, `internal/sandboxreconcile`, `internal/sandboxbinding`, and `internal/sandboxpod` are adapted, not deleted. `internal/fence` (the Cilium fence and its four admission policies) is removed.

---

## 4. Component Architecture: Zero-Privilege Anchor Pod + Host `boxe-runner`

```
┌────────────────────── Control Plane & Gateway Nodes ──────────────────────┐
│ boxe-controller (Sandbox, SandboxClass, SandboxSnapshot, Anchor Pod)      │
│ boxe-identity   (RS256 Sandbox Tokens, OIDC discovery & JWKS)             │
│ boxe-credprovider-k8s · boxe-credprovider-aws                             │
│ boxe-egress     (boxe-extproc :8443 + DNS relay + loopback Envoy :8444)   │
└────────────────────────────────────▲──────────────────────────────────────┘
                                     │ TLS 1.3 + H2 (mTLS boxe-runner-id)
                                     │ + node-bound runner SA token
                                     │ + (namespace, sandbox, uid, instanceUID)
┌────────────── Sandbox Node (dedicated, tainted, KVM + XFS) ───────────────┐
│  ┌─────────────────────────────────────────────────────────────────────┐  │
│  │ Anchor Pod (<name>, UID 65532, drop ALL caps, deny-all NetPol)      │  │
│  │   /boxe anchor  <──>  emptyDir runner-sock/guest.sock               │  │
│  └─────────────────────────────────▲───────────────────────────────────┘  │
│                                    │ bind via /var/lib/kubelet/pods/<uid> │
│  ┌─────────────────────────────────▼───────────────────────────────────┐  │
│  │ boxe-runner DaemonSet (privileged: /dev/kvm, netns, systemd, XFS)   │  │
│  │   per-VM terminator listeners · exec/log bridge · image builder     │  │
│  └────────┬───────────────────────────────────┬────────────────────────┘  │
│           │ per-VM netns + nftables           │ host systemd service      │
│           ▼ (only 10.200.0.1:8443 & :53)      ▼ (CPUQuota, MemoryMax)     │
│  ┌──────────────────────┐    ┌─────────────────────────────────────────┐  │
│  │ 10.200.0.1 (:8443/53)│◄───│ Jailed Firecracker microVM (6.1 kernel) │  │
│  │ sockets held by      │tap0│ /dev/vda Guest OS + /dev/vdb OCI ext4   │  │
│  │ boxe-runner          │    │ boxe-forwarder · boxe-guest-agent (vsock)│ │
│  └──────────────────────┘    │ workload (NonRoot / Root / Privileged)  │  │
│                              └─────────────────────────────────────────┘  │
└───────────────────────────────────────────────────────────────────────────┘
```

### 4.1 The Anchor Pod

`boxe-controller` renders one minimal Anchor Pod per `Sandbox` (owned via `controller: true`).

1. **No aggregated API server for `exec` / `shell` / `logs`:**
   - `boxectl` (`internal/sandboxcli/exec.go`) keeps using native `pods/exec` with the user's kubeconfig, preserving client-side RBAC and audit logging.
   - The Anchor Pod runs distroless `/boxe anchor` (`runAsNonRoot: true`, `runAsUser: 65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities: drop: [ALL]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`, deny-all `NetworkPolicy`, **no `hostPath`**) with a single `emptyDir` (`runner-sock`), while the controller-rendered VM spec lives on Anchor Pod annotations watched by `boxe-runner` (Reversal 2, point 5).
   - `boxe-runner` binds `guest.sock` inside `/var/lib/kubelet/pods/<podUID>/volumes/kubernetes.io~empty-dir/runner-sock/`:
     - Container `main` (`/boxe anchor`) streams Guest console/workload stdout+stderr from `guest.sock`, so `kubectl logs` works natively.
     - `boxectl sandbox exec` / `shell` invokes `["/boxe", "guest-exec", ...]` via `pods/exec`, multiplexing stdin/stdout/stderr/TTY-resize over `guest.sock` -> `boxe-runner` -> `AF_VSOCK` -> `boxe-guest-agent` in that Sandbox's microVM.
   - **`guest.sock` is a user-facing API.** `pods/exec` lets a user run any command in the anchor container, so the socket protocol, not `/boxe guest-exec`, is the trust boundary. It must expose only that Sandbox's exec and log streams, and `boxe-runner` must treat every byte on it as hostile.
2. **Native `kube-scheduler`, `ResourceQuota`, and immutable node placement:**
   - The Anchor Pod requests the Sandbox's full CPU and memory and carries `ClassPlacement` plus the mandatory `boxe.ai/sandbox-node: "true"` selector and toleration.
   - Host capacity is planned on fully dirtied Guests (`N × Guest RAM`); page-cache sharing across clones is headroom, never scheduler overcommit.
   - Once bound, `pod.Spec.NodeName` is immutable, giving `boxe-egress` its tamper-proof node anchor.
   - For `fromSnapshot` Sandboxes, `boxe-controller` pins the Anchor Pod to the snapshot's node. If that node is full the Pod stays `Pending` and the `Sandbox` reports why.
3. **Lifecycle coupling between the Pod and the VM (new):** the VM lives in a systemd unit outside the Pod, so the two can diverge. The rules:
   - **VM dies** → `/boxe anchor` exits non-zero → Pod `Failed` → controller reports it. A `Sandbox` is never silently restarted.
   - **Pod is deleted or evicted** → on `SIGTERM`, `/boxe anchor` asks the runner over `guest.sock` to stop the VM and exits only when the runner confirms, bounded by `terminationGracePeriodSeconds`.
   - **Pod disappears while the runner is down** → the VM is an orphan holding RAM the scheduler now believes is free. On start and on a periodic resync, the runner stops every `boxe-vm-*` unit, `netns`, tap, and disk whose Anchor Pod UID is no longer bound to its node. The overcommit window equals the runner's downtime and each orphan stays bounded by its `MemoryMax`.
   - *Rejected alternative:* a finalizer on the Anchor Pod that the runner removes would close the window completely, but needs `patch pods` for the runner in every sandbox namespace, guarded by another admission policy.

*(Rejected alternative: a podless CR-only runner would remove the ~3 MiB anchor process at the cost of building and securing a custom bin-packing scheduler and an aggregated `sandboxes/exec` + `sandboxes/log` API server.)*

### 4.2 OCI Workload Images, Disk Layout, and `SandboxClass` Parity

Every `SandboxClass` and `Sandbox` field on `main` stays supported except `runtimeClassName` (guardrail 1).

- **Custom `6.1` Guest kernel:** Firecracker's CI `6.1` config plus [`kernel-fragment.config`](kernel-fragment.config) (`CONFIG_MODULES=n`, cgroups v2, namespaces, `OVERLAY_FS`, `VETH`, `BRIDGE`, `NF_TABLES`, `NFT_MASQ`, `IP_VS`, legacy/nft `iptables`, `VMGENID`, `VIRTIO_VSOCKETS`). The kernel and the base Guest OS image are release artefacts; how they reach nodes (inside the `boxe` image or as a separate OCI artefact) is decided in Slice 1.
- **`/dev/vda` (Guest base OS, XFS-reflinked `ext4`):** minimal userland running VM init, `boxe-forwarder`, and `boxe-guest-agent` (`AF_VSOCK` port `5000`).
- **`/dev/vdb` (workload OCI image, XFS-reflinked `ext4`):** converted once per image digest into `/var/lib/boxe-runner/images/<digest>.ext4` and cloned per Sandbox with one `FICLONE`.
  - **Image conversion handles untrusted input and is confined, using standard tools (revised).** Layer tarballs are attacker-controlled (path traversal, hardlinks, device nodes, xattrs), and `boxe-runner` is privileged. The runner only **downloads** OCI layers and verifies digests; it never extracts them on the host. Extraction runs inside a throwaway jailed **builder microVM** with no network device using existing standard tools (**`umoci unpack`** + **`mkfs.ext4 -d`**) — never hand-written OCI tar/whiteout extraction code. Layers go in on a read-only drive, the `ext4` comes out on a second drive. A hostile layer can at worst produce a hostile Guest disk, which is what the image author could ship anyway.
    - *Rejected alternative:* having the node's container runtime pull and unpack, then building the `ext4` from its snapshot. Less code, but it couples `boxe-runner` to containerd specifically and its confinement cannot be proven with the same jailer gate.
  - **Still to design in Slice 1:** registry authentication (v1: anonymous and node-level credentials only; `imagePullSecrets` stays on the after-v1 roadmap), `ext4` sizing, image garbage collection, and honouring image `ENTRYPOINT`/`ENV`/`USER`.
  - **Why block-backed `ext4` matters for `dockerd` + `kind`:** Linux forbids an `overlayfs` upperdir on another `overlayfs`. With `/dev/vdb` a real `ext4` device, `Privileged` Sandboxes run `dockerd` (`overlay2`) and `kind` natively while every block write stays CoW on host XFS.
- **`/dev/vdc` (optional `SandboxClass.spec.disk`):** sparse XFS-backed `ext4` of exact `disk.size` mounted at `disk.mountPath`.
- **In-Guest security levels & trust bundle:**
  - `boxe-guest-agent` applies `ClassSecurity` (`NonRoot` with `runAsUser`/`runAsGroup` + zero caps + `NO_NEW_PRIVS` + default seccomp; `Root` with UID 0 + `addCapabilities`; `Privileged` with full Guest capabilities + cgroup v2 delegation) and runs `readyCommand`.
  - `boxe-runner` delivers the current `ClusterTrustBundle` (`boxe.ai:guest-trust:primary`) over vsock to `/etc/boxe/trust/ca-bundle.pem` (and `/run/boxe/trust`) at cold boot **and on every restore/resume**, so clones never run with stale roots.
- **Node storage is a shared, finite resource (new).** Every VM disk, image, and snapshot is a sparse CoW file on one XFS volume; if it fills, every Guest on the node gets I/O errors. The runner refuses new cold boots, restores, and snapshots below a free-space watermark (fail closed, reported as a condition). Per-namespace limits use native object-count quota (`count/sandboxsnapshots.boxe.ai`).

---

## 5. CRD & API Changes (`api/v1alpha1`, group `boxe.ai`)

All schema changes preserve the *"absence allows less"* rule (`api/v1alpha1/sandbox_crd_test.go`).

### 5.1 New Namespaced CRD: `SandboxSnapshot` (`sandboxsnapshots.boxe.ai`, shortName `boxsnap`)

```yaml
apiVersion: boxe.ai/v1alpha1
kind: SandboxSnapshot
metadata:
  name: kind-ready
  namespace: research
  labels:
    boxe.ai/node: boxe-fc-1   # stamped by boxe-controller, immutable
spec:
  sourceSandbox: seed-box   # immutable; must exist in 'research'
status:
  # written by boxe-controller
  class: {name: integration-privileged, uid: "...", generation: 4}
  sourceSandboxUID: "..."
  resources: {cpu: "4", memory: 8Gi}
  # written by boxe-runner on the labelled node
  phase: Ready              # Pending | Ready | Failed | Incompatible | Lost
  runtime: {firecracker: v1.18.0, guestKernel: 6.1.194, arch: x86_64}
  sizeBytes: 8589934592
  conditions: [...]
```

- **Creation flow:** `boxe-controller` validates `sourceSandbox` in the same namespace, stamps the node label, and records class UID + generation and resources. `boxe-runner` on that node pauses the VM, `FICLONE`-reflinks `/dev/vda`, `/dev/vdb` (and `/dev/vdc`) alongside `vmstate` and `mem_file` into `/var/lib/boxe-runner/snapshots/<snapshotUID>/` (`0600`), resumes the source with a fresh `instanceUID` and a vsock entropy reseed (its state just branched), and marks the snapshot `Ready`.
- **Cost, stated:** snapshots are `Full`. Each writes the whole Guest RAM (8 GiB measured at 0.494 s/GiB) and the source Sandbox is paused for that long (~4 s at 8 GiB).
- **Incompatibility and loss:** a snapshot whose recorded `runtime` differs from the node's current tuple becomes `Incompatible`; one whose node is gone becomes `Lost`. Neither can be restored. A template baked from a recipe can be rebuilt; a snapshot of live user state cannot, and node replacement or a Firecracker/Guest-kernel upgrade destroys it. This is documented as a v1 limitation.
- **Lifecycle & GC (controller-owned finalizer):** `boxe-controller` owns the finalizer `boxe.ai/runner-snapshot` (keeping `boxe-runner` strictly `status`-only with zero metadata write RBAC). When a `SandboxSnapshot` is deleted (`deletionTimestamp != nil`), `boxe-runner` waits for any in-flight restore to finish, deletes `/var/lib/boxe-runner/snapshots/<snapshotUID>/`, and sets condition `CleanedUp: True` via `sandboxsnapshots/status` (under `boxe-runner-snapshot-status`). `boxe-controller` removes the finalizer once `CleanedUp: True` or when the snapshot is `Lost` (node deleted).

### 5.2 `SandboxSpec` Extensions: `fromSnapshot` and `paused`

1. **`spec.fromSnapshot` (`*string`, optional, immutable):** one primitive for pre-baked template resume and live N-way fork.
   - Creating N `Sandbox` CRs with `className: X` and `fromSnapshot: kind-ready` requires `kind-ready` to be `Ready` in the **same namespace** with a matching class, and schedules their Anchor Pods on its node. The user's RBAC `use` on the class is checked as for any Sandbox.
   - **A snapshot must not outlive a narrowing of its class (new).** A snapshot is a Guest already booted under the class as it was. Restore is refused (`ClassChanged`) unless the class's UID and generation equal those recorded in the snapshot; otherwise tightening a class's image list or lowering `Privileged` to `NonRoot` could be undone by restoring an old snapshot. This is deliberately coarse: any class edit invalidates its snapshots. Comparing only the security-relevant fields is a later refinement.
   - With `fromSnapshot` set, `image`, `command`, `args`, and `env` are refused by CEL, and `resources` must equal the snapshot's.
   - Each clone is its own `Sandbox` with its own name, so its SPIFFE ID and the `EgressPolicy` set selected by its labels are its own.
   - **Restore sequence in `boxe-runner`:**
     1. `FICLONE` the snapshot drives into `/var/lib/boxe-runner/vms/<sandboxUID>/` inside the jailer chroot;
     2. create a fresh `netns` + `nftables` fence, with terminator listeners closed, and a fresh `instanceUID`;
     3. start jailed Firecracker in `boxe-vm-<sandboxUID>.service`, so the cgroup exists **before** `PUT /snapshot/load` and private CoW growth is bounded by `MemoryMax`;
     4. `PUT /snapshot/load` (`mem_backend: File`, `resume_vm: true`);
     5. run vsock `fixup` (`RNDADDENTROPY` + `RNDRESEEDCRNG`, fresh `boot_id` bind-mount content, `/etc/machine-id`, hostname, `eth0`-scoped neighbour/conntrack flush, `CLOCK_REALTIME` step, fresh `ca-bundle.pem`), and only then open the terminator, so no Guest packet leaves before the fixups finish.

2. **`spec.paused` (`bool`, optional, default `false`):**
   - `SandboxSpec`'s CEL rule (`self == oldSelf`) is narrowed so every field except `paused` stays immutable.
   - `paused: true`: `boxe-runner` closes that VM's terminator listeners and open streams **locally and immediately** (no dependence on the gateway seeing a status change), then pauses vCPUs. The Anchor Pod turns not-Ready and the controller reports `Paused`.
   - `paused: false`: the runner resumes vCPUs under a fresh `instanceUID`, steps `CLOCK_REALTIME`, refreshes `ca-bundle.pem`, reopens the terminator, and the Pod turns Ready.
   - **What pause does not do:** a paused Sandbox keeps its full RAM, its disks, and its scheduler reservation; only CPU is released. Releasing memory means snapshot-to-disk and stopping the VMM, which is `SandboxSnapshot` + delete + `fromSnapshot`. v1 ships no first-class "hibernate"; it is built on `SandboxSnapshot` later only if there is demand, and the user docs say so.

3. **`SandboxStatus` & `boxe-identity`:** status keeps its current fields (`Phase`, `Class`, `Binding`, `Pod`, `PodUID`, `Node`, `PodPhase`, `SPIFFEID`, `Labels`, `EgressPolicies`, `Warnings`, `Conditions`), all still written by `boxe-controller`; `Phase` gains `Paused`. `boxe-identity` keeps validating the `Sandbox` and its live Pod, which is now the Anchor Pod.

### 5.3 v1 Limitations Introduced by Single-Node Storage

- A snapshot or template exists on exactly one node. A pre-baked class template is therefore usable only on the node that baked it; baking per node (or on demand per node) is after-v1 work, added to `docs/dev/roadmap.md` in Slice 0.
- A fork fan-out is limited to the free capacity of the snapshot's node.
- Draining or replacing a sandbox node destroys its snapshots. On managed node groups that rotate nodes, snapshots are short-lived by construction.

---

## 6. Test Environments

### 6.1 Cluster shape (revised for standard Linux nodes)

Kubernetes runs as a **real two-node Linux cluster (`kubeadm`, Kubernetes 1.37+)** across two dedicated Proxmox VMs, rather than `kind` containers-as-nodes. Each node has a real Linux kernel, real host `systemd`, real `/dev/kvm`, and a real XFS `reflink=1` block disk at `/var/lib/boxe-runner`, eliminating `kind` container-in-container systemd/cgroup/jailer quirks. Two sandbox nodes are required from Slice 2 on: the cross-node impersonation test is meaningless on one.

### 6.2 Authoritative environment: Two Proxmox VMs on `ms01-1` (`100.118.19.95`)

Apple Silicon Lima (`VZ`) fails post-restore `File`-backed snapshots (nested 4 KB Stage-2 faults, `VirtualMachineStateError`), so snapshot work cannot gate on the Mac. On `ms01-1`: `kvm_intel` `nested=Y`, `local-lvm` has ~1.63 TiB free, and ~28–29 GiB RAM is free alongside Talos VMs (`120–122`) and LXC (`100`). To keep the hypervisor host clean, we run two Ubuntu `24.04` x86_64 cloud-image VMs (`cpu: host`, balloon disabled, `virtio` NIC on `vmbr0`, reached via SSH `ProxyJump` or Tailscale, kubeconfig context `boxe-fc-dev`, never touching Lima `boxe`/`boxe2` or the Talos VMs):

- **`VMID 150`, `boxe-fc-1` (control plane + sandbox worker 1):** `4` vCPUs, **`14 GiB` fixed RAM**, `40 GiB` OS (`ext4`) + `100 GiB` XFS `reflink=1,crc=1` (`/var/lib/boxe-runner`). Runs control plane + 5× `2048 MiB` (or 3× `3072 MiB`) clone gates cleanly under the scheduler.
- **`VMID 151`, `boxe-fc-2` (sandbox worker 2):** `4` vCPUs, **`8 GiB` fixed RAM**, `40 GiB` OS (`ext4`) + `60 GiB` XFS `reflink=1,crc=1` (`/var/lib/boxe-runner`). Provides the real second sandbox node for cross-node `403` impersonation proofs (`22 GiB` combined RAM across both VMs).
- **Nested-KVM pre-flight (Slice 0):** run `hack/kind-fork-spike/run-remote-x86.sh` inside `boxe-fc-1` (`--phase all --mem-mib 2048 --restore-iters 20 --clones 5 --density-idle-sec 15`). Pass: `OVERALL: PASS`, zero `kind` crash loops, clean cgroup/fence behaviour; record nested-vs-bare-metal latency.

### 6.3 CI and the local loop

- **CI:** `e2e.yaml` already runs on GitHub-hosted `linux/amd64` runners with `/dev/kvm`. It swaps `hack/kata-up.sh` for the runner setup and a loop-backed XFS volume. CI proves function and confinement; latency targets are asserted only on `ms01-1`. The Slice 0 pre-flight is also run once on a hosted runner to confirm restore works under its nested virtualisation; if it does not, snapshot suites run on a self-hosted runner and that becomes a release dependency.
- **Local `make gate` on the Mac** is retired; cluster gates run against `boxe-fc-dev`. Cold boot did pass on Lima `arm64` (spike Day 1), so if the remote round trip proves too slow by the end of Slice 1, a cold-boot-only `arm64` smoke path (Slices 1–2 suites, snapshot suites skipped) is added then, accepting an `arm64` Guest kernel and rootfs that are maintained but never shipped.

---

## 7. Vertical Implementation Slices & Verification Gates

Every slice ends with `make check` green and an end-to-end test from inside a real Firecracker Guest. Within a slice, gate 1 is the unproven mechanism from §2; if it fails, stop and report before building on it.

### Slice 0 — Environment, Pre-Flight & Design-Decision Baseline
- Rebase onto `main`; provision `boxe-fc-1` (`VMID 150`) and `boxe-fc-2` (`VMID 151`) on Proxmox; bootstrap two-node `kubeadm` Kubernetes `1.37+` + `cert-manager` with `boxe.ai/sandbox-node` labels/taints.
- Record the approved architecture in `AGENTS.md`, `GLOSSARY.md` (new terms: Anchor Pod, runner, terminator, snapshot, fork), `docs/dev/design-decisions.md`, `docs/dev/architecture.md`, and `docs/dev/roadmap.md`.
- **Gate:** nested `fc-spike` `OVERALL: PASS` in `boxe-fc-1` (and on a GitHub-hosted runner, or a recorded decision to self-host); both nodes Ready; `make check` green.

### Slice 1 — Cold-Boot `boxe-runner` + Anchor Pod (Remove Kata)
- **Gate 1 (do first, with a stub Guest):** jailed Firecracker in a `boxe-vm-*.service` started from the runner container survives `kubectl rollout restart ds/boxe-runner` and `kill -9` of the runner, and is re-adopted. Jailer chroot, non-root UID, and seccomp are verified from the host.
- Package the Guest kernel and base OS (`boxe-forwarder` + `boxe-guest-agent`) and decide their distribution.
- Implement confined image conversion (builder microVM running `umoci unpack` + `mkfs.ext4 -d`) and the XFS `FICLONE` cache in `internal/runner/image/`.
- Turn the rendered Pod into the Anchor Pod, carrying the rendered VM spec in annotations (with a safe byte-budget check); give `boxe-runner` a standard `client-go` Pod informer (`fieldSelector=spec.nodeName=<node>`) and zero access to `Sandbox`, `SandboxClass`, `EgressPolicy`, or `Secret`; implement `cmd/boxe runner`, `cmd/boxe anchor`, `guest-exec`, the `guest.sock` bridge, the Pod/VM lifecycle rules of §4.1, and orphan reaping. Remove `runtimeClassName`, `deploy/kata/`, and `hack/kata-up.sh`.
- **Gate:** `boxectl sandbox create/get/exec/shell/delete` and `kubectl logs` pass for `NonRoot`, `Root`, and `Privileged` (`dockerd` + `kind create cluster` Ready). A runner rollout leaves Sandboxes and their `kind` clusters running. Deleting an Anchor Pod while the runner is stopped leaves no VM, unit, `netns`, tap, or disk once the runner returns. A hostile image (traversal, hardlink, device-node layers) writes nothing outside its own `ext4`. A hostile client on `guest.sock` reaches only its own Sandbox. A Pod on a sandbox node that imitates an Anchor Pod without the guarded `boxe.ai/class` label starts no VM, and the runner's `ServiceAccount` is refused `get`/`list` on `sandboxes`, `sandboxclasses`, `egresspolicies`, and `secrets` (and refused `patch`/`update` on `pods` and `sandboxes/status`). Record the edit-test round trip against `boxe-fc-1`/`boxe-fc-2` and decide the `arm64` smoke path.

### Slice 2 — Host Fence, Terminator & Gateway Identity Swap
- **Gate 1 (do first):** from a real second node, a runner presenting the shared `boxe-runner-id` certificate and **its own** node-bound token is refused (`403`) for a Sandbox whose Anchor Pod is on the first node; with a token replayed from the first node's runner Pod it is accepted only for the first node's Sandboxes. This replaces the spike's per-node-certificate stub.
- Integrate the per-VM `netns` + `nftables` fence (`internal/runner/fence/`) and the in-runner terminator and DNS listeners.
- Update `boxe-egress` (`internal/egress/authn.go`, `watch.go`) to the three checks of Reversal 2; add `instanceUID` to decision events; keep stream tracking keyed by Pod UID.
- Add `boxe-runner-id` to `boxe-ca.yaml` and its guard; remove `internal/fence` and the `boxe-fence-*` policies; keep `internal/arch_test.go` boundaries current.
- **Gate:** `TestThreatMatrix` and `TestFenceThreatMatrix` ported (hostile Guest root, all 11 raw-socket/ARP/IPv6/DNS/peer-netns vectors, spoofed `X-Boxe-*`, cross-node `403`), plus `TestEgressGateway`, `TestEgressGatewayFailures`, `TestCredentials`, `TestDNSRelay`, `TestCARotation`, `TestGuestTrust`, `TestSandboxIsolation`, and `TestEgressConfinement` (nested Docker, zero secret bytes in Guest RAM and disk). Killing the runner leaves egress refused, not open.

### Slice 3 — `SandboxSnapshot` & `fromSnapshot` (Template Resume + Live N-Way Fork)
- Add the `SandboxSnapshot` CRD (`api/v1alpha1/sandboxsnapshot_types.go`, `docs/reference/sandboxsnapshot.md`), the `boxe-runner-snapshot-status` admission policy, `Sandbox.spec.fromSnapshot`, and `boxectl sandbox snapshot` / `create --from-snapshot`.
- Implement pause + multi-drive `FICLONE` + `PUT /snapshot/create` (with source `instanceUID` rotation and reseed), cgroup-first `File`-backed load, pre-egress `fixup`, the runtime-tuple and class-generation checks, the free-space watermark, and finalizer-backed GC.
- **Gate:** 5-way concurrent `dockerd` + `kind` template resume and 5-way live fork: 5/5 distinct SPIFFE IDs and `instanceUID`s in decision events, 5/5 distinct `getrandom`/`boot_id`/`machine-id`/hostname, zero secret bytes across clones' RAM and disks, HTTP `200` on pre-existing `kind` pods with zero restarts, sub-second `kind` Ready on `ms01-1`. Negative cases: restore after a class edit is refused; restore in another namespace or class is refused; a runner on the other node cannot mark a snapshot `Ready`; snapshot creation is refused below the watermark and beyond the namespace's object quota.

### Slice 4 — In-Place Pause & Resume (`Sandbox.spec.paused`)
- Narrow the `SandboxSpec` immutability rule, add `boxectl sandbox pause` / `resume`, and implement the local stream cut and resume fixups.
- **Gate:** Guest processes and `kind` pods survive pause/resume; open `CONNECT` tunnels drop at pause without waiting on the API; egress works again after resume under a new `instanceUID`; no other `spec` field becomes mutable.

### Slice 5 — Failure Modes, Full Gate & Documentation Audit
- Port `TestFailureModes`: runner `SIGKILL` (fence persists, VMs re-adopted), API staleness fail-closed, rogue Guest `MemoryMax` OOM containment without harming siblings, full XFS volume, snapshot `Incompatible`/`Lost` transitions, orphan cleanup.
- Audit reference docs (`api/v1alpha1/docs_reference_test.go`), site content (`tools/site-content`), `NOTICE`, `test/e2e/select.conf`, and `docs/security.md` (residual risks: compromised node acts as its own Sandboxes; userspace PRNG state shared across forks; snapshots are unencrypted Guest RAM at rest on the node).
- **Gate:** `make check` and `make gate-full` pass with zero leaked host `netns`, systemd units, taps, images, or snapshots.

---

## 8. Decisions Taken in Review

1. **Anchor Pod kept**, with the Pod/VM lifecycle rules of §4.1.
2. **Terminator runs inside `boxe-runner`.** Simplest, fail closed, no credentials outside the pod. Accepted cost: a runner rollout resets that node's egress streams and exec sessions.
3. **Images are converted in a network-less builder microVM using standard tools (`umoci unpack` + `mkfs.ext4 -d`)**, avoiding both host tar extraction and custom OCI whiteout code.
4. **Pause is CPU-only in v1.** Hibernate is built on `SandboxSnapshot` later, only on demand.
5. **No `arm64` development path for now.** Revisited at the end of Slice 1 on measured round-trip time (§6.3).
6. **`boxe-runner` uses a standard `client-go` Pod informer (`fieldSelector=spec.nodeName=<node>`)** rather than scanning kubelet's private downward-API directories, keeping zero read access to `Sandbox`, `SandboxClass`, `EgressPolicy`, or `Secret`, and zero write access to `pods` or `sandboxes/status` (Reversal 2, point 5).
7. **`boxe-controller` owns the `boxe.ai/runner-snapshot` finalizer**, so `boxe-runner` remains strictly `status`-only on `SandboxSnapshot` (§5.1).
8. **Per-node templates are after v1**, tracked in `docs/dev/roadmap.md`.
9. **`fromSnapshot` contract accepted** with the class-generation check; shared userspace PRNG state across forks is documented in `docs/security.md`.
10. **Two real Linux VMs on Proxmox (`VMID 150` `boxe-fc-1` `14 GiB` + `VMID 151` `boxe-fc-2` `8 GiB`, `kubeadm` 1.37+)** replace `kind`-in-VM so `jailer`, host `systemd`, `/dev/kvm`, and XFS `reflink=1` run on real Linux nodes (§6.1–6.2).

Nothing in this plan is open. Each unproven mechanism in §2 can still overturn a decision above; when one fails its gate, work stops and the failure is reported before any workaround.
