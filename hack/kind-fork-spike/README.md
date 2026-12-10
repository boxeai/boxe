# Firecracker `kind`-survives-forking spike (Days 1–5)

This directory contains a standalone, reproducible spike harness to test whether a Firecracker microVM running `dockerd` and a `kind` cluster can survive full memory+disk snapshot/restore, N-way concurrent cloning, post-restore uniqueness fixups, live workload forking, hostile-root per-VM host fencing, channel-bound identity, fail-closed termination, and cgroup v2 memory density/containment.

> **Important:** Production latency verdicts (sub-100 ms restore p99, first `docker run` p99, live fork s/GB) **must** be measured on **bare-metal `x86_64` Linux** with NVMe and XFS. Running on macOS uses a dedicated Lima `arm64` nested-virtualization VM (`boxe-fc-spike`) for **functional survival smoke testing** only.

## Layout

- `kernel-fragment.config`: Kconfig additions on top of Firecracker's CI 6.1 Guest config (`CONFIG_MODULES=n`), enabling netfilter/nftables/iptables-nft/IPVS/overlayfs/cgroups/namespaces/vsock/VMGenID/`/proc/config.gz`.
- `vm-up.sh`: Creates/starts a dedicated Lima VM (`boxe-fc-spike`, refusing `boxe`/`boxe2`) on macOS.
- `setup-host.sh`: Installs build/runtime packages, downloads pinned Firecracker (`v1.18.0`), provisions an XFS `reflink=1` workspace (`/var/lib/fc-spike`), and sets host sysctls.
- `build-kernel.sh`: Builds a custom `6.1` Guest kernel (`vmlinux` on `x86_64`, `Image` on `aarch64`).
- `build-rootfs.sh`: Builds an Ubuntu 24.04 Guest rootfs (`systemd`, `docker.io`, `kind`, `kubectl`, `docker-check-config.sh`, `boxe-spike-agent`) plus a 20 GiB block-backed `docker.ext4`.
- `guest-agent/`: Static Go `AF_VSOCK` port `5000` daemon (`ping`, `fixup`, `exec`, `dirty_mem`, `prep_snapshot`, `write_sentinel`, `fence_probe`).
- `fc-spike/`: Host orchestrator running Days 1–5 (`--phase days1-3|days4-5|all`), per-netns `nftables` fences, DNS/mTLS channel terminators, stub `boxe-egress` (`internal/sigv4`), `/proc/<pid>/fd` disk-inode isolation checks, uniqueness verification, RAM/disk secret scanning, cgroup v2 density/`memory.max` containment, and pass/kill evaluation.
- `run.sh`: End-to-end entrypoint (dispatches to Lima on macOS, runs directly on bare-metal Linux).
- `run-remote-x86.sh`: Builds `linux/amd64` artifacts off-host on macOS and runs the bare-metal spike over SSH on a remote `x86_64` Linux/Proxmox host without installing packages remotely.

## Usage

### Bare-metal `x86_64` Linux (authoritative pass/kill run)

```sh
sudo ./hack/kind-fork-spike/run.sh
# Defaults on amd64: --mem-mib 8192 --vcpus 4 --restore-iters 50 --clones 5 --dirty-mib 1024
# Optional page-cache prefetch test:
sudo ./hack/kind-fork-spike/run.sh --prefetch

# Or from macOS against a remote bare-metal x86_64 Linux / Proxmox host (zero remote packages installed):
./hack/kind-fork-spike/run-remote-x86.sh <ssh-host> -- --mem-mib 8192 --vcpus 4 --restore-iters 50 --clones 5 --dirty-mib 1024
./hack/kind-fork-spike/run-remote-x86.sh <ssh-host> --cleanup-remote
```

### macOS Apple Silicon (functional smoke test in `boxe-fc-spike`)

```sh
./hack/kind-fork-spike/run.sh
# Defaults on arm64: --mem-mib 3072 --vcpus 2 --restore-iters 10 --clones 5 --dirty-mib 256
```

## Pass / Kill Criteria (Days 1–5)

| Phase | Criterion | Target |
|---|---|---|
| Day 1 | `docker check-config.sh` + `docker run` + `kind` Ready | Pass |
| Day 2 | Restore-to-first-vsock-cmd | `p50 <= 50 ms`, `p99 <= 100 ms` (bare-metal) |
| Day 2 | `kind` Ready <= 30 s, crash loops <= 1/20, clone disk inode isolation | Pass |
| Day 3a | 5-way template fork: all `kind` Ready <= 10 s, first `docker run` <= min(2x warm, 2 s), 5/5 unique `getrandom`/`boot_id`/`machine-id`/hostname, isolated state | Pass |
| Day 3b | Live fork of dirtied Sandbox with deployed `spike-app` pod: 5/5 serve HTTP 200 with 0 restarts, independent cluster state, unique identities | Record s/GB; Pass |
| Day 4 | Hostile-root fence (11 negative vectors, 0 sink/peer hits, allowed+denied DNS, 5/5 unique identities after fixups) | Pass (fail closed) |
| Day 5 | Channel-bound mTLS identity (5 distinct IDs, spoof ignored, node-authorizer `403`, header inject + SigV4, `0` secret leaks + sentinel match), fail-closed `nftables` persistence after terminator kill, 10-min 5-clone density + rogue `memory.max` OOM containment | Pass |

## Bare-metal `x86_64` results (`ms01-1`, Proxmox host)

Authoritative Days 1–3b pass/kill run executed via `run-remote-x86.sh` on bare-metal `x86_64` Linux (`ms01-1`: 12th Gen Intel Core i5-12600H, 16 CPUs, 62 GiB RAM, kernel `7.0.2-6-pve`, `/dev/kvm`, loop-backed XFS `reflink=1`, Firecracker `v1.18.0`, custom Linux `6.1.194` `x86_64` Guest kernel, `prefetch=false`).

**Config:** `--mem-mib 8192 --vcpus 4 --restore-iters 50 --clones 5 --dirty-mib 1024 --clock-jump-sec 120` — **OVERALL: PASS**

| Phase | Measurement | Observed | Target |
|---|---|---|---|
| Day 1 | Guest + `dockerd` boot | 2 s | — |
| Day 1 | `docker-check-config.sh` (Generally Necessary) | Pass | Pass |
| Day 1 | Warm `docker run --rm alpine:3.21 true` | median 236.22 ms (212.81–329.64 ms) | — |
| Day 1 | `kind create cluster` (`kindest/node:v1.37.0`) | 25.9 s (0 restarts) | Ready |
| Day 2 (50 restores, iter 1 `+120 s` jump) | Restore-to-first-vsock-cmd (`File` backend) | p50 **20.85 ms**, p95 24.17 ms, p99 **26.35 ms** | p50 <= 50 ms, p99 <= 100 ms |
| Day 2 (50 restores) | Post-restore `docker run --rm alpine:3.21 true` | p50 310.67 ms, p99 351.10 ms (2nd run 257.8 ms) | — |
| Day 2 (50 restores) | `kind` Ready recovery | p50 **97.11 ms**, p99 **113.26 ms**, 0/50 crash loops, 50/50 `inode_ok` | Ready <= 30 s, crash loops <= 1/20 |
| Day 3a (5-way concurrent template fork) | Max first-cmd / max `docker run` / max `kind` Ready | **42.65 ms** / **459.48 ms** / **141.71 ms** | <= 100 ms / <= 2x (472.4 ms) / <= 10 s |
| Day 3a (5-way template fork) | Identity uniqueness & cluster/disk isolation | 5/5 distinct `getrandom`, `boot_id`, `machine-id`, hostname; isolated | Pass |
| Day 3b (live fork, `spike-app` + 1024 MiB dirty RAM) | Live `8.00 GiB` snapshot write | **3.953 s** (**0.494 s/GiB**) | Record s/GiB |
| Day 3b (5-way concurrent live fork) | Existing `spike-app` HTTP 200, max `kind` Ready, uniqueness | 5/5 HTTP 200 (0 restarts), max Ready **152.39 ms**, 5/5 unique & isolated | Pass |

### Authoritative Days 4–5 run (`--phase days4-5 --mem-mib 8192 --vcpus 4 --clones 5 --density-idle-sec 600`) — **OVERALL: PASS**

| Phase | Measurement | Observed | Target |
|---|---|---|---|
| Day 4 (5 fenced clones) | Hostile-root negative probes (spoof MAC/IP, IPv6, ARP spoof, direct UDP/TCP DNS, direct registry TCP, host sink, ICMP, peer netns, closed GW port) | All 11/11 blocked on 5/5 clones (`21` `nftables` drops/clone, `0` host-sink hits, `0` peer-netns hits; positive controls active) | Fail closed (`0` leaks) |
| Day 4 (5 fenced clones) | Positive egress via per-netns DNS + clone uniqueness | Allowed DNS `NOERROR` & denied `.invalid` `NXDOMAIN` on 5/5 clones; 5/5 distinct `getrandom`, `boot_id`, `machine-id`, hostname | Pass |
| Day 5 (Channel identity & secrets) | Per-netns mTLS terminator -> stub `boxe-egress` (`internal/sigv4`) + memory/disk grep | 5/5 distinct `(sandbox, instance UID)` identities; spoofed `X-Boxe-*` ignored; mismatched-node `403`; header inject & SigV4 re-sign 5/5 OK; **0** real secret bytes across all 5 clones' RAM/disks (sentinel matched) | All true, `0` leaks |
| Day 5 (Terminator `SIGKILL` on clone 1) | Fail-closed persistence | `nftables` rules persist; all negative probes still blocked; `10.200.0.1:8443` fails closed (`ECONNREFUSED`) | All true |
| Day 5 (10-min density across 5 × 8 GiB clones) | Per-clone RSS / cgroup v2 (`memory.current`, `anon`, `file`) & host `MemAvailable` | `t=0s`: RSS **2129–2149 MiB**, cgroup **149.7–155.8 MiB** (`anon` 137.8–139.1, `file` 1.4–6.4), host avail **29426.5 MiB**. `t=600s`: RSS **2356–2362 MiB**, cgroup **420.2–427.0 MiB** (`anon` 399.8–403.5, `file` 8.0–13.0), host avail **28093.7 MiB** (`-1332.8 MiB` host delta total) | Record (`samples>=2`) |
| Day 5 (Rogue `memory.max` containment) | Clone 5 capped at `1024 MiB` (`memory.swap.max=0`), dirtying `2048 MiB` inside Guest | `memory.peak` **1024.0 MiB**, `oom_kill=1`, clones 1–4 remain healthy (`peers_ok=true`) | Contained, peers OK |

- **Density observation:** Placing each Firecracker PID into its cgroup v2 leaf *before* `PUT /snapshot/load` shows that clean shared `mem_file` page cache (~1.95 GiB/clone) is **not** double-charged to per-clone `memory.current` (`file` stayed `1.4–13.0 MiB`), while private CoW dirtied pages (`anon`) grew from `~138 MiB` to `~401 MiB` per idle clone over 10 minutes. Note that on Linux `6.12+` / `7.0.2-6-pve`, `memory.peak` resets only per open `O_RDWR` file descriptor while it stays open.

## Local Lima `arm64` smoke-test results (Apple Silicon nested virt)

Validated on macOS Apple Silicon inside dedicated Lima VM `boxe-fc-spike` (Ubuntu 26.04, L1 kernel `7.0.0-38-generic`, 6 vCPUs, 18 GiB RAM, `kvm-arm.vgic_v3_group1_trap=1`, `transparent_hugepage/enabled=always`, loop-backed XFS `reflink=1`, Firecracker `v1.18.0`, custom Linux `6.1.194` `aarch64` Guest kernel).

> **Note:** These are **Apple Silicon nested-virtualization (`VZ`) observations**, not bare-metal `x86_64` latency verdicts.

### What passed
- **Kernel & toolchain:** Custom `6.1.194` `aarch64` kernel built cleanly from `microvm-kernel-ci-aarch64-6.1.config` + `kernel-fragment.config`.
- **Day 1 (`--mem-mib 3072 --vcpus 2`):**
  - Guest `systemd` + `boxe-spike-agent` (vsock) + `dockerd` booted in **4 s** once L1 THP was set to `always` (vs > 45 s with `madvise` due to 4 KB nested Stage-2 page faults).
  - `docker-check-config.sh` passed all Generally Necessary checks.
  - Warm `docker run --rm alpine:3.21 true` median: **388.87 ms** (min 359.13 ms, max 687.50 ms).
  - `kind create cluster --name spike` (`kindest/node:v1.37.0`) reached Ready in **65.5 s** with **0** `kube-system` restarts.
- **Snapshot & restore mechanics:**
  - `PATCH /vm` pause, XFS `FICLONE` disk reflinks, `PUT /snapshot/create`, and `PUT /snapshot/load` (`File` backend + `vsock_override`) succeeded; `/proc/<pid>/fd` verified clone disk inode isolation (`inode_ok=true`), and post-restore vsock `ping` (`370.88 ms`) + `fixup` (`1514.57 ms`) succeeded.

### Nested-virt limitation observed on Days 2–3
- After `PUT /snapshot/load` (`File` backend, `MAP_PRIVATE` over `mem_file`), Guest RAM loses L1 2 MB THP backing and faults 4 KB pages through nested Stage-2 exits:
  - In the 3072 MiB `kind` run, post-restore `docker run --rm alpine:3.21 true` took **30.9 s** (1st) and **18.6 s** (2nd, still ~48× slower than Day 1's 388.87 ms), `kubectl` timed out with `net/http: TLS handshake timeout`, and Apple `VZ` subsequently terminated the L1 VM with `VirtualMachineStateError`.
  - A minimal **512 MiB** post-restore micro-probe (no Docker, no `kind`) confirmed the slowdown is independent of `dockerd`/`kind`: `50x /bin/true` degraded from **21 ms** pre-snapshot to **365 ms** (17.4× slower) on restore #1 and **150 ms** (7.1× slower) on restore #2; `16 MiB dd+fsync` degraded from **27 ms** to **357 ms** and **105 ms**.
- **Conclusion:** Days 1–3b pass decisively on bare-metal `x86_64` Linux (above); Apple Silicon nested virt (`VZ`) is only suitable for Day 1 and non-latency mechanic smoke checks.

