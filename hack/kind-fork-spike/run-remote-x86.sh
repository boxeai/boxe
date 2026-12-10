#!/usr/bin/env bash
# Build linux/amd64 spike artifacts off-host (macOS + Docker) and run the
# authoritative bare-metal x86_64 spike on a remote Linux/Proxmox host over SSH
# without installing packages or compilers on the remote host.
#
# Usage:
#   ./hack/kind-fork-spike/run-remote-x86.sh <ssh-host> [-- <fc-spike-flags...>]
#   ./hack/kind-fork-spike/run-remote-x86.sh <ssh-host> --cleanup-remote
set -euo pipefail

D="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$D/../.." && pwd)"
CACHE="${SPIKE_X86_CACHE:-/tmp/fc-spike-x86-cache}"
FC_VERSION="${FC_VERSION:-v1.18.0}"
KERNEL_SERIES="${KERNEL_SERIES:-6.1}"
KERNEL_VERSION="${KERNEL_VERSION:-6.1.194}"
ROOTFS_SIZE_GIB="${ROOTFS_SIZE_GIB:-8}"
DOCKER_DISK_SIZE_GIB="${DOCKER_DISK_SIZE_GIB:-20}"
SPIKE_WORKDIR="${SPIKE_WORKDIR:-/var/lib/fc-spike}"
XFS_IMG="${SPIKE_XFS_IMG:-/var/lib/fc-spike-xfs.img}"
XFS_SIZE_GIB="${SPIKE_XFS_SIZE_GIB:-40}"
REPORT_JSON="${SPIKE_REPORT_JSON:-/tmp/fc-spike-remote-report.json}"
FORCE_REBUILD="${FORCE_REBUILD:-0}"

if [ $# -lt 1 ]; then
  echo "Usage: $0 <ssh-host> [--cleanup-remote | -- <fc-spike-flags...>]" >&2
  exit 2
fi

SSH_HOST="$1"
shift

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
if [ -n "${SSH_JUMP:-}" ]; then
  SSH_OPTS+=(-J "$SSH_JUMP")
fi

CLEANUP_REMOTE=0
SPIKE_ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --cleanup-remote)
      CLEANUP_REMOTE=1
      shift
      ;;
    --)
      shift
      SPIKE_ARGS+=("$@")
      break
      ;;
    *)
      SPIKE_ARGS+=("$1")
      shift
      ;;
  esac
done

if [ "$CLEANUP_REMOTE" = 1 ]; then
  echo "==> Cleaning up $SPIKE_WORKDIR and $XFS_IMG on $SSH_HOST"
  # shellcheck disable=SC2029 # positional args expand locally
  ssh "${SSH_OPTS[@]}" "$SSH_HOST" bash -s -- "$SPIKE_WORKDIR" "$XFS_IMG" <<'EOF'
set -euo pipefail
SPIKE_WORKDIR="$1"; XFS_IMG="$2"
for ns in $(ip netns list | awk '{print $1}' | grep '^fc-run-' || true); do
  ip netns del "$ns" 2>/dev/null || true
done
for cg in /sys/fs/cgroup/boxe-fc-run-*; do
  [ -d "$cg" ] || continue
  rmdir "$cg"/clone-* "$cg" 2>/dev/null || true
done
if mountpoint -q "$SPIKE_WORKDIR"; then
  umount "$SPIKE_WORKDIR"
fi
rm -rf "$SPIKE_WORKDIR" "$XFS_IMG"
EOF
  echo "Remote cleanup complete on $SSH_HOST"
  exit 0
fi

sha256_of() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

sha256_stdin() {
  if command -v sha256sum >/dev/null; then
    sha256sum | awk '{print $1}'
  else
    shasum -a 256 | awk '{print $1}'
  fi
}

mkdir -p "$CACHE"

# 1. Cross-compile linux/amd64 fc-spike binary natively on macOS.
echo "==> Building linux/amd64 fc-spike binary"
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$CACHE/fc-spike" ./hack/kind-fork-spike/fc-spike)
fc_spike_hash="$(sha256_of "$CACHE/fc-spike")"

# 2. Cross-compile kernel-x86_64-6.1 (vmlinux) in a native Docker container.
KERNEL_OUT="$CACHE/kernel-x86_64-${KERNEL_SERIES}"
KERNEL_HASH_FILE="${KERNEL_OUT}.sha256"
want_khash="$(printf '%s\n%s\n%s\n' "$FC_VERSION" "$KERNEL_VERSION" "$(sha256_of "$D/kernel-fragment.config")" | sha256_stdin)"

if [ "$FORCE_REBUILD" = 1 ] || [ ! -f "$KERNEL_OUT" ] || [ "$(cat "$KERNEL_HASH_FILE" 2>/dev/null || true)" != "$want_khash" ]; then
  echo "==> Cross-compiling Linux $KERNEL_VERSION x86_64 vmlinux in Docker"
  # shellcheck disable=SC2016 # expanded inside container
  docker run --rm \
    -e FC_VERSION="$FC_VERSION" \
    -e KERNEL_SERIES="$KERNEL_SERIES" \
    -e KERNEL_VERSION="$KERNEL_VERSION" \
    -v "$D/kernel-fragment.config:/work/kernel-fragment.config:ro" \
    -v "$CACHE:/out" \
    ubuntu:24.04 bash -c '
      set -euo pipefail
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq >/dev/null
      apt-get install -y -qq --no-install-recommends \
        bc bison build-essential ca-certificates curl flex \
        gcc-x86-64-linux-gnu libelf-dev libssl-dev xz-utils >/dev/null
      mkdir -p /src && cd /src
      curl -fsSL "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KERNEL_VERSION}.tar.xz" | tar -xJ
      cd "linux-${KERNEL_VERSION}"
      cfg_url="https://raw.githubusercontent.com/firecracker-microvm/firecracker/${FC_VERSION}/resources/guest_configs/microvm-kernel-ci-x86_64-${KERNEL_SERIES}.config"
      curl -fsSL "$cfg_url" -o .config || curl -fsSL "https://raw.githubusercontent.com/firecracker-microvm/firecracker/main/resources/guest_configs/microvm-kernel-ci-x86_64-${KERNEL_SERIES}.config" -o .config
      ARCH=x86_64 CROSS_COMPILE=x86_64-linux-gnu- ./scripts/kconfig/merge_config.sh -m .config /work/kernel-fragment.config
      make ARCH=x86_64 CROSS_COMPILE=x86_64-linux-gnu- olddefconfig
      make -j"$(nproc)" ARCH=x86_64 CROSS_COMPILE=x86_64-linux-gnu- vmlinux
      cp vmlinux "/out/kernel-x86_64-${KERNEL_SERIES}.tmp"
      mv "/out/kernel-x86_64-${KERNEL_SERIES}.tmp" "/out/kernel-x86_64-${KERNEL_SERIES}"
    '
  printf '%s\n' "$want_khash" > "$KERNEL_HASH_FILE"
else
  echo "Kernel already up to date at $KERNEL_OUT"
fi
file "$KERNEL_OUT" | grep -q 'x86-64' || { echo "Expected x86-64 vmlinux at $KERNEL_OUT" >&2; exit 1; }
kernel_hash="$(sha256_of "$KERNEL_OUT")"

# 3. Build linux/amd64 rootfs tarball via shared build-rootfs.sh.
ROOTFS_TAR="$CACHE/rootfs-x86_64.tar.gz"
TARGET_ARCH=x86_64 ROOTFS_TAR_OUT="$ROOTFS_TAR" FORCE_REBUILD="$FORCE_REBUILD" "$D/build-rootfs.sh"
rootfs_tar_hash="$(sha256_of "$ROOTFS_TAR")"

# 4. Prepare remote XFS reflink workspace & Firecracker binary (no packages installed).
echo "==> Preparing XFS reflink workdir & Firecracker $FC_VERSION on $SSH_HOST"
# shellcheck disable=SC2029 # positional args expand locally
ssh "${SSH_OPTS[@]}" "$SSH_HOST" bash -s -- "$SPIKE_WORKDIR" "$XFS_IMG" "$XFS_SIZE_GIB" "$FC_VERSION" <<'EOF'
set -euo pipefail
SPIKE_WORKDIR="$1"; XFS_IMG="$2"; XFS_SIZE_GIB="$3"; FC_VERSION="$4"
for c in mkfs.xfs mkfs.ext4 ip iptables curl tar; do
  command -v "$c" >/dev/null || { echo "Missing required tool on remote host: $c" >&2; exit 1; }
done
test -c /dev/kvm || { echo "/dev/kvm missing on remote host" >&2; exit 1; }

mkdir -p "$SPIKE_WORKDIR"
supports_reflink() {
  local dir="$1" s d
  s="$(mktemp "$dir/.reflink-src-XXXXXX")"
  d="${s}.clone"
  dd if=/dev/zero of="$s" bs=4096 count=1 status=none
  if cp --reflink=always "$s" "$d" 2>/dev/null; then
    rm -f "$s" "$d"; return 0
  fi
  rm -f "$s" "$d"; return 1
}
if ! supports_reflink "$SPIKE_WORKDIR"; then
  if mountpoint -q "$SPIKE_WORKDIR"; then
    echo "$SPIKE_WORKDIR is mounted without reflink support" >&2; exit 1
  fi
  if [ ! -f "$XFS_IMG" ]; then
    truncate -s "${XFS_SIZE_GIB}G" "$XFS_IMG"
    mkfs.xfs -m reflink=1,crc=1 -q "$XFS_IMG"
  fi
  mount -o loop "$XFS_IMG" "$SPIKE_WORKDIR"
  supports_reflink "$SPIKE_WORKDIR" || { echo "XFS reflink probe failed" >&2; exit 1; }
fi

mkdir -p "$SPIKE_WORKDIR/bin" "$SPIKE_WORKDIR/artifacts" "$SPIKE_WORKDIR/runs"

FC_BIN="$SPIKE_WORKDIR/bin/firecracker"
FC_VER_FILE="$SPIKE_WORKDIR/bin/.fc-version"
if [ ! -x "$FC_BIN" ] || [ "$(cat "$FC_VER_FILE" 2>/dev/null || true)" != "$FC_VERSION" ]; then
  tmp_tgz="$(mktemp -d)"
  trap 'rm -rf "$tmp_tgz"' EXIT
  curl -fsSL "https://github.com/firecracker-microvm/firecracker/releases/download/${FC_VERSION}/firecracker-${FC_VERSION}-x86_64.tgz" -o "$tmp_tgz/fc.tgz"
  tar -xzf "$tmp_tgz/fc.tgz" -C "$tmp_tgz"
  install -m 0755 "$tmp_tgz/release-${FC_VERSION}-x86_64/firecracker-${FC_VERSION}-x86_64" "$FC_BIN"
  install -m 0755 "$tmp_tgz/release-${FC_VERSION}-x86_64/jailer-${FC_VERSION}-x86_64" "$SPIKE_WORKDIR/bin/jailer"
  printf '%s\n' "$FC_VERSION" > "$FC_VER_FILE"
fi
EOF

# 5. Upload changed artifacts over SSH & materialize ext4 images remotely.
remote_hash() {
  ssh "${SSH_OPTS[@]}" "$SSH_HOST" bash -s -- "$1" <<'EOF'
cat "$1" 2>/dev/null || true
EOF
}

if [ "$(remote_hash "$SPIKE_WORKDIR/bin/.fc-spike.sha256")" != "$fc_spike_hash" ]; then
  echo "==> Uploading fc-spike to $SSH_HOST"
  scp -q "${SSH_OPTS[@]}" "$CACHE/fc-spike" "${SSH_HOST}:$SPIKE_WORKDIR/bin/fc-spike.tmp"
  ssh "${SSH_OPTS[@]}" "$SSH_HOST" bash -s -- "$SPIKE_WORKDIR" "$fc_spike_hash" <<'EOF'
chmod 0755 "$1/bin/fc-spike.tmp" && mv "$1/bin/fc-spike.tmp" "$1/bin/fc-spike" && printf '%s\n' "$2" > "$1/bin/.fc-spike.sha256"
EOF
fi

if [ "$(remote_hash "$SPIKE_WORKDIR/artifacts/.kernel.sha256")" != "$kernel_hash" ]; then
  echo "==> Uploading kernel-x86_64-$KERNEL_SERIES to $SSH_HOST"
  scp -q "${SSH_OPTS[@]}" "$KERNEL_OUT" "${SSH_HOST}:$SPIKE_WORKDIR/artifacts/kernel-x86_64-${KERNEL_SERIES}.tmp"
  ssh "${SSH_OPTS[@]}" "$SSH_HOST" bash -s -- "$SPIKE_WORKDIR" "$KERNEL_SERIES" "$kernel_hash" <<'EOF'
mv "$1/artifacts/kernel-x86_64-$2.tmp" "$1/artifacts/kernel-x86_64-$2" && printf '%s\n' "$3" > "$1/artifacts/.kernel.sha256"
EOF
fi

if [ "$(remote_hash "$SPIKE_WORKDIR/artifacts/.rootfs-tar.sha256")" != "$rootfs_tar_hash" ]; then
  echo "==> Uploading rootfs tarball and creating ext4 images on $SSH_HOST"
  scp -q "${SSH_OPTS[@]}" "$ROOTFS_TAR" "${SSH_HOST}:$SPIKE_WORKDIR/artifacts/rootfs-x86_64.tar.gz"
  # shellcheck disable=SC2029 # positional args expand locally
  ssh "${SSH_OPTS[@]}" "$SSH_HOST" bash -s -- "$SPIKE_WORKDIR" "$ROOTFS_SIZE_GIB" "$DOCKER_DISK_SIZE_GIB" "$rootfs_tar_hash" <<'EOF'
set -euo pipefail
SPIKE_WORKDIR="$1"; ROOTFS_SIZE_GIB="$2"; DOCKER_DISK_SIZE_GIB="$3"; rootfs_tar_hash="$4"
tmp_tree="$(mktemp -d "$SPIKE_WORKDIR/artifacts/.tree-XXXXXX")"
trap 'rm -rf "$tmp_tree"' EXIT
tar -C "$tmp_tree" -xzf "$SPIKE_WORKDIR/artifacts/rootfs-x86_64.tar.gz"
rm -f "$tmp_tree/.dockerenv" "$SPIKE_WORKDIR/artifacts/rootfs-x86_64.tar.gz"
truncate -s "${ROOTFS_SIZE_GIB}G" "$SPIKE_WORKDIR/artifacts/rootfs.ext4.tmp"
mkfs.ext4 -q -F -d "$tmp_tree" "$SPIKE_WORKDIR/artifacts/rootfs.ext4.tmp"
mv "$SPIKE_WORKDIR/artifacts/rootfs.ext4.tmp" "$SPIKE_WORKDIR/artifacts/rootfs.ext4"

if [ ! -f "$SPIKE_WORKDIR/artifacts/docker.ext4" ]; then
  truncate -s "${DOCKER_DISK_SIZE_GIB}G" "$SPIKE_WORKDIR/artifacts/docker.ext4.tmp"
  mkfs.ext4 -q -F "$SPIKE_WORKDIR/artifacts/docker.ext4.tmp"
  mv "$SPIKE_WORKDIR/artifacts/docker.ext4.tmp" "$SPIKE_WORKDIR/artifacts/docker.ext4"
fi
printf '%s\n' "$rootfs_tar_hash" > "$SPIKE_WORKDIR/artifacts/.rootfs-tar.sha256"
EOF
fi

# 6. Run fc-spike remotely and retrieve report JSON.
args_q=""
for a in "${SPIKE_ARGS[@]}"; do
  args_q+=" $(printf '%q' "$a")"
done

echo "==> Running fc-spike on $SSH_HOST"
# shellcheck disable=SC2029 # args_q is already shell-quoted
ssh "${SSH_OPTS[@]}" "$SSH_HOST" "$SPIKE_WORKDIR/bin/fc-spike --workdir '$SPIKE_WORKDIR' --report-json '$SPIKE_WORKDIR/report.json'$args_q"
scp -q "${SSH_OPTS[@]}" "${SSH_HOST}:$SPIKE_WORKDIR/report.json" "$REPORT_JSON"
echo "Remote report saved locally to $REPORT_JSON"
