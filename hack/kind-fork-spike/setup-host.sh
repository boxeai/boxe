#!/usr/bin/env bash
# Prepare a Linux host (bare-metal x86_64 or Lima arm64 VM) for the spike:
# installs packages, pinned Firecracker binary, XFS reflink workdir, and sysctls.
set -euo pipefail

FC_VERSION="${FC_VERSION:-v1.18.0}"
SPIKE_WORKDIR="${SPIKE_WORKDIR:-/var/lib/fc-spike}"
XFS_IMG="${SPIKE_XFS_IMG:-/var/lib/fc-spike-xfs.img}"
XFS_SIZE_GIB="${SPIKE_XFS_SIZE_GIB:-40}"
ARCH="$(uname -m)"

case "$ARCH" in
  x86_64|aarch64) ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

if [ "$(id -u)" -ne 0 ]; then
  echo "Run setup-host.sh as root (e.g. sudo $0)" >&2
  exit 1
fi

echo "==> Installing build & runtime prerequisites"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  bc bison build-essential ca-certificates cpio curl e2fsprogs flex \
  iproute2 iptables jq kmod libelf-dev libssl-dev rsync tar util-linux \
  xfsprogs xz-utils

# Ensure Go is present (or install 1.24+ fallback only if absent; repo builds on Go 1.27 if present).
if ! command -v go >/dev/null; then
  GO_ARCH="amd64"
  [ "$ARCH" = aarch64 ] && GO_ARCH="arm64"
  GO_VER="${SPIKE_GO_VERSION:-1.27.4}"
  echo "==> Installing Go $GO_VER ($GO_ARCH)"
  curl -fsSL "https://go.dev/dl/go${GO_VER}.linux-${GO_ARCH}.tar.gz" | tar -C /usr/local -xz
  ln -sf /usr/local/go/bin/go /usr/local/bin/go
  ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt
fi

echo "==> Setting up XFS reflink workdir at $SPIKE_WORKDIR"
mkdir -p "$SPIKE_WORKDIR"
supports_reflink() {
  local dir="$1"
  local probe_src probe_dst
  probe_src="$(mktemp "$dir/.reflink-src-XXXXXX")"
  probe_dst="${probe_src}.clone"
  dd if=/dev/zero of="$probe_src" bs=4096 count=1 status=none
  if cp --reflink=always "$probe_src" "$probe_dst" 2>/dev/null; then
    rm -f "$probe_src" "$probe_dst"
    return 0
  fi
  rm -f "$probe_src" "$probe_dst"
  return 1
}

if ! supports_reflink "$SPIKE_WORKDIR"; then
  if mountpoint -q "$SPIKE_WORKDIR"; then
    echo "$SPIKE_WORKDIR is a mountpoint without reflink support" >&2
    exit 1
  fi
  if [ ! -f "$XFS_IMG" ]; then
    echo "==> Creating ${XFS_SIZE_GIB} GiB sparse XFS image at $XFS_IMG"
    truncate -s "${XFS_SIZE_GIB}G" "$XFS_IMG"
    mkfs.xfs -m reflink=1,crc=1 -q "$XFS_IMG"
  fi
  mount -o loop "$XFS_IMG" "$SPIKE_WORKDIR"
  supports_reflink "$SPIKE_WORKDIR" || { echo "XFS reflink probe failed on $SPIKE_WORKDIR" >&2; exit 1; }
fi

mkdir -p "$SPIKE_WORKDIR/bin" "$SPIKE_WORKDIR/artifacts" "$SPIKE_WORKDIR/runs" "$SPIKE_WORKDIR/src"

FC_BIN="$SPIKE_WORKDIR/bin/firecracker"
FC_VER_FILE="$SPIKE_WORKDIR/bin/.fc-version"
if [ ! -x "$FC_BIN" ] || [ "$(cat "$FC_VER_FILE" 2>/dev/null || true)" != "$FC_VERSION" ]; then
  echo "==> Downloading Firecracker $FC_VERSION ($ARCH)"
  tmp_tgz="$(mktemp -d)"
  trap 'rm -rf "$tmp_tgz"' EXIT
  url="https://github.com/firecracker-microvm/firecracker/releases/download/${FC_VERSION}/firecracker-${FC_VERSION}-${ARCH}.tgz"
  curl -fsSL "$url" -o "$tmp_tgz/fc.tgz"
  tar -xzf "$tmp_tgz/fc.tgz" -C "$tmp_tgz"
  rel_dir="$tmp_tgz/release-${FC_VERSION}-${ARCH}"
  install -m 0755 "$rel_dir/firecracker-${FC_VERSION}-${ARCH}" "$FC_BIN"
  install -m 0755 "$rel_dir/jailer-${FC_VERSION}-${ARCH}" "$SPIKE_WORKDIR/bin/jailer"
  printf '%s\n' "$FC_VERSION" >"$FC_VER_FILE"
fi

echo "==> Configuring host sysctls"
sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w fs.inotify.max_user_instances=512 >/dev/null
sysctl -w fs.inotify.max_user_watches=524288 >/dev/null
sysctl -w vm.nr_hugepages=0 >/dev/null

test -c /dev/kvm || { echo "/dev/kvm missing on host" >&2; exit 1; }
echo "Host setup complete: Firecracker $("$FC_BIN" --version | head -n1), workdir=$SPIKE_WORKDIR"
