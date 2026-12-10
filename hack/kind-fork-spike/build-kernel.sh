#!/usr/bin/env bash
# Build a custom 6.1 Firecracker Guest kernel with built-in Docker & kind
# netfilter/cgroups/namespaces support (CONFIG_MODULES=n).
set -euo pipefail

D="$(cd "$(dirname "$0")" && pwd)"
SPIKE_WORKDIR="${SPIKE_WORKDIR:-/var/lib/fc-spike}"
FC_VERSION="${FC_VERSION:-v1.18.0}"
KERNEL_SERIES="${KERNEL_SERIES:-6.1}"
KERNEL_VERSION="${KERNEL_VERSION:-6.1.194}"
FORCE_REBUILD="${FORCE_REBUILD:-0}"
ARCH="$(uname -m)"

case "$ARCH" in
  x86_64)  KARCH=x86_64; KIMAGE_SRC="vmlinux"; KMAKE_TARGET="vmlinux" ;;
  aarch64) KARCH=arm64;  KIMAGE_SRC="arch/arm64/boot/Image"; KMAKE_TARGET="Image" ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac

OUT_DIR="$SPIKE_WORKDIR/artifacts"
OUT_KERNEL="$OUT_DIR/kernel-${ARCH}-${KERNEL_SERIES}"
OUT_HASH="$OUT_DIR/.kernel-${ARCH}-${KERNEL_SERIES}.sha256"
FRAGMENT="$D/kernel-fragment.config"

want_hash="$(printf '%s\n%s\n%s\n' "$FC_VERSION" "$KERNEL_VERSION" "$(sha256sum "$FRAGMENT" | awk '{print $1}')" | sha256sum | awk '{print $1}')"
if [ "$FORCE_REBUILD" != 1 ] && [ -f "$OUT_KERNEL" ] && [ "$(cat "$OUT_HASH" 2>/dev/null || true)" = "$want_hash" ]; then
  echo "Kernel already up to date at $OUT_KERNEL"
  exit 0
fi

mkdir -p "$SPIKE_WORKDIR/src" "$OUT_DIR"
KSRC="$SPIKE_WORKDIR/src/linux-${KERNEL_VERSION}"
KTAR="$SPIKE_WORKDIR/src/linux-${KERNEL_VERSION}.tar.xz"

if [ ! -d "$KSRC" ]; then
  if [ ! -f "$KTAR" ]; then
    echo "==> Downloading Linux $KERNEL_VERSION"
    curl -fsSL "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KERNEL_VERSION}.tar.xz" -o "$KTAR"
  fi
  echo "==> Extracting $KTAR"
  tar -xf "$KTAR" -C "$SPIKE_WORKDIR/src"
fi

BASE_CFG="$SPIKE_WORKDIR/src/microvm-kernel-ci-${ARCH}-${KERNEL_SERIES}.config"
echo "==> Downloading Firecracker Guest config ($FC_VERSION, $ARCH, $KERNEL_SERIES)"
cfg_url="https://raw.githubusercontent.com/firecracker-microvm/firecracker/${FC_VERSION}/resources/guest_configs/microvm-kernel-ci-${ARCH}-${KERNEL_SERIES}.config"
if ! curl -fsSL "$cfg_url" -o "$BASE_CFG"; then
  curl -fsSL "https://raw.githubusercontent.com/firecracker-microvm/firecracker/main/resources/guest_configs/microvm-kernel-ci-${ARCH}-${KERNEL_SERIES}.config" -o "$BASE_CFG"
fi

echo "==> Merging Docker/kind config fragment"
cd "$KSRC"
cp "$BASE_CFG" .config
ARCH="$KARCH" ./scripts/kconfig/merge_config.sh -m .config "$FRAGMENT"
make ARCH="$KARCH" olddefconfig

echo "==> Building kernel ($KMAKE_TARGET, $(nproc) jobs)"
make -j"$(nproc)" ARCH="$KARCH" "$KMAKE_TARGET"

cp "$KIMAGE_SRC" "$OUT_KERNEL"
cp .config "$OUT_DIR/kernel-${ARCH}-${KERNEL_SERIES}.config"
printf '%s\n' "$want_hash" >"$OUT_HASH"
echo "Built Guest kernel: $OUT_KERNEL ($(du -h "$OUT_KERNEL" | awk '{print $1}'))"
