#!/usr/bin/env bash
# Build the minimal Linux builder-rootfs.ext4 used by boxe-runner's
# throwaway network-less builder microVM to convert untrusted OCI image layouts
# into ext4 disks via `umoci unpack` + `mkfs.ext4 -d`.
#
# Env: ARCH=amd64|arm64 (default: amd64)
set -euo pipefail

ARCH="${ARCH:-amd64}"
case "${ARCH}" in
  amd64) FC_ARCH="x86_64" ;;
  arm64) FC_ARCH="aarch64" ;;
  *) echo "unsupported ARCH=${ARCH} (want amd64 or arm64)" >&2; exit 1 ;;
esac
OUT_DIR="${1:-/tmp/fc-spike-${FC_ARCH}-cache}"
mkdir -p "${OUT_DIR}"

TMP_CTX="$(mktemp -d)"
trap 'rm -rf "${TMP_CTX}"' EXIT

cat <<'INIT' > "${TMP_CTX}/builder-init.sh"
#!/bin/sh
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

mountpoint -q /proc || mount -t proc proc /proc
mountpoint -q /sys || mount -t sysfs sysfs /sys
mountpoint -q /dev || mount -t devtmpfs devtmpfs /dev
mount -t tmpfs -o size=80% tmpfs /work || fail "mount tmpfs /work"
mount -t tmpfs -o size=64M tmpfs /tmp || fail "mount tmpfs /tmp"

fail() {
  msg="$(printf '%s' "$1" | tr '\n\r' '  ' | tr -dc '[:print:]' | sed 's/\\/\\\\/g; s/"/\\"/g')"
  printf '{"ok":false,"error":"%s"}\n' "${msg}" > /dev/vdd
  sync
  echo "builder-init FAIL: ${msg}" >&2
  reboot -f
  exit 1
}

mkdir -p /work/oci /work/bundle

if [ ! -b /dev/vdb ] || [ ! -b /dev/vdc ] || [ ! -b /dev/vdd ]; then
  fail "missing required block devices (/dev/vdb input, /dev/vdc output, /dev/vdd status)"
fi

tar -xf /dev/vdb -C /work/oci 2>/tmp/err.log || fail "tar extract /dev/vdb: $(cat /tmp/err.log)"
umoci unpack --image /work/oci:target /work/bundle 2>/tmp/err.log || fail "umoci unpack: $(cat /tmp/err.log)"
mkfs.ext4 -q -F -d /work/bundle/rootfs /dev/vdc 2>/tmp/err.log || fail "mkfs.ext4: $(cat /tmp/err.log)"

sync
printf '{"ok":true}\n' > /dev/vdd
sync
reboot -f
INIT
chmod 0755 "${TMP_CTX}/builder-init.sh"

cat <<DOCKERFILE > "${TMP_CTX}/Dockerfile"
FROM --platform=linux/${ARCH} ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && \\
    apt-get install -y --no-install-recommends ca-certificates e2fsprogs tar gzip xz-utils umoci util-linux && \\
    rm -rf /var/lib/apt/lists/*
COPY builder-init.sh /sbin/builder-init
RUN chmod 0755 /sbin/builder-init && mkdir -p /work /tmp /proc /sys /dev
DOCKERFILE

IMG_TAG="boxe-builder-rootfs:${ARCH}"
echo "==> Building ${IMG_TAG} (linux/${ARCH})"
docker build --quiet --platform "linux/${ARCH}" -t "${IMG_TAG}" "${TMP_CTX}" >/dev/null

CID="$(docker create --platform "linux/${ARCH}" "${IMG_TAG}" /bin/true)"
trap 'docker rm -f "${CID}" >/dev/null 2>&1 || true; rm -rf "${TMP_CTX}"' EXIT

OUT_TAR="${OUT_DIR}/builder-rootfs-${FC_ARCH}.tar.gz"
echo "==> Exporting ${OUT_TAR}"
docker export "${CID}" | gzip -1 > "${OUT_TAR}.tmp"
mv "${OUT_TAR}.tmp" "${OUT_TAR}"
ls -lh "${OUT_TAR}"
