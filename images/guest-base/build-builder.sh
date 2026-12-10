#!/usr/bin/env bash
# Build the minimal linux/amd64 builder-rootfs.ext4 used by boxe-runner's
# throwaway network-less builder microVM to convert untrusted OCI image layouts
# into ext4 disks via `umoci unpack` + `mkfs.ext4 -d`.
#
# Output: <OUT_DIR>/builder-rootfs.tar.gz (materialized to ext4 on x86_64 node,
# or <OUT_DIR>/builder-rootfs.ext4 directly when mkfs.ext4 is available).
set -euo pipefail

OUT_DIR="${1:-/tmp/fc-spike-x86-cache}"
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

cat <<'DOCKERFILE' > "${TMP_CTX}/Dockerfile"
FROM --platform=linux/amd64 ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends ca-certificates e2fsprogs tar gzip xz-utils umoci util-linux && \
    rm -rf /var/lib/apt/lists/*
COPY builder-init.sh /sbin/builder-init
RUN chmod 0755 /sbin/builder-init && mkdir -p /work /tmp /proc /sys /dev
DOCKERFILE

IMG_TAG="boxe-builder-rootfs:amd64"
echo "==> Building ${IMG_TAG} (linux/amd64)"
docker build --quiet --platform linux/amd64 -t "${IMG_TAG}" "${TMP_CTX}" >/dev/null

CID="$(docker create --platform linux/amd64 "${IMG_TAG}" /bin/true)"
trap 'docker rm -f "${CID}" >/dev/null 2>&1 || true; rm -rf "${TMP_CTX}"' EXIT

OUT_TAR="${OUT_DIR}/builder-rootfs-x86_64.tar.gz"
echo "==> Exporting ${OUT_TAR}"
docker export "${CID}" | gzip -1 > "${OUT_TAR}.tmp"
mv "${OUT_TAR}.tmp" "${OUT_TAR}"
ls -lh "${OUT_TAR}"
