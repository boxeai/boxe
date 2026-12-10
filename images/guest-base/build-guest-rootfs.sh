#!/usr/bin/env bash
# Build the minimal linux/amd64 Guest base OS rootfs (guest-rootfs-x86_64.tar.gz)
# containing systemd, runc, e2fsprogs, nftables, iproute2, and /usr/local/bin/boxe
# running `boxe guest-agent` on AF_VSOCK port 5000.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT_DIR="${1:-/tmp/fc-spike-x86-cache}"
mkdir -p "${OUT_DIR}"

echo "==> Building static linux/amd64 boxe binary"
mkdir -p "${ROOT}/bin/linux_amd64"
(cd "${ROOT}" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags '-s -w' -o bin/linux_amd64/boxe ./cmd/boxe)

TMP_CTX="$(mktemp -d)"
trap 'rm -rf "${TMP_CTX}"' EXIT
cp "${ROOT}/bin/linux_amd64/boxe" "${TMP_CTX}/boxe"

cat <<'UNIT' > "${TMP_CTX}/boxe-guest-agent.service"
[Unit]
Description=boxe Guest AF_VSOCK workload supervisor
After=local-fs.target

[Service]
Type=simple
ExecStart=/usr/local/bin/boxe guest-agent --port 5000
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
UNIT

cat <<'DOCKERFILE' > "${TMP_CTX}/Dockerfile"
FROM --platform=linux/amd64 ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
      systemd systemd-sysv udev iproute2 nftables iptables e2fsprogs util-linux \
      runc ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    rm -f /var/lib/systemd/random-seed /etc/machine-id && \
    : > /etc/machine-id && \
    systemctl mask systemd-resolved.service systemd-timesyncd.service \
      systemd-networkd-wait-online.service getty@tty1.service || true
COPY boxe /usr/local/bin/boxe
COPY boxe-guest-agent.service /etc/systemd/system/boxe-guest-agent.service
RUN chmod 0755 /usr/local/bin/boxe && \
    mkdir -p /etc/systemd/system/multi-user.target.wants /run/boxe/bundle/rootfs && \
    ln -sf /etc/systemd/system/boxe-guest-agent.service \
      /etc/systemd/system/multi-user.target.wants/boxe-guest-agent.service
DOCKERFILE

IMG_TAG="boxe-guest-rootfs:amd64"
echo "==> Building ${IMG_TAG} (linux/amd64)"
docker build --quiet --platform linux/amd64 -t "${IMG_TAG}" "${TMP_CTX}" >/dev/null

CID="$(docker create --platform linux/amd64 "${IMG_TAG}" /bin/true)"
trap 'docker rm -f "${CID}" >/dev/null 2>&1 || true; rm -rf "${TMP_CTX}"' EXIT

OUT_TAR="${OUT_DIR}/guest-rootfs-x86_64.tar.gz"
echo "==> Exporting ${OUT_TAR}"
docker export "${CID}" | gzip -1 > "${OUT_TAR}.tmp"
mv "${OUT_TAR}.tmp" "${OUT_TAR}"
ls -lh "${OUT_TAR}"
