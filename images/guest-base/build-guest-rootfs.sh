#!/usr/bin/env bash
# Build the minimal Linux Guest base OS rootfs (guest-rootfs-<arch>.tar.gz)
# containing systemd, runc, e2fsprogs, nftables, iproute2, and /usr/local/bin/boxe
# running `boxe guest-agent` on AF_VSOCK port 5000.
#
# Env: ARCH=amd64|arm64 (default: amd64)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ARCH="${ARCH:-amd64}"
case "${ARCH}" in
  amd64) FC_ARCH="x86_64" ;;
  arm64) FC_ARCH="aarch64" ;;
  *) echo "unsupported ARCH=${ARCH} (want amd64 or arm64)" >&2; exit 1 ;;
esac
OUT_DIR="${1:-/tmp/fc-spike-${FC_ARCH}-cache}"
mkdir -p "${OUT_DIR}"

echo "==> Building static linux/${ARCH} boxe binary"
mkdir -p "${ROOT}/bin/linux_${ARCH}"
(cd "${ROOT}" && CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build -ldflags '-s -w' -o "bin/linux_${ARCH}/boxe" ./cmd/boxe)

TMP_CTX="$(mktemp -d)"
trap 'rm -rf "${TMP_CTX}"' EXIT
cp "${ROOT}/bin/linux_${ARCH}/boxe" "${TMP_CTX}/boxe"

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

cat <<'NETUNIT' > "${TMP_CTX}/boxe-guest-net.service"
[Unit]
Description=boxe Guest point-to-point eth0 configuration
ConditionPathExists=/sys/class/net/eth0
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -ec 'ip link set lo up; ip link set eth0 up; ip addr replace 10.200.0.2/30 dev eth0; ip route replace default via 10.200.0.1 dev eth0; ip neigh replace 10.200.0.1 lladdr 02:fc:00:00:00:01 nud permanent dev eth0; printf "nameserver 10.200.0.1\n" > /etc/resolv.conf'

[Install]
WantedBy=multi-user.target
NETUNIT

cat <<'FWDUNIT' > "${TMP_CTX}/boxe-forwarder.service"
[Unit]
Description=boxe Guest transparent egress forwarder
ConditionPathExists=/sys/class/net/eth0
After=boxe-guest-net.service
Requires=boxe-guest-net.service

[Service]
Type=simple
ExecStart=/usr/local/bin/boxe forwarder --plain --egress-addr 10.200.0.1:8443
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
FWDUNIT

cat <<DOCKERFILE > "${TMP_CTX}/Dockerfile"
FROM --platform=linux/${ARCH} ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && \\
    apt-get install -y --no-install-recommends \\
      systemd systemd-sysv udev iproute2 nftables iptables e2fsprogs util-linux \\
      runc ca-certificates && \\
    rm -rf /var/lib/apt/lists/* && \\
    rm -f /var/lib/systemd/random-seed /etc/machine-id && \\
    : > /etc/machine-id && \\
    systemctl mask systemd-resolved.service systemd-timesyncd.service \\
      systemd-networkd-wait-online.service getty@tty1.service || true
COPY boxe /usr/local/bin/boxe
COPY boxe-guest-agent.service /etc/systemd/system/boxe-guest-agent.service
COPY boxe-guest-net.service /etc/systemd/system/boxe-guest-net.service
COPY boxe-forwarder.service /etc/systemd/system/boxe-forwarder.service
RUN chmod 0755 /usr/local/bin/boxe && \\
    mkdir -p /etc/systemd/system/multi-user.target.wants /run/boxe/bundle/rootfs && \\
    ln -sf /etc/systemd/system/boxe-guest-agent.service \\
      /etc/systemd/system/multi-user.target.wants/boxe-guest-agent.service && \\
    ln -sf /etc/systemd/system/boxe-guest-net.service \\
      /etc/systemd/system/multi-user.target.wants/boxe-guest-net.service && \\
    ln -sf /etc/systemd/system/boxe-forwarder.service \\
      /etc/systemd/system/multi-user.target.wants/boxe-forwarder.service
DOCKERFILE

IMG_TAG="boxe-guest-rootfs:${ARCH}"
echo "==> Building ${IMG_TAG} (linux/${ARCH})"
docker build --quiet --platform "linux/${ARCH}" -t "${IMG_TAG}" "${TMP_CTX}" >/dev/null

CID="$(docker create --platform "linux/${ARCH}" "${IMG_TAG}" /bin/true)"
trap 'docker rm -f "${CID}" >/dev/null 2>&1 || true; rm -rf "${TMP_CTX}"' EXIT

OUT_TAR="${OUT_DIR}/guest-rootfs-${FC_ARCH}.tar.gz"
echo "==> Exporting ${OUT_TAR}"
docker export "${CID}" | gzip -1 > "${OUT_TAR}.tmp"
mv "${OUT_TAR}.tmp" "${OUT_TAR}"
ls -lh "${OUT_TAR}"
