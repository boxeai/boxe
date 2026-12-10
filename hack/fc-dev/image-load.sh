#!/usr/bin/env bash
# Cross-compile linux/amd64 boxe, build boxe/boxe:dev, and import it into
# containerd (k8s.io namespace) on boxe-fc-1 and boxe-fc-2.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PROXMOX_HOST="${PROXMOX_HOST:-100.118.19.95}"
PROXMOX_USER="${PROXMOX_USER:-root}"
VM1_IP="${VM1_IP:-192.168.88.193}"
VM2_IP="${VM2_IP:-192.168.88.192}"
IMAGE="${IMAGE:-boxe/boxe:dev}"

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
JUMP="${PROXMOX_USER}@${PROXMOX_HOST}"

echo "==> Building linux/amd64 boxe binary"
mkdir -p "${ROOT}/bin/linux_amd64"
(cd "${ROOT}" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags '-s -w' -o bin/linux_amd64/boxe ./cmd/boxe)

echo "==> Building container image ${IMAGE} (linux/amd64)"
docker build --quiet --platform linux/amd64 -t "${IMAGE}" -f "${ROOT}/Dockerfile" "${ROOT}/bin/linux_amd64" >/dev/null

tmp_tar="$(mktemp /tmp/boxe-img-XXXXXX.tar)"
trap 'rm -f "${tmp_tar}"' EXIT
docker save "${IMAGE}" -o "${tmp_tar}"

for ip in "${VM1_IP}" "${VM2_IP}"; do
  echo "==> Importing ${IMAGE} into containerd on ${ip}"
  ssh "${SSH_OPTS[@]}" -J "${JUMP}" "root@${ip}" "ctr -n k8s.io images import -" < "${tmp_tar}" >/dev/null
done
echo "Loaded ${IMAGE} on ${VM1_IP} and ${VM2_IP}"
