#!/usr/bin/env bash
# Stage the pinned Guest kernel (vmlinux) and confined builder-rootfs.ext4 into
# /var/lib/boxe-runner/guest/ on boxe-fc-1 and boxe-fc-2.
set -euo pipefail

PROXMOX_HOST="${PROXMOX_HOST:-100.118.19.95}"
PROXMOX_USER="${PROXMOX_USER:-root}"
VM1_IP="${VM1_IP:-192.168.88.193}"
VM2_IP="${VM2_IP:-192.168.88.192}"
CACHE="${SPIKE_X86_CACHE:-/tmp/fc-spike-x86-cache}"

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
JUMP="${PROXMOX_USER}@${PROXMOX_HOST}"

for f in "${CACHE}/kernel-x86_64-6.1" "${CACHE}/builder-rootfs-x86_64.tar.gz"; do
  if [[ ! -f "${f}" ]]; then
    echo "Missing artifact ${f}" >&2
    exit 1
  fi
done

for ip in "${VM1_IP}" "${VM2_IP}"; do
  echo "==> Staging Guest kernel and builder-rootfs.ext4 on ${ip}"
  ssh "${SSH_OPTS[@]}" -J "${JUMP}" "root@${ip}" "mkdir -p /var/lib/boxe-runner/guest /var/lib/boxe-runner/images /var/lib/boxe-runner/jailer"
  scp -q "${SSH_OPTS[@]}" -o "ProxyJump=${JUMP}" "${CACHE}/kernel-x86_64-6.1" "root@${ip}:/var/lib/boxe-runner/guest/vmlinux.tmp"
  scp -q "${SSH_OPTS[@]}" -o "ProxyJump=${JUMP}" "${CACHE}/builder-rootfs-x86_64.tar.gz" "root@${ip}:/var/lib/boxe-runner/guest/builder-rootfs.tar.gz"
  ssh "${SSH_OPTS[@]}" -J "${JUMP}" "root@${ip}" bash -s <<'EOF'
set -euo pipefail
mv /var/lib/boxe-runner/guest/vmlinux.tmp /var/lib/boxe-runner/guest/vmlinux
tmp="$(mktemp -d /var/lib/boxe-runner/guest/.builder-tree-XXXXXX)"
trap 'rm -rf "${tmp}"' EXIT
tar -C "${tmp}" -xzf /var/lib/boxe-runner/guest/builder-rootfs.tar.gz
rm -f "${tmp}/.dockerenv" /var/lib/boxe-runner/guest/builder-rootfs.tar.gz
truncate -s 512M /var/lib/boxe-runner/guest/builder-rootfs.ext4.tmp
mkfs.ext4 -q -F -d "${tmp}" /var/lib/boxe-runner/guest/builder-rootfs.ext4.tmp
mv /var/lib/boxe-runner/guest/builder-rootfs.ext4.tmp /var/lib/boxe-runner/guest/builder-rootfs.ext4
ls -lh /var/lib/boxe-runner/guest/vmlinux /var/lib/boxe-runner/guest/builder-rootfs.ext4
EOF
done
