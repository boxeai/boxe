#!/usr/bin/env bash
# Tear down the boxe-fc-1 and boxe-fc-2 Proxmox VMs.
set -euo pipefail

PROXMOX_HOST="${PROXMOX_HOST:-100.118.19.95}"
PROXMOX_USER="${PROXMOX_USER:-root}"
VM1_ID="${VM1_ID:-150}"
VM2_ID="${VM2_ID:-151}"

SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
REMOTE="${PROXMOX_USER}@${PROXMOX_HOST}"

for vmid in "${VM1_ID}" "${VM2_ID}"; do
  echo "==> Destroying Proxmox VM ${vmid}"
  ssh "${SSH_OPTS[@]}" "${REMOTE}" bash -s -- "${vmid}" <<'EOF'
set -euo pipefail
vmid="$1"
if qm status "${vmid}" >/dev/null 2>&1; then
  qm stop "${vmid}" --skiplock 1 2>/dev/null || true
  qm destroy "${vmid}" --purge 1 --destroy-unreferenced-disks 1
else
  echo "VM ${vmid} does not exist"
fi
EOF
done
