#!/usr/bin/env bash
# Provision two dedicated Ubuntu 24.04 nested-KVM VMs on Proxmox (boxe-fc-1 and
# boxe-fc-2) for the Hybrid Firecracker test cluster. Leaves Proxmox host config
# and existing VMs untouched.
set -euo pipefail

PROXMOX_HOST="${PROXMOX_HOST:-100.118.19.95}"
PROXMOX_USER="${PROXMOX_USER:-root}"
SSH_PUBKEY="${SSH_PUBKEY:-${HOME}/.ssh/id_ed25519.pub}"
STORAGE="${PROXMOX_STORAGE:-local-lvm}"
BRIDGE="${PROXMOX_BRIDGE:-vmbr0}"
IMAGE_URL="${UBUNTU_CLOUD_IMG_URL:-https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img}"
IMAGE_CACHE="/var/lib/vz/template/cache/noble-server-cloudimg-amd64.img"

VM1_ID="${VM1_ID:-150}"
VM1_NAME="${VM1_NAME:-boxe-fc-1}"
VM1_RAM_MB="${VM1_RAM_MB:-14336}"
VM1_CPUS="${VM1_CPUS:-4}"
VM1_OS_GB="${VM1_OS_GB:-40}"
VM1_XFS_GB="${VM1_XFS_GB:-100}"

VM2_ID="${VM2_ID:-151}"
VM2_NAME="${VM2_NAME:-boxe-fc-2}"
VM2_RAM_MB="${VM2_RAM_MB:-8192}"
VM2_CPUS="${VM2_CPUS:-4}"
VM2_OS_GB="${VM2_OS_GB:-40}"
VM2_XFS_GB="${VM2_XFS_GB:-60}"

if [[ ! -f "${SSH_PUBKEY}" ]]; then
  echo "SSH public key not found at ${SSH_PUBKEY}" >&2
  exit 1
fi

SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
REMOTE="${PROXMOX_USER}@${PROXMOX_HOST}"

echo "==> Checking Proxmox nested KVM and caching Ubuntu 24.04 cloud image on ${PROXMOX_HOST}"
ssh "${SSH_OPTS[@]}" "${REMOTE}" bash -s -- "${IMAGE_URL}" "${IMAGE_CACHE}" <<'EOF'
set -euo pipefail
url="$1"
cache="$2"
nested="$(cat /sys/module/kvm_intel/parameters/nested 2>/dev/null || cat /sys/module/kvm_amd/parameters/nested 2>/dev/null || echo N)"
if [[ "${nested}" != "Y" && "${nested}" != "1" ]]; then
  echo "Nested KVM is not enabled on Proxmox host (nested=${nested})" >&2
  exit 1
fi
if [[ ! -f "${cache}" ]]; then
  echo "Downloading ${url} -> ${cache}"
  curl -fL --progress-bar -o "${cache}.tmp" "${url}"
  mv "${cache}.tmp" "${cache}"
else
  echo "Using cached cloud image ${cache}"
fi
EOF

PUBKEY_B64="$(base64 < "${SSH_PUBKEY}" | tr -d '\n')"

create_vm() {
  local vmid="$1" name="$2" ram="$3" cpus="$4" os_gb="$5" xfs_gb="$6"
  echo "==> Ensuring Proxmox VM ${vmid} (${name}: ${cpus} vCPU, ${ram} MiB RAM, ${os_gb}G OS + ${xfs_gb}G XFS)"
  ssh "${SSH_OPTS[@]}" "${REMOTE}" bash -s -- \
    "${vmid}" "${name}" "${ram}" "${cpus}" "${os_gb}" "${xfs_gb}" \
    "${STORAGE}" "${BRIDGE}" "${IMAGE_CACHE}" "${PUBKEY_B64}" <<'EOF'
set -euo pipefail
vmid="$1" name="$2" ram="$3" cpus="$4" os_gb="$5" xfs_gb="$6"
storage="$7" bridge="$8" img="$9" pubkey_b64="${10}"

if qm status "${vmid}" >/dev/null 2>&1; then
  echo "VM ${vmid} already exists; ensuring it is running"
  qm start "${vmid}" 2>/dev/null || true
  exit 0
fi

tmpkey="$(mktemp)"
trap 'rm -f "${tmpkey}"' EXIT
printf '%s' "${pubkey_b64}" | base64 -d > "${tmpkey}"

qm create "${vmid}" \
  --name "${name}" \
  --machine q35 \
  --cpu host \
  --cores "${cpus}" \
  --sockets 1 \
  --memory "${ram}" \
  --balloon 0 \
  --net0 "virtio,bridge=${bridge}" \
  --scsihw virtio-scsi-pci \
  --ostype l26 \
  --serial0 socket \
  --vga serial0 \
  --agent enabled=1

qm importdisk "${vmid}" "${img}" "${storage}" >/dev/null
qm set "${vmid}" \
  --scsi0 "${storage}:vm-${vmid}-disk-0,discard=on,ssd=1" \
  --scsi1 "${storage}:${xfs_gb},discard=on,ssd=1" \
  --ide2 "${storage}:cloudinit" \
  --boot order=scsi0 \
  --ciuser ubuntu \
  --sshkeys "${tmpkey}" \
  --ipconfig0 ip=dhcp

qm resize "${vmid}" scsi0 "${os_gb}G" >/dev/null
qm start "${vmid}"
EOF
}

wait_vm_ip() {
  local vmid="$1" name="$2"
  local mac ip=""
  mac="$(ssh "${SSH_OPTS[@]}" "${REMOTE}" bash -s -- "${vmid}" <<'EOF'
qm config "$1" | sed -n 's/^net0: virtio=\([0-9A-Fa-f:]*\).*/\1/p' | tr '[:upper:]' '[:lower:]'
EOF
  )"
  if [[ -z "${mac}" ]]; then
    echo "Failed to read MAC for VM ${vmid}" >&2
    exit 1
  fi
  echo "==> Waiting for DHCP IP on ${name} (VMID ${vmid}, MAC ${mac})" >&2
  for attempt in $(seq 1 30); do
    ip="$(ssh "${SSH_OPTS[@]}" "${REMOTE}" bash -s -- "${vmid}" "${BRIDGE}" "${mac}" "${attempt}" <<'EOF' | head -n 1
vmid="$1" bridge="$2" mac="$3" attempt="$4"
qm guest cmd "${vmid}" network-get-interfaces 2>/dev/null | python3 -c '
import json, sys
try:
    ifaces = json.load(sys.stdin)
    for i in ifaces:
        if i.get("name") == "lo": continue
        for a in i.get("ip-addresses", []):
            if a.get("ip-address-type") == "ipv4" and not a["ip-address"].startswith("127."):
                print(a["ip-address"]); sys.exit(0)
except Exception:
    pass
' || true
found="$(ip -4 neigh show dev "${bridge}" | awk -v m="${mac}" '{for(i=1;i<=NF;i++) if(tolower($i)==m){print $1; exit}}')"
if [[ -z "${found}" && $((attempt % 3)) -eq 1 ]]; then
  prefix="$(ip -4 -o addr show dev "${bridge}" | awk '{print $4}' | cut -d/ -f1 | awk -F. '{print $1"."$2"."$3}')"
  if [[ -n "${prefix}" ]]; then
    for i in $(seq 1 254); do ping -c1 -W1 "${prefix}.${i}" >/dev/null 2>&1 & done
    wait
    found="$(ip -4 neigh show dev "${bridge}" | awk -v m="${mac}" '{for(i=1;i<=NF;i++) if(tolower($i)==m){print $1; exit}}')"
  fi
fi
echo "${found}"
EOF
    )"
    if [[ -n "${ip}" ]]; then
      echo "${ip}"
      return 0
    fi
    sleep 2
  done
  echo "Timed out waiting for IP on ${name} (VMID ${vmid}, MAC ${mac})" >&2
  exit 1
}

init_vm() {
  local ip="$1" name="$2"
  echo "==> Waiting for SSH and initializing ${name} (${ip})"
  for _ in $(seq 1 60); do
    if ssh "${SSH_OPTS[@]}" -J "${REMOTE}" "ubuntu@${ip}" "true" >/dev/null 2>&1; then
      break
    fi
    sleep 2
  done

  ssh "${SSH_OPTS[@]}" -J "${REMOTE}" "ubuntu@${ip}" sudo bash -s -- "${name}" "${PUBKEY_B64}" <<'EOF'
set -euo pipefail
name="$1"
pubkey_b64="$2"

hostnamectl set-hostname "${name}"
mkdir -p /root/.ssh
chmod 700 /root/.ssh
printf '%s' "${pubkey_b64}" | base64 -d > /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys

export DEBIAN_FRONTEND=noninteractive
if ! command -v mkfs.xfs >/dev/null 2>&1 || ! command -v qemu-ga >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq xfsprogs qemu-guest-agent curl jq nftables iproute2 ca-certificates
fi
systemctl enable --now qemu-guest-agent >/dev/null 2>&1 || true

# Format and mount dedicated data disk (/dev/sdb) as XFS with reflink=1,crc=1.
if [[ -b /dev/sdb ]]; then
  if ! blkid /dev/sdb | grep -q 'TYPE="xfs"'; then
    mkfs.xfs -f -m reflink=1,crc=1 /dev/sdb
  fi
  mkdir -p /var/lib/boxe-runner
  uuid="$(blkid -s UUID -o value /dev/sdb)"
  if ! grep -q "${uuid}" /etc/fstab; then
    echo "UUID=${uuid} /var/lib/boxe-runner xfs defaults,noatime 0 2" >> /etc/fstab
  fi
  mountpoint -q /var/lib/boxe-runner || mount /var/lib/boxe-runner
fi

# Verify /dev/kvm and XFS reflink.
test -c /dev/kvm
xfs_info /var/lib/boxe-runner | grep -q "reflink=1"
echo "Initialized ${name}: kernel=$(uname -r), kvm=ok, xfs_reflink=1, mem=$(free -m | awk '/Mem:/ {print $2}')MiB"
EOF
}

create_vm "${VM1_ID}" "${VM1_NAME}" "${VM1_RAM_MB}" "${VM1_CPUS}" "${VM1_OS_GB}" "${VM1_XFS_GB}"
create_vm "${VM2_ID}" "${VM2_NAME}" "${VM2_RAM_MB}" "${VM2_CPUS}" "${VM2_OS_GB}" "${VM2_XFS_GB}"

VM1_IP="$(wait_vm_ip "${VM1_ID}" "${VM1_NAME}")"
VM2_IP="$(wait_vm_ip "${VM2_ID}" "${VM2_NAME}")"

init_vm "${VM1_IP}" "${VM1_NAME}"
init_vm "${VM2_IP}" "${VM2_NAME}"

echo ""
echo "Proxmox VMs ready:"
echo "  ${VM1_NAME} (VMID ${VM1_ID}): ${VM1_IP}"
echo "  ${VM2_NAME} (VMID ${VM2_ID}): ${VM2_IP}"
echo "SSH via ProxyJump: ssh -J ${REMOTE} root@${VM1_IP}"
