#!/usr/bin/env bash
# Slice 1 Gate 1 verification on boxe-fc-1 / boxe-fc-2:
#   1. Starts jailed Firecracker (chroot + non-root UID + seccomp + CPUQuota/MemoryMax)
#      as host systemd transient service boxe-vm-gate1.service from inside the
#      boxe-runner DaemonSet container (hostPID: false).
#   2. Verifies chroot, non-root UID, Seccomp: 2, cgroup v2 limits, and vsock ping.
#   3. Runs `kubectl rollout restart ds/boxe-runner` and verifies identical PID,
#      re-adoption log, and live vsock ping.
#   4. Sends `kill -9` to the boxe-runner process and verifies identical PID,
#      re-adoption after kubelet restart, and live vsock ping.
#   5. Cleanly stops and removes the VM and temporary Gate 1 DaemonSet.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PROXMOX_HOST="${PROXMOX_HOST:-100.118.19.95}"
PROXMOX_USER="${PROXMOX_USER:-root}"
VM1_IP="${VM1_IP:-192.168.88.193}"
VM2_IP="${VM2_IP:-192.168.88.192}"
FC_VERSION="${FC_VERSION:-v1.18.0}"
CACHE="${SPIKE_X86_CACHE:-/tmp/fc-spike-x86-cache}"

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
JUMP="${PROXMOX_USER}@${PROXMOX_HOST}"

ssh_vm() {
  local ip="$1"
  shift
  ssh "${SSH_OPTS[@]}" -J "${JUMP}" "root@${ip}" "$@"
}

if [[ ! -f "${CACHE}/kernel-x86_64-6.1" || ! -f "${CACHE}/rootfs-x86_64.tar.gz" ]]; then
  echo "Missing cached spike kernel/rootfs in ${CACHE}; run spike build first" >&2
  exit 1
fi

"${ROOT}/hack/fc-dev/image-load.sh"

for ip in "${VM1_IP}" "${VM2_IP}"; do
  echo "==> Installing pinned Firecracker + jailer ${FC_VERSION} on ${ip}"
  ssh_vm "${ip}" bash -s -- "${FC_VERSION}" <<'EOF'
set -euo pipefail
fc_ver="$1"
dir="/var/lib/boxe-runner/bin/${fc_ver}"
mkdir -p "${dir}" /var/lib/boxe-runner/jailer
if [[ ! -x "${dir}/firecracker" || ! -x "${dir}/jailer" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "${tmp}"' EXIT
  curl -fsSL "https://github.com/firecracker-microvm/firecracker/releases/download/${fc_ver}/firecracker-${fc_ver}-x86_64.tgz" -o "${tmp}/fc.tgz"
  tar -xzf "${tmp}/fc.tgz" -C "${tmp}"
  install -m 0755 "${tmp}/release-${fc_ver}-x86_64/firecracker-${fc_ver}-x86_64" "${dir}/firecracker"
  install -m 0755 "${tmp}/release-${fc_ver}-x86_64/jailer-${fc_ver}-x86_64" "${dir}/jailer"
fi
EOF
done

echo "==> Staging stub Guest kernel and rootfs on boxe-fc-1 (${VM1_IP})"
ssh_vm "${VM1_IP}" "mkdir -p /var/lib/boxe-runner/gate1"
if ! ssh_vm "${VM1_IP}" "test -f /var/lib/boxe-runner/gate1/vmlinux"; then
  scp -q "${SSH_OPTS[@]}" -o "ProxyJump=${JUMP}" "${CACHE}/kernel-x86_64-6.1" "root@${VM1_IP}:/var/lib/boxe-runner/gate1/vmlinux"
fi
if ! ssh_vm "${VM1_IP}" "test -f /var/lib/boxe-runner/gate1/rootfs.ext4"; then
  scp -q "${SSH_OPTS[@]}" -o "ProxyJump=${JUMP}" "${CACHE}/rootfs-x86_64.tar.gz" "root@${VM1_IP}:/var/lib/boxe-runner/gate1/rootfs.tar.gz"
  ssh_vm "${VM1_IP}" bash -s <<'EOF'
set -euo pipefail
tmp="$(mktemp -d /var/lib/boxe-runner/gate1/.tree-XXXXXX)"
trap 'rm -rf "${tmp}"' EXIT
tar -C "${tmp}" -xzf /var/lib/boxe-runner/gate1/rootfs.tar.gz
rm -f "${tmp}/.dockerenv" /var/lib/boxe-runner/gate1/rootfs.tar.gz
truncate -s 4G /var/lib/boxe-runner/gate1/rootfs.ext4.tmp
mkfs.ext4 -q -F -d "${tmp}" /var/lib/boxe-runner/gate1/rootfs.ext4.tmp
mv /var/lib/boxe-runner/gate1/rootfs.ext4.tmp /var/lib/boxe-runner/gate1/rootfs.ext4
EOF
fi

echo "==> Deploying Gate 1 boxe-runner DaemonSet (hostPID: false) and running survival checks"
ssh_vm "${VM1_IP}" bash -s -- "${FC_VERSION}" <<'EOF'
set -euo pipefail
fc_ver="$1"
export KUBECONFIG=/etc/kubernetes/admin.conf

cleanup() {
  kubectl -n boxe-system delete ds/boxe-runner --ignore-not-found >/dev/null 2>&1 || true
  systemctl stop boxe-vm-gate1.service 2>/dev/null || true
  systemctl reset-failed boxe-vm-gate1.service 2>/dev/null || true
  rm -rf /var/lib/boxe-runner/jailer/firecracker/gate1 /var/lib/boxe-runner/gate1
}
trap cleanup EXIT

kubectl create namespace boxe-system --dry-run=client -o yaml | kubectl apply -f - >/dev/null
cat <<YAML | kubectl apply -f - >/dev/null
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: boxe-runner
  namespace: boxe-system
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: boxe-runner
  template:
    metadata:
      labels:
        app.kubernetes.io/name: boxe-runner
    spec:
      hostPID: false
      nodeSelector:
        boxe.ai/sandbox-node: "true"
      tolerations:
      - key: boxe.ai/sandbox-node
        operator: Exists
        effect: NoSchedule
      containers:
      - name: runner
        image: boxe/boxe:dev
        imagePullPolicy: Never
        args: ["runner", "--firecracker-version=${fc_ver}"]
        securityContext:
          privileged: true
          runAsUser: 0
        volumeMounts:
        - name: runner-data
          mountPath: /var/lib/boxe-runner
        - name: host-dbus
          mountPath: /run/dbus/system_bus_socket
      volumes:
      - name: runner-data
        hostPath:
          path: /var/lib/boxe-runner
          type: Directory
      - name: host-dbus
        hostPath:
          path: /run/dbus/system_bus_socket
          type: Socket
YAML

kubectl -n boxe-system rollout status ds/boxe-runner --timeout=120s

get_node1_pod() {
  kubectl -n boxe-system get pods -l app.kubernetes.io/name=boxe-runner \
    --field-selector spec.nodeName=boxe-fc-1,status.phase=Running \
    -o jsonpath='{.items[0].metadata.name}'
}

POD1="$(get_node1_pod)"
echo "==> Starting jailed Firecracker VM 'gate1' from inside pod ${POD1} (hostPID=false)"
kubectl -n boxe-system exec "${POD1}" -- /app runner vm-start \
  --id gate1 \
  --firecracker-version "${fc_ver}" \
  --kernel /var/lib/boxe-runner/gate1/vmlinux \
  --rootfs /var/lib/boxe-runner/gate1/rootfs.ext4 \
  --vcpus 2 \
  --mem-mib 512 \
  --uid 10001 \
  --gid 10001 \
  --wait-ping 30s

echo "==> Verifying jailer chroot, non-root UID, seccomp=2, and cgroup v2 limits from host"
ACTIVE="$(systemctl show -p ActiveState --value boxe-vm-gate1.service)"
PID_ORIG="$(systemctl show -p MainPID --value boxe-vm-gate1.service)"
CGROUP="$(systemctl show -p ControlGroup --value boxe-vm-gate1.service)"
test "${ACTIVE}" = "active" || { echo "FAIL: ActiveState=${ACTIVE}"; exit 1; }
test "${PID_ORIG}" -gt 1 || { echo "FAIL: invalid MainPID=${PID_ORIG}"; exit 1; }

UID_LINE="$(grep '^Uid:' "/proc/${PID_ORIG}/status")"
SECCOMP_LINE="$(grep '^Seccomp:' "/proc/${PID_ORIG}/status")"
PROC_ROOT_ID="$(stat -L -c '%d:%i' "/proc/${PID_ORIG}/root")"
JAIL_ROOT_ID="$(stat -c '%d:%i' "/var/lib/boxe-runner/jailer/firecracker/gate1/root")"
MEM_MAX="$(cat "/sys/fs/cgroup${CGROUP}/memory.max")"
SWAP_MAX="$(cat "/sys/fs/cgroup${CGROUP}/memory.swap.max")"
CPU_MAX="$(cat "/sys/fs/cgroup${CGROUP}/cpu.max")"

echo "  MainPID=${PID_ORIG} ActiveState=${ACTIVE} ControlGroup=${CGROUP}"
echo "  ${UID_LINE}"
echo "  ${SECCOMP_LINE}"
echo "  proc_root_dev_inode=${PROC_ROOT_ID} jail_root_dev_inode=${JAIL_ROOT_ID}"
echo "  memory.max=${MEM_MAX} memory.swap.max=${SWAP_MAX} cpu.max=${CPU_MAX}"

echo "${UID_LINE}" | grep -qE '^Uid:\s+10001\s+10001\s+10001\s+10001$' || { echo "FAIL: expected non-root UID 10001"; exit 1; }
echo "${SECCOMP_LINE}" | grep -qE '^Seccomp:\s+2$' || { echo "FAIL: expected Seccomp: 2"; exit 1; }
test "${PROC_ROOT_ID}" = "${JAIL_ROOT_ID}" || { echo "FAIL: proc root dev:inode ${PROC_ROOT_ID} != jail root ${JAIL_ROOT_ID}"; exit 1; }
test ! -e "/proc/${PID_ORIG}/root/etc/hostname" || { echo "FAIL: host /etc/hostname visible inside jailer root"; exit 1; }
test -e "/proc/${PID_ORIG}/root/vmlinux" || { echo "FAIL: /vmlinux missing inside jailer root"; exit 1; }
test "${MEM_MAX}" = "671088640" || { echo "FAIL: unexpected memory.max ${MEM_MAX}"; exit 1; }
test "${SWAP_MAX}" = "0" || { echo "FAIL: unexpected memory.swap.max ${SWAP_MAX}"; exit 1; }
test "${CPU_MAX}" = "200000 100000" || { echo "FAIL: unexpected cpu.max ${CPU_MAX}"; exit 1; }

echo "==> Survival Test A: kubectl rollout restart ds/boxe-runner"
kubectl -n boxe-system rollout restart ds/boxe-runner
kubectl -n boxe-system rollout status ds/boxe-runner --timeout=120s
sleep 2

PID_AFTER_ROLLOUT="$(systemctl show -p MainPID --value boxe-vm-gate1.service)"
test "${PID_AFTER_ROLLOUT}" = "${PID_ORIG}" || { echo "FAIL: PID changed across rollout (${PID_ORIG} -> ${PID_AFTER_ROLLOUT})"; exit 1; }
POD2="$(get_node1_pod)"
test "${POD2}" != "${POD1}" || { echo "FAIL: expected new pod after rollout"; exit 1; }
kubectl -n boxe-system logs "${POD2}" | grep -q '"msg":"adopted_vm"' || { echo "FAIL: missing adopted_vm log after rollout"; kubectl -n boxe-system logs "${POD2}"; exit 1; }
kubectl -n boxe-system logs "${POD2}" | grep -q '"vm_id":"gate1"' || { echo "FAIL: missing gate1 in adopted_vm log"; exit 1; }
kubectl -n boxe-system exec "${POD2}" -- /app runner vm-ping --id gate1 --firecracker-version "${fc_ver}"
echo "  PASS: rollout restart preserved PID=${PID_AFTER_ROLLOUT}, re-adopted gate1, vsock ping OK"

echo "==> Survival Test B: kill -9 boxe-runner process"
RUNNER_HOST_PID="$(pgrep -f '/app runner --firecracker-version=' | head -n 1)"
test -n "${RUNNER_HOST_PID}" || { echo "FAIL: could not find boxe-runner host PID"; exit 1; }
echo "  Sending SIGKILL to boxe-runner host PID ${RUNNER_HOST_PID}"
kill -9 "${RUNNER_HOST_PID}"

for _ in $(seq 1 30); do
  restarts="$(kubectl -n boxe-system get pod "${POD2}" -o jsonpath='{.status.containerStatuses[0].restartCount}')"
  ready="$(kubectl -n boxe-system get pod "${POD2}" -o jsonpath='{.status.containerStatuses[0].ready}')"
  if [[ "${restarts}" -ge 1 && "${ready}" == "true" ]]; then
    break
  fi
  sleep 1
done
sleep 2

PID_AFTER_KILL="$(systemctl show -p MainPID --value boxe-vm-gate1.service)"
test "${PID_AFTER_KILL}" = "${PID_ORIG}" || { echo "FAIL: PID changed after SIGKILL (${PID_ORIG} -> ${PID_AFTER_KILL})"; exit 1; }
kubectl -n boxe-system logs "${POD2}" | grep -q '"msg":"adopted_vm"' || { echo "FAIL: missing adopted_vm log after SIGKILL"; kubectl -n boxe-system logs "${POD2}"; exit 1; }
kubectl -n boxe-system exec "${POD2}" -- /app runner vm-ping --id gate1 --firecracker-version "${fc_ver}"
echo "  PASS: SIGKILL preserved PID=${PID_AFTER_KILL}, re-adopted gate1, vsock ping OK"

echo "==> Cleanly stopping VM 'gate1' from inside pod ${POD2}"
kubectl -n boxe-system exec "${POD2}" -- /app runner vm-stop --id gate1 --firecracker-version "${fc_ver}"
if systemctl is-active --quiet boxe-vm-gate1.service; then
  echo "FAIL: boxe-vm-gate1.service still active after vm-stop"
  exit 1
fi
echo ""
echo "SLICE 1 GATE 1: PASS"
EOF
