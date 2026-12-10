#!/usr/bin/env bash
# Bring up a single-node local Firecracker Kubernetes cluster inside a dedicated
# Lima VM (boxe-fc-local) on Apple Silicon macOS (or Linux x86_64/arm64) with
# /dev/kvm, XFS reflink=1 at /var/lib/boxe-runner, kubeadm, Cilium, cert-manager,
# and Firecracker + jailer. Idempotent; leaves existing Lima VMs (boxe, boxe2) untouched.
set -euo pipefail

NAME="${BOXE_FC_LOCAL_VM:-boxe-fc-local}"
CPUS="${BOXE_FC_LOCAL_CPUS:-6}"
MEMORY="${BOXE_FC_LOCAL_MEMORY:-12}"
DISK="${BOXE_FC_LOCAL_DISK:-60}"
FC_VERSION="${FC_VERSION:-v1.18.0}"
K8S_MINOR="${K8S_MINOR:-1.37}"
APISERVER_PORT="${BOXE_FC_LOCAL_PORT:-26443}"
KUBECONFIG_OUT="${HOME}/.kube/${NAME}.config"

if ! command -v limactl >/dev/null; then
  echo "limactl not found: brew install lima" >&2
  exit 1
fi

status="$(limactl list --format '{{.Status}}' "${NAME}" 2>/dev/null || true)"
case "${status}" in
  Running) ;;
  Stopped) limactl start --tty=false "${NAME}" ;;
  "")
    echo "==> Creating Lima VM ${NAME} (${CPUS} CPUs, ${MEMORY} GiB RAM, ${DISK} GiB disk, nested-virt)"
    limactl start --tty=false --name="${NAME}" template:ubuntu-24.04 \
      --cpus="${CPUS}" --memory="${MEMORY}" --disk="${DISK}" --nested-virt
    ;;
  *) echo "Lima VM ${NAME} is in unexpected state: ${status}" >&2; exit 1 ;;
esac

# arm64 hosts with guest kernels >= 6.19 need L1 KVM to trap Group 1 EOI writes.
# shellcheck disable=SC2016
if limactl shell "${NAME}" bash -c '
  [ "$(uname -m)" = aarch64 ] || exit 1
  v=$(uname -r | cut -d. -f1-2); maj=${v%%.*}; min=${v#*.}
  [ "$maj" -gt 6 ] || { [ "$maj" -eq 6 ] && [ "$min" -ge 19 ]; }
' && ! limactl shell "${NAME}" grep -q 'kvm-arm.vgic_v3_group1_trap=1' /proc/cmdline; then
  echo "==> Enabling kvm-arm.vgic_v3_group1_trap=1 and restarting ${NAME}"
  limactl shell "${NAME}" sudo tee /etc/default/grub.d/99-vgic-trap.cfg >/dev/null <<'CFG'
GRUB_CMDLINE_LINUX_DEFAULT="${GRUB_CMDLINE_LINUX_DEFAULT:-} kvm-arm.vgic_v3_group1_trap=1"
CFG
  limactl shell "${NAME}" sudo update-grub
  limactl stop "${NAME}"
  limactl start --tty=false "${NAME}"
fi

limactl shell "${NAME}" test -c /dev/kvm || { echo "/dev/kvm missing in ${NAME}" >&2; exit 1; }

echo "==> Provisioning XFS /var/lib/boxe-runner, Firecracker ${FC_VERSION}, containerd, and kubeadm ${K8S_MINOR} inside ${NAME}"
limactl shell "${NAME}" sudo bash -s "${FC_VERSION}" "${K8S_MINOR}" "${APISERVER_PORT}" <<'REMOTE'
set -euo pipefail
FC_VERSION="$1"
K8S_MINOR="$2"
APISERVER_PORT="$3"
ARCH="$(uname -m)" # aarch64 or x86_64
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y --no-install-recommends \
  apt-transport-https ca-certificates curl gpg xfsprogs e2fsprogs nftables iproute2 containerd

# 1. XFS reflink=1 loopback mount at /var/lib/boxe-runner (20 GiB sparse)
mkdir -p /var/lib/boxe-runner
if ! mountpoint -q /var/lib/boxe-runner; then
  if [ ! -f /var/lib/boxe-runner.xfs ]; then
    truncate -s 20G /var/lib/boxe-runner.xfs
    mkfs.xfs -m reflink=1,crc=1 /var/lib/boxe-runner.xfs >/dev/null
  fi
  mount -o loop /var/lib/boxe-runner.xfs /var/lib/boxe-runner
fi
grep -q '/var/lib/boxe-runner.xfs' /etc/fstab || \
  echo '/var/lib/boxe-runner.xfs /var/lib/boxe-runner xfs loop,defaults 0 0' >> /etc/fstab

# 2. Firecracker + jailer binaries
FC_DIR="/var/lib/boxe-runner/bin/${FC_VERSION}"
if [ ! -x "${FC_DIR}/firecracker" ] || [ ! -x "${FC_DIR}/jailer" ]; then
  mkdir -p "${FC_DIR}"
  tmp="$(mktemp -d)"
  trap 'rm -rf "${tmp}"' EXIT
  curl -fsSL "https://github.com/firecracker-microvm/firecracker/releases/download/${FC_VERSION}/firecracker-${FC_VERSION}-${ARCH}.tgz" -o "${tmp}/fc.tgz"
  tar -xzf "${tmp}/fc.tgz" -C "${tmp}"
  install -m 0755 "${tmp}/release-${FC_VERSION}-${ARCH}/firecracker-${FC_VERSION}-${ARCH}" "${FC_DIR}/firecracker"
  install -m 0755 "${tmp}/release-${FC_VERSION}-${ARCH}/jailer-${FC_VERSION}-${ARCH}" "${FC_DIR}/jailer"
  rm -rf "${tmp}"
  trap - EXIT
fi

# 3. Kernel sysctls + containerd (SystemdCgroup=true)
cat <<'SYSCTL' > /etc/sysctl.d/99-boxe-k8s.conf
net.bridge.bridge-nf-call-iptables = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.ipv4.ip_forward = 1
fs.inotify.max_user_instances = 512
fs.inotify.max_user_watches = 524288
SYSCTL
modprobe overlay || true
modprobe br_netfilter || true
sysctl --system >/dev/null

mkdir -p /etc/containerd
if [ ! -f /etc/containerd/config.toml ] || ! grep -q 'SystemdCgroup = true' /etc/containerd/config.toml; then
  containerd config default > /etc/containerd/config.toml
  sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml
  systemctl enable --now containerd
  systemctl restart containerd
fi

# 4. kubeadm / kubelet / kubectl
if ! command -v kubeadm >/dev/null; then
  mkdir -p -m 755 /etc/apt/keyrings
  curl -fsSL "https://pkgs.k8s.io/core:/stable:/v${K8S_MINOR}/deb/Release.key" | gpg --dearmor -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg
  echo "deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v${K8S_MINOR}/deb/ /" > /etc/apt/sources.list.d/kubernetes.list
  apt-get update -qq
  apt-get install -y --no-install-recommends kubelet kubeadm kubectl
  apt-mark hold kubelet kubeadm kubectl
fi

# 5. Initialize single-node kubeadm cluster (apiserver bound on APISERVER_PORT with 127.0.0.1 SAN)
if [ ! -f /etc/kubernetes/admin.conf ]; then
  swapoff -a || true
  kubeadm init \
    --apiserver-bind-port="${APISERVER_PORT}" \
    --pod-network-cidr=10.244.0.0/16 \
    --apiserver-cert-extra-sans=127.0.0.1,localhost \
    --skip-phases=addon/kube-proxy
fi

export KUBECONFIG=/etc/kubernetes/admin.conf
NODE="$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')"
kubectl taint nodes "${NODE}" node-role.kubernetes.io/control-plane- 2>/dev/null || true
kubectl label nodes "${NODE}" boxe.ai/sandbox-node=true --overwrite
REMOTE

echo "==> Exporting kubeconfig to ${KUBECONFIG_OUT} (context: ${NAME})"
mkdir -p "$(dirname "${KUBECONFIG_OUT}")"
limactl shell "${NAME}" sudo cat /etc/kubernetes/admin.conf \
  | sed -E "s|server: https://[^:]+:${APISERVER_PORT}|server: https://127.0.0.1:${APISERVER_PORT}|; s|kubernetes-admin@kubernetes|${NAME}|g; s|name: kubernetes\$|name: ${NAME}|g; s|cluster: kubernetes\$|cluster: ${NAME}|g" \
  > "${KUBECONFIG_OUT}"
chmod 600 "${KUBECONFIG_OUT}"

echo "==> Installing Cilium & cert-manager on ${NAME}"
export KUBECONFIG="${KUBECONFIG_OUT}"
NODE_IP="$(kubectl --context "${NAME}" get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')"
if ! helm --kube-context "${NAME}" -n kube-system status cilium >/dev/null 2>&1; then
  helm repo add cilium https://helm.cilium.io/ >/dev/null 2>&1 || true
  helm repo update cilium >/dev/null
  helm --kube-context "${NAME}" upgrade --install cilium cilium/cilium \
    --namespace kube-system --wait \
    --set operator.replicas=1 \
    --set kubeProxyReplacement=true \
    --set "k8sServiceHost=${NODE_IP}" \
    --set "k8sServicePort=${APISERVER_PORT}"
fi

if ! helm --kube-context "${NAME}" -n cert-manager status cert-manager >/dev/null 2>&1; then
  helm repo add jetstack https://charts.jetstack.io >/dev/null 2>&1 || true
  helm repo update jetstack >/dev/null
  helm --kube-context "${NAME}" upgrade --install cert-manager jetstack/cert-manager \
    --namespace cert-manager --create-namespace --wait \
    --set crds.enabled=true
fi

kubectl --context "${NAME}" wait --for=condition=Ready node --all --timeout=180s
echo "==> Local Firecracker cluster ${NAME} is Ready!"
echo "    KUBECONFIG=${KUBECONFIG_OUT} kubectl --context ${NAME} get nodes"
echo "    Next: hack/fc-local/deploy.sh"
