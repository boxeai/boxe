#!/usr/bin/env bash
# Bootstrap a two-node kubeadm Kubernetes 1.37+ cluster + Cilium + cert-manager
# across boxe-fc-1 (control-plane + sandbox worker 1) and boxe-fc-2 (sandbox
# worker 2) on Proxmox, exporting kubeconfig to ~/.kube/boxe-fc-dev.config
# (context boxe-fc-dev) without touching ~/.kube/config or local Lima clusters.
set -euo pipefail

PROXMOX_HOST="${PROXMOX_HOST:-100.118.19.95}"
PROXMOX_USER="${PROXMOX_USER:-root}"
VM1_IP="${VM1_IP:-192.168.88.193}"
VM2_IP="${VM2_IP:-192.168.88.192}"
K8S_MINOR="${K8S_MINOR:-v1.37}"
CILIUM_VERSION="${CILIUM_VERSION:-1.20.5}"
CERT_MANAGER_VERSION="v1.20.2"
CERT_MANAGER_SHA256="1ce11cae912adecc69e6bb623435fafc9ed21505f9efff98bd71d7b80f01db1f"
LOCAL_KUBECONFIG="${BOXE_FC_KUBECONFIG:-${HOME}/.kube/boxe-fc-dev.config}"
LOCAL_API_PORT="${BOXE_FC_API_PORT:-16443}"

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
JUMP="${PROXMOX_USER}@${PROXMOX_HOST}"

ssh_vm() {
  local ip="$1"
  shift
  ssh "${SSH_OPTS[@]}" -J "${JUMP}" "root@${ip}" "$@"
}

install_k8s_prereqs() {
  local ip="$1" name="$2"
  echo "==> Installing containerd + kubeadm/kubelet/kubectl (${K8S_MINOR}) on ${name} (${ip})"
  ssh_vm "${ip}" bash -s -- "${K8S_MINOR}" <<'EOF'
set -euo pipefail
k8s_minor="$1"
export DEBIAN_FRONTEND=noninteractive

swapoff -a
sed -i '/\sswap\s/d' /etc/fstab

cat <<SYS > /etc/modules-load.d/k8s.conf
overlay
br_netfilter
SYS
modprobe overlay
modprobe br_netfilter

cat <<SYS > /etc/sysctl.d/99-k8s.conf
net.bridge.bridge-nf-call-iptables  = 1
net.bridge.bridge-nf-call-ip6tables = 1
net.ipv4.ip_forward                 = 1
SYS
sysctl --system >/dev/null

if ! command -v containerd >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq containerd apt-transport-https gpg ca-certificates curl
fi

mkdir -p /etc/containerd /etc/containerd/certs.d
if [[ ! -f /etc/containerd/config.toml ]] || ! grep -q 'SystemdCgroup = true' /etc/containerd/config.toml; then
  containerd config default > /etc/containerd/config.toml
  sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml
  sed -i 's|config_path = ""|config_path = "/etc/containerd/certs.d"|' /etc/containerd/config.toml
  systemctl enable --now containerd
  systemctl restart containerd
fi

if ! command -v kubeadm >/dev/null 2>&1; then
  mkdir -p -m 755 /etc/apt/keyrings
  curl -fsSL "https://pkgs.k8s.io/core:/stable:/${k8s_minor}/deb/Release.key" \
    | gpg --dearmor --yes -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg
  echo "deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/${k8s_minor}/deb/ /" \
    > /etc/apt/sources.list.d/kubernetes.list
  apt-get update -qq
  apt-get install -y -qq kubelet kubeadm kubectl
  apt-mark hold kubelet kubeadm kubectl >/dev/null
  systemctl enable kubelet
fi
EOF
}

install_k8s_prereqs "${VM1_IP}" "boxe-fc-1"
install_k8s_prereqs "${VM2_IP}" "boxe-fc-2"

echo "==> Initializing Kubernetes control plane on boxe-fc-1 (${VM1_IP})"
ssh_vm "${VM1_IP}" bash -s -- "${VM1_IP}" <<'EOF'
set -euo pipefail
vm1_ip="$1"
if [[ ! -f /etc/kubernetes/admin.conf ]]; then
  cat <<KCFG > /tmp/kubeadm-init.yaml
apiVersion: kubeadm.k8s.io/v1beta4
kind: InitConfiguration
localAPIEndpoint:
  advertiseAddress: "${vm1_ip}"
  bindPort: 6443
nodeRegistration:
  name: boxe-fc-1
  criSocket: unix:///var/run/containerd/containerd.sock
---
apiVersion: kubeadm.k8s.io/v1beta4
kind: ClusterConfiguration
clusterName: boxe-fc-dev
networking:
  podSubnet: "10.244.0.0/16"
  serviceSubnet: "10.96.0.0/12"
apiServer:
  certSANs:
  - "${vm1_ip}"
  - "127.0.0.1"
  - "localhost"
  - "boxe-fc-1"
  extraArgs:
  - name: feature-gates
    value: "ClusterTrustBundle=true,ClusterTrustBundleProjection=true"
  - name: runtime-config
    value: "certificates.k8s.io/v1beta1=true"
---
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
cgroupDriver: systemd
serializeImagePulls: false
maxParallelImagePulls: 4
syncFrequency: 10s
KCFG
  kubeadm init --config /tmp/kubeadm-init.yaml --skip-phases=addon/kube-proxy
  rm -f /tmp/kubeadm-init.yaml
fi
EOF

echo "==> Joining boxe-fc-2 (${VM2_IP}) to the cluster"
JOIN_CMD_B64="$(ssh_vm "${VM1_IP}" "kubeadm token create --print-join-command" | base64 | tr -d '\n')"
ssh_vm "${VM2_IP}" bash -s -- "${JOIN_CMD_B64}" <<'EOF'
set -euo pipefail
join_cmd="$(printf '%s' "$1" | base64 -d)"
if [[ ! -f /etc/kubernetes/kubelet.conf ]]; then
  eval "${join_cmd}"
fi
EOF

echo "==> Installing Cilium ${CILIUM_VERSION}, cert-manager ${CERT_MANAGER_VERSION}, and node labels/taints"
ssh_vm "${VM1_IP}" bash -s -- "${VM1_IP}" "${CILIUM_VERSION}" "${CERT_MANAGER_VERSION}" "${CERT_MANAGER_SHA256}" <<'EOF'
set -euo pipefail
vm1_ip="$1" cilium_ver="$2" cm_ver="$3" cm_sha="$4"
export KUBECONFIG=/etc/kubernetes/admin.conf

if ! command -v helm >/dev/null 2>&1; then
  curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash >/dev/null
fi

# Allow platform services (Cilium operator, cert-manager, boxe-controller, boxe-egress)
# to run on boxe-fc-1 while keeping boxe-fc-2 dedicated to Sandboxes.
kubectl taint nodes boxe-fc-1 node-role.kubernetes.io/control-plane:NoSchedule- 2>/dev/null || true
kubectl label nodes boxe-fc-1 boxe.ai/sandbox-node=true --overwrite
kubectl label nodes boxe-fc-2 boxe.ai/sandbox-node=true --overwrite
kubectl taint nodes boxe-fc-2 boxe.ai/sandbox-node=true:NoSchedule --overwrite 2>/dev/null || true

helm repo add cilium https://helm.cilium.io >/dev/null 2>&1 || true
helm repo update cilium >/dev/null
helm upgrade --install cilium cilium/cilium \
  --version "${cilium_ver}" \
  --namespace kube-system --wait --timeout 10m \
  --set kubeProxyReplacement=true \
  --set k8sServiceHost="${vm1_ip}" \
  --set k8sServicePort=6443 \
  --set ipam.mode=kubernetes \
  --set operator.replicas=1 \
  --set bpf.masquerade=true \
  --set endpointRoutes.enabled=true \
  --set hubble.relay.enabled=false \
  --set hubble.ui.enabled=false

kubectl -n kube-system rollout status ds/cilium --timeout=5m
kubectl -n kube-system rollout status deploy/cilium-operator --timeout=5m
kubectl wait --for=condition=Ready nodes --all --timeout=180s

cm_file="/tmp/cert-manager-${cm_ver}.yaml"
curl -fsSL --retry 3 -o "${cm_file}" \
  "https://github.com/cert-manager/cert-manager/releases/download/${cm_ver}/cert-manager.yaml"
got_sha="$(sha256sum "${cm_file}" | awk '{print $1}')"
if [[ "${got_sha}" != "${cm_sha}" ]]; then
  echo "cert-manager sha256 mismatch: got ${got_sha}, want ${cm_sha}" >&2
  exit 1
fi
kubectl apply --server-side --force-conflicts -f "${cm_file}" >/dev/null
rm -f "${cm_file}"
kubectl wait --for=condition=Established crd/certificates.cert-manager.io crd/issuers.cert-manager.io --timeout=60s >/dev/null
kubectl -n cert-manager rollout status deploy --timeout=180s

kubectl get nodes -o wide
EOF

echo "==> Exporting kubeconfig to ${LOCAL_KUBECONFIG} (context boxe-fc-dev via 127.0.0.1:${LOCAL_API_PORT})"
mkdir -p "$(dirname "${LOCAL_KUBECONFIG}")"
ssh_vm "${VM1_IP}" "cat /etc/kubernetes/admin.conf" \
  | sed -e "s|https://${VM1_IP}:6443|https://127.0.0.1:${LOCAL_API_PORT}|g" \
        -e "s|kubernetes-admin@boxe-fc-dev|boxe-fc-dev|g" \
  > "${LOCAL_KUBECONFIG}"
chmod 600 "${LOCAL_KUBECONFIG}"

echo ""
echo "Cluster boxe-fc-dev is Ready!"
echo "Open SSH tunnel in a terminal or background:"
echo "  ssh -N -L ${LOCAL_API_PORT}:${VM1_IP}:6443 ${JUMP}"
echo "Then run:"
echo "  KUBECONFIG=${LOCAL_KUBECONFIG} kubectl --context boxe-fc-dev get nodes"
