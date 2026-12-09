#!/usr/bin/env bash
# Build the fence spike's cluster on the Lima VM $VM (default boxe2): kind with
# CNI=$CNI (default cilium) and Kata, and no boxe components. Deletes any
# kind cluster already on that VM, so never point it at a VM running a gate.
#
#   VM=boxe2 hack/fence-spike/cluster-up.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export VM="${VM:-boxe2}"
CNI="${CNI:-cilium}"
[ "$VM" != boxe ] || { echo "refusing VM=boxe: it holds the shared boxe cluster" >&2; exit 1; }
eval "$("$ROOT/hack/env.sh")"
CTX=kind-boxe
port=$(( 16440 + ${VM#boxe} ))

kind delete cluster --name boxe >/dev/null 2>&1 || true
cfg="$(mktemp)"; trap 'rm -f "$cfg"' EXIT
{ cat "$ROOT/deploy/kind/cluster.yaml"
  printf 'networking:\n  apiServerAddress: 127.0.0.1\n  apiServerPort: %s\n' "$port"
  [ "$CNI" = cilium ] && printf '  disableDefaultCNI: true\n  kubeProxyMode: none\n'
  true; } >"$cfg"
kind create cluster --config "$cfg"
kind export kubeconfig --name boxe >/dev/null

if [ "$CNI" = cilium ]; then
  helm repo add cilium https://helm.cilium.io >/dev/null 2>&1 || true
  helm repo update cilium >/dev/null
  # Cilium's full eBPF datapath (BPF host routing, BPF masquerade). Kata needs
  # socketLB.hostNamespaceOnly: a Guest's sockets live in the VM's kernel,
  # where Cilium's socket hooks never see them, so without it ClusterIP
  # Services (kube-dns included) do not work from a Guest.
  helm upgrade --install cilium cilium/cilium --version 1.20.5 \
    --kube-context $CTX --namespace kube-system --wait --timeout 10m \
    --set kubeProxyReplacement=true \
    --set k8sServiceHost=boxe-control-plane --set k8sServicePort=6443 \
    --set ipam.mode=kubernetes --set operator.replicas=1 \
    --set bpf.masquerade=true --set socketLB.hostNamespaceOnly=true \
    --set hubble.relay.enabled=false --set hubble.ui.enabled=false
  kubectl --context $CTX -n kube-system rollout status ds/cilium --timeout=5m
fi
"$ROOT/hack/kind-up.sh"
"$ROOT/hack/kata-up.sh"
# No boxe-node here to lift its startup taint.
kubectl --context $CTX taint nodes -l boxe.dev/sandbox-node=true boxe.dev/not-enforcing:NoSchedule- >/dev/null 2>&1 || true
kubectl --context $CTX get nodes -o wide
