#!/usr/bin/env bash
# Install Cilium as the CNI on the boxe kind cluster (of the Lima VM $VM).
# Idempotent. Full eBPF datapath (kube-proxy replacement, eBPF host routing,
# BPF masquerade), plus:
#   - socketLB.hostNamespaceOnly=true: Kata Guests' sockets live in the VM's
#     kernel, where Cilium's socket hooks never see them, so without this
#     ClusterIP Services do not work from a Guest.
#   - endpointRoutes.enabled=true: per-endpoint host routes to each pod's veth,
#     so boxe-node's ingress delivery (SO_BINDTODEVICE) and output stamp work
#     beside the Cilium fence while boxe-node still runs.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"
CTX=kind-boxe
CILIUM_VERSION="${CILIUM_VERSION:-1.20.5}"

helm repo add cilium https://helm.cilium.io >/dev/null 2>&1 || true
helm repo update cilium >/dev/null
helm --kube-context "$CTX" upgrade --install cilium cilium/cilium \
  --version "$CILIUM_VERSION" \
  --namespace kube-system --wait --timeout 10m \
  --set kubeProxyReplacement=true \
  --set k8sServiceHost=boxe-control-plane \
  --set k8sServicePort=6443 \
  --set ipam.mode=kubernetes \
  --set operator.replicas=1 \
  --set bpf.masquerade=true \
  --set socketLB.hostNamespaceOnly=true \
  --set endpointRoutes.enabled=true \
  --set hubble.relay.enabled=false \
  --set hubble.ui.enabled=false

kubectl --context "$CTX" -n kube-system rollout status ds/cilium --timeout=5m
kubectl --context "$CTX" -n kube-system rollout status deploy/cilium-operator --timeout=5m
