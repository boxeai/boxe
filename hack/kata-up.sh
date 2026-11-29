#!/usr/bin/env bash
# Install Kata Containers on the boxe kind cluster (of the Lima VM $VM)'s sandbox nodes. Idempotent.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"  # VM: which VM's cluster (its KUBECONFIG)
CTX=kind-boxe
KATA_VERSION="${KATA_VERSION:-4.4.0}"
helm --kube-context "$CTX" upgrade --install kata-deploy \
  oci://ghcr.io/kata-containers/kata-deploy-charts/kata-deploy --version "$KATA_VERSION" \
  -n kube-system -f "$ROOT/deploy/kata/values.yaml" --wait --timeout 15m
kubectl --context "$CTX" -n kube-system rollout status ds/kata-deploy --timeout=15m
kubectl --context "$CTX" get runtimeclass
