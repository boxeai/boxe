#!/usr/bin/env bash
# Install agent-sandbox (core + extensions) on the boxe kind cluster (of the Lima VM $VM). Idempotent.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"  # VM: which VM's cluster (its KUBECONFIG)
CTX=kind-boxe
kubectl --context "$CTX" apply --server-side -f "$ROOT/deploy/agent-sandbox/sandbox-with-extensions.yaml" >/dev/null
kubectl --context "$CTX" -n agent-sandbox-system rollout status deploy --timeout=180s
