#!/usr/bin/env bash
# Install agent-sandbox (core + extensions) on the boxe kind cluster. Idempotent.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CTX=kind-boxe
kubectl --context "$CTX" apply --server-side -f "$ROOT/deploy/agent-sandbox/sandbox-with-extensions.yaml" >/dev/null
kubectl --context "$CTX" -n agent-sandbox-system rollout status deploy --timeout=180s
