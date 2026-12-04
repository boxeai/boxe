#!/usr/bin/env bash
# Install cert-manager, which the boxe chart requires, on the boxe kind
# cluster (of the Lima VM $VM), from the pinned release manifest in
# deploy/cert-manager/. Idempotent: run by make cluster-up and by
# hack/helm-deploy.sh before every install.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"  # VM: which VM's cluster (its KUBECONFIG)
CTX="${CTX:-kind-boxe}"
kubectl --context "$CTX" apply --server-side --force-conflicts -f "$ROOT/deploy/cert-manager/cert-manager.yaml" >/dev/null
kubectl --context "$CTX" wait --for=condition=Established crd/certificates.cert-manager.io crd/issuers.cert-manager.io --timeout=60s >/dev/null
kubectl --context "$CTX" -n cert-manager rollout status deploy --timeout=180s
