#!/usr/bin/env bash
# Install Argo CD (the core install: application controller, repo server and
# Redis; no API server or UI) in namespace argocd of the boxe kind cluster
# (of the Lima VM $VM), from the pinned release in deploy/argocd/.
# Idempotent. Only the e2e suite TestGitOps uses it, which installs boxe
# through an Application; boxe itself does not need Argo CD.
#
#   hack/argocd-up.sh          install, and wait until every component runs
#   hack/argocd-up.sh --down   remove it. Refuses while an Application
#                              exists: deleting one with the resources
#                              finalizer deletes everything it deployed.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"  # VM: which VM's cluster (its KUBECONFIG)
CTX="${CTX:-kind-boxe}"
NS=argocd
MANIFEST="$ROOT/deploy/argocd/argocd.yaml"
k() { kubectl --context "$CTX" "$@"; }

if [ "${1:-}" = --down ]; then
  if k get crd applications.argoproj.io >/dev/null 2>&1; then
    left="$(k get applications.argoproj.io -A -o name)"
    if [ -n "$left" ]; then
      echo "Applications remain: $(echo $left). Delete them first." >&2
      exit 1
    fi
    k delete appprojects.argoproj.io -A --all --wait=true --timeout=60s >/dev/null
  fi
  k -n "$NS" delete -f "$MANIFEST" --ignore-not-found --wait=true --timeout=300s >/dev/null
  k delete namespace "$NS" --ignore-not-found --wait=true --timeout=300s >/dev/null
  echo "argo cd removed"
  exit 0
fi
[ $# -eq 0 ] || { echo "usage: $0 [--down]" >&2; exit 2; }

k create namespace "$NS" --dry-run=client -o yaml | k apply -f - >/dev/null
# Server-side: the Application CRD is too large for kubectl apply's
# last-applied annotation.
k -n "$NS" apply --server-side --force-conflicts -f "$MANIFEST" >/dev/null
k wait --for=condition=Established crd/applications.argoproj.io crd/appprojects.argoproj.io --timeout=60s >/dev/null
k -n "$NS" rollout status deploy --timeout=300s
k -n "$NS" rollout status statefulset/argocd-application-controller --timeout=300s
