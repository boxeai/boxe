#!/usr/bin/env bash
# Apply boxe-system/boxe-install (deploy/boxe/namespace.yaml) when it is
# immutable (P5.6): if the cluster's copy differs from this tree's, delete
# and recreate it. The components read it at start, so `make gate` restarts
# them after, and deletes every boxe-system pod first (the kubelet's cache,
# below). Also removes RBAC this tree no longer defines that
# would otherwise outlive a branch switch: since P5.9 boxe-credprovider-aws
# has no ClusterRole (static AWS keys are boxe-credprovider-k8s's, D93).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CTX="${CTX:-kind-boxe}"
if ! out=$(kubectl --context "$CTX" apply -f "$ROOT/deploy/boxe/namespace.yaml" 2>&1); then
  if grep -q -i immutable <<<"$out"; then
    echo "boxe-system/boxe-install differs and is immutable: recreating it"
    kubectl --context "$CTX" -n boxe-system delete configmap boxe-install --wait=true
    kubectl --context "$CTX" apply -f "$ROOT/deploy/boxe/namespace.yaml"
    # The kubelet caches an immutable ConfigMap for as long as any pod on
    # the node references it, and never re-reads it: while an old pod
    # lives, new pods get the old copy (a new key is "not found"). So every
    # pod that reads it goes now, and its controller recreates it.
    echo "deleting the boxe-system pods that read the old copy"
    kubectl --context "$CTX" -n boxe-system delete pods --all --wait=true --timeout=180s
  else
    echo "$out" >&2
    exit 1
  fi
else
  echo "$out"
fi
kubectl --context "$CTX" delete clusterrolebinding,clusterrole boxe-credprovider-aws --ignore-not-found
