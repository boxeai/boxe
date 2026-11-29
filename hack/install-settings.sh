#!/usr/bin/env bash
# Apply boxe-system/boxe-install (deploy/boxe/namespace.yaml), which is
# immutable (P5.6): if the cluster's copy differs from this tree's, replace
# it. The kubelet caches an immutable ConfigMap for as long as any pod on
# the node references it and never re-reads it, and a controller recreates a
# deleted pod before the old one is gone, so deleting or rolling the pods is
# not enough: a new pod beside an old one still gets the old copy. So the
# workloads that read it (every Deployment and DaemonSet in boxe-system) are
# deleted first and their pods waited for; the caller then applies
# deploy/boxe/, which recreates them. Called by `make deploy` and
# `make gate` before that apply.
#
# Also removes RBAC this tree no longer defines and that would otherwise
# outlive a branch switch: since P5.9 boxe-credprovider-aws has no
# ClusterRole (static AWS keys are boxe-credprovider-k8s's, D93).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CTX="${CTX:-kind-boxe}"
NS=boxe-system
k() { kubectl --context "$CTX" "$@"; }
if ! out=$(k apply -f "$ROOT/deploy/boxe/namespace.yaml" 2>&1); then
  if ! grep -q -i immutable <<<"$out"; then
    echo "$out" >&2
    exit 1
  fi
  echo "$NS/boxe-install differs and is immutable: replacing it"
  k -n "$NS" delete deployment,daemonset --all --wait=true --timeout=300s
  for _ in $(seq 1 100); do
    left=$(k -n "$NS" get pods --no-headers -o custom-columns=N:.metadata.name,O:.metadata.ownerReferences[0].kind 2>/dev/null | grep -v -e ' Job$' -e ' <none>$' || true)
    [ -z "$left" ] && break
    sleep 3
  done
  [ -z "${left:-}" ] || { echo "pods still running in $NS:"; echo "$left"; exit 1; }
  k -n "$NS" delete configmap boxe-install --wait=true
  k apply -f "$ROOT/deploy/boxe/namespace.yaml"
else
  echo "$out"
fi
k delete clusterrolebinding,clusterrole boxe-credprovider-aws --ignore-not-found
