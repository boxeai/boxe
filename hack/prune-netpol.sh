#!/usr/bin/env bash
# Delete NetworkPolicies in boxe-system that this tree's boxe chart does not
# define, so a branch's leftover policy (from a test run) cannot change what
# `make gate` tests. Called by `make gate` after applying the manifests.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"  # VM: which VM's cluster (its KUBECONFIG)
CTX="${CTX:-kind-boxe}"
NS=boxe-system
want="$(helm template boxe "$ROOT/deploy/charts/boxe" --namespace "$NS" -f "$ROOT/deploy/kind/boxe-values.yaml" |
  kubectl --context "$CTX" create --dry-run=client -f - -o jsonpath='{.kind} {.metadata.namespace}/{.metadata.name}{"\n"}' |
  awk '$1=="NetworkPolicy"{print $2}' | sort -u)"
# An empty set would delete every policy: the chart defines some.
[ -n "$want" ] || { echo "the boxe chart rendered no NetworkPolicy" >&2; exit 1; }
have="$(kubectl --context "$CTX" -n "$NS" get networkpolicy -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' | sort -u)"
for np in $(comm -13 <(echo "$want") <(echo "$have")); do
  [ -n "$np" ] || continue
  echo "deleting NetworkPolicy $np (not defined in the boxe chart)"
  kubectl --context "$CTX" -n "${np%%/*}" delete networkpolicy "${np#*/}"
done
