#!/usr/bin/env bash
# Delete NetworkPolicies in boxe-system that this tree's deploy/boxe does not
# define, so a branch's leftover policy (from a test run) cannot change what
# `make gate` tests. Called by `make gate` after applying the manifests.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"  # VM: which VM's cluster (its KUBECONFIG)
CTX="${CTX:-kind-boxe}"
NS=boxe-system
want="$(kubectl --context "$CTX" apply --dry-run=client -f "$ROOT/deploy/boxe/" -o jsonpath='{range .items[?(@.kind=="NetworkPolicy")]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' 2>/dev/null | sort -u)"
have="$(kubectl --context "$CTX" -n "$NS" get networkpolicy -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}' | sort -u)"
for np in $(comm -13 <(echo "$want") <(echo "$have")); do
  [ -n "$np" ] || continue
  echo "deleting NetworkPolicy $np (not defined in deploy/boxe)"
  kubectl --context "$CTX" -n "${np%%/*}" delete networkpolicy "${np#*/}"
done
