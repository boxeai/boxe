#!/usr/bin/env bash
# Delete the e2e suites' namespaces a finished or killed run left behind,
# with everything in them. Their Kata guests hold the VM's huge-page pool,
# which the scheduler does not see, so a later run's Sandboxes cannot start.
# make gate runs it first: the gate holds the cluster lock, so no other run
# is using them. BOXE_E2E_KEEP=1 namespaces go too. It also drops the
# nftables table TestFailureModes adds to block the API, should a killed run
# have left it on a node.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"
CTX="${CTX:-kind-boxe}"
for n in $(kind get nodes --name boxe); do
  docker exec "$n" sh -c 'nft delete table ip fm_e2e 2>/dev/null; true'
done
# TestProviderPinning's second service account, which may read Secrets
# cluster-wide: a killed run leaves it, and then more than the provider can
# read Team Secrets.
kubectl --context "$CTX" delete clusterrolebinding boxe-e2e-pin-provider --ignore-not-found >/dev/null
kubectl --context "$CTX" -n boxe-system delete serviceaccount boxe-e2e-pin-provider --ignore-not-found >/dev/null
# TestGitOps hands boxe to Argo CD through Application argocd/boxe-e2e-gitops.
# It has no resources finalizer, so deleting it leaves boxe installed.
kubectl --context "$CTX" -n argocd delete applications.argoproj.io boxe-e2e-gitops --ignore-not-found >/dev/null 2>&1 || true
left="$(kubectl --context "$CTX" get namespaces -o name | sed -n 's|^namespace/\(boxe-e2e-.*\)$|\1|p')"
[ -n "$left" ] || exit 0
# A HelmRelease TestGitOps left (in boxe-e2e-gitops) would uninstall boxe
# when its namespace goes: suspend it and drop the Flux finalizers, so the
# deletion leaves boxe installed and does not wait for a controller. An
# object deleted meanwhile needs neither. A HelmRelease that is still there
# but could not be suspended stops the clean before any namespace goes.
for ns in $left; do
  for r in helmreleases.helm.toolkit.fluxcd.io helmcharts.source.toolkit.fluxcd.io helmrepositories.source.toolkit.fluxcd.io; do
    for o in $(kubectl --context "$CTX" -n "$ns" get "$r" -o name 2>/dev/null); do
      patch='{"metadata":{"finalizers":null}}'
      case "$r" in helmreleases.*) patch='{"metadata":{"finalizers":null},"spec":{"suspend":true}}' ;; esac
      kubectl --context "$CTX" -n "$ns" patch "$o" --type=merge -p "$patch" >/dev/null && continue
      case "$r" in helmreleases.*) ;; *) continue ;; esac
      still="$(kubectl --context "$CTX" -n "$ns" get "$o" --ignore-not-found -o name 2>&1)" || still="unknown: $still"
      if [ -n "$still" ]; then
        echo "could not suspend $ns/$o ($still): not deleting the e2e namespaces, which would uninstall boxe" >&2
        exit 1
      fi
    done
  done
done
echo "deleting e2e namespaces a previous run left: $(echo $left)"
# shellcheck disable=SC2086
kubectl --context "$CTX" delete namespace $left --wait=true --timeout=300s
