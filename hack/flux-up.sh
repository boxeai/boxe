#!/usr/bin/env bash
# Install Flux's source-controller and helm-controller on the boxe kind
# cluster (of the Lima VM $VM), from the pinned release in deploy/flux/.
# Idempotent. Only the e2e suite TestGitOps uses it, which installs boxe
# through a HelmRelease; boxe itself does not need Flux.
#
#   hack/flux-up.sh          install, and wait until both controllers run
#   hack/flux-up.sh --down   remove it. Refuses while a HelmRelease exists:
#                            deleting one uninstalls its Helm release unless
#                            it is suspended first.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"  # VM: which VM's cluster (its KUBECONFIG)
CTX="${CTX:-kind-boxe}"
MANIFEST="$ROOT/deploy/flux/flux.yaml"
k() { kubectl --context "$CTX" "$@"; }

if [ "${1:-}" = --down ]; then
  if k get crd helmreleases.helm.toolkit.fluxcd.io >/dev/null 2>&1; then
    left="$(k get helmreleases.helm.toolkit.fluxcd.io -A -o name)"
    if [ -n "$left" ]; then
      echo "HelmReleases remain: $(echo $left). Suspend and delete them first." >&2
      exit 1
    fi
    # The sources, while source-controller still runs to finalize them.
    for r in helmcharts helmrepositories ocirepositories gitrepositories buckets; do
      k delete "$r.source.toolkit.fluxcd.io" -A --all --wait=true --timeout=120s >/dev/null
    done
  fi
  k delete -f "$MANIFEST" --ignore-not-found --wait=true --timeout=300s >/dev/null
  echo "flux removed"
  exit 0
fi
[ $# -eq 0 ] || { echo "usage: $0 [--down]" >&2; exit 2; }

k apply --server-side --force-conflicts -f "$MANIFEST" >/dev/null
k wait --for=condition=Established crd/helmreleases.helm.toolkit.fluxcd.io crd/helmrepositories.source.toolkit.fluxcd.io crd/helmcharts.source.toolkit.fluxcd.io --timeout=60s >/dev/null
k -n flux-system rollout status deploy --timeout=300s
