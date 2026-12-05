#!/usr/bin/env bash
# Install this tree's chart on the VM's kind cluster, as make deploy and
# make gate do: cert-manager first (hack/cert-manager-up.sh), then Helm
# release boxe in boxe-system, from deploy/charts/boxe with
# deploy/kind/boxe-values.yaml, whose fail-closed timings are shortened for
# the tests. BOXE_TIMING=production adds deploy/kind/timing-production.yaml,
# which puts back the production defaults (make gate GATE_TIMING=production).
#
# Helm installs a chart's crds/ on the first install only and never upgrades
# them; Flux (crds: CreateReplace) and Argo CD do. So, as they would, this
# applies the chart's CRDs first, server-side, on every run.
#
# It owns the test cluster, so it does what an install elsewhere must not:
#   - server-side apply with --force-conflicts and --take-ownership, so a
#     cluster another branch installed (or kubectl applied) becomes this
#     tree's release; the CRDs are forced to this tree's version too; fields
#     an earlier `kubectl apply` set are handed to Helm's field manager
#     first (hack/csa-upgrade), so the upgrade removes those the chart no
#     longer has;
#   - when the cluster's boxe-install ConfigMap differs from this tree's
#     settings, it deletes the ConfigMap (the chart refuses to change an
#     immutable one) and the upgrade recreates it. A kubelet keeps its cached
#     copy of an immutable ConfigMap while a pod on its node uses it, so the
#     kind nodes' kubelets are then restarted, which leaves running pods
#     alone.
# While boxe-install is missing the boxe-sandbox-pod policy refuses every
# Sandbox pod; the upgrade follows at once.
#
# Extra arguments go to helm upgrade (--set ...).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"  # VM, KUBECONFIG, DOCKER_HOST
CTX="${CTX:-kind-boxe}"
HELM="${HELM:-helm}"
NS=boxe-system
CHART="$ROOT/deploy/charts/boxe"
VALUES=(-f "$ROOT/deploy/kind/boxe-values.yaml")
case "${BOXE_TIMING:-test}" in
  test) ;;
  production) VALUES+=(-f "$ROOT/deploy/kind/timing-production.yaml") ;;
  *) echo "BOXE_TIMING must be test or production, not ${BOXE_TIMING}" >&2; exit 2 ;;
esac

"$HELM" version --short | grep -q '^v4\.' || { echo "helm 4 is required: $("$HELM" version --short)" >&2; exit 1; }

# A HelmRelease a killed TestGitOps run left in its namespace (boxe-e2e-*)
# still manages release boxe: helm-controller would put its chart back over
# this install at its next reconcile. Suspend it; hack/e2e-clean.sh deletes
# it with its namespace. One that cannot be suspended stops the deploy.
if kubectl --context "$CTX" get crd helmreleases.helm.toolkit.fluxcd.io >/dev/null 2>&1; then
  hrs="$(kubectl --context "$CTX" get helmreleases.helm.toolkit.fluxcd.io -A \
    -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}={.spec.suspend}{"\n"}{end}')"
  for hr in $hrs; do
    case "$hr" in *=true) continue ;; boxe-e2e-*) hr="${hr%=*}" ;; *) continue ;; esac
    echo "suspending HelmRelease $hr, which a previous e2e run left"
    kubectl --context "$CTX" -n "${hr%%/*}" patch helmreleases.helm.toolkit.fluxcd.io "${hr#*/}" \
      --type=merge -p '{"spec":{"suspend":true}}' >/dev/null
  done
fi

# The chart's Certificates and Issuer need cert-manager running (its webhook
# validates them).
CTX="$CTX" "$ROOT/hack/cert-manager-up.sh"

# A branch may have installed the CRDs as a release of their own (boxe-crds):
# forget that release, keeping the CRDs.
kubectl --context "$CTX" -n "$NS" delete secret -l owner=helm,name=boxe-crds --ignore-not-found >/dev/null

kubectl --context "$CTX" apply --server-side --force-conflicts --field-manager=helm -f "$CHART/crds/"
kubectl --context "$CTX" wait --for=condition=Established crd --all --timeout=60s >/dev/null

# The settings this tree renders, against the cluster's: both data maps as
# JSON, keys sorted.
replaced=0
if have="$(kubectl --context "$CTX" -n "$NS" get configmap boxe-install -o jsonpath='{.data}' 2>/dev/null)"; then
  want="$("$HELM" template boxe "$CHART" --namespace "$NS" "${VALUES[@]}" "$@" --show-only templates/settings.yaml |
    kubectl create --dry-run=client -f - -l app.kubernetes.io/part-of=boxe -o jsonpath='{.data}')"
  if [ "$have" != "$want" ]; then
    echo "boxe-install differs from this tree's settings: replacing it"
    kubectl --context "$CTX" -n "$NS" delete configmap boxe-install --wait=true
    replaced=1
  fi
fi

# Fields an earlier `kubectl apply` set belong to its client-side manager,
# and server-side apply never removes another manager's fields: hand them to
# Helm's manager first, so a field the chart has dropped is removed.
"$HELM" template boxe "$CHART" --namespace "$NS" "${VALUES[@]}" "$@" |
  (cd "$ROOT" && go run ./hack/csa-upgrade --context "$CTX" --manager helm)

"$HELM" --kube-context "$CTX" upgrade --install boxe "$CHART" \
  --namespace "$NS" --create-namespace "${VALUES[@]}" \
  --server-side=true --force-conflicts --take-ownership "$@"

if [ "$replaced" = 1 ]; then
  for n in $(kind get nodes --name boxe); do docker exec "$n" systemctl restart kubelet; done
  kubectl --context "$CTX" wait --for=condition=Ready node --all --timeout=180s
fi
