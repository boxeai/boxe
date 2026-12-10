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
#     cluster another branch installed becomes this tree's release; the CRDs
#     are forced to this tree's version too;
#   - when the cluster's boxe-install ConfigMap has another trust domain
#     than this tree's settings, it deletes the ConfigMap (the chart and
#     admission refuse to change a trust domain) and the upgrade recreates
#     it. While boxe-install is missing the boxe-sandbox-pod policy refuses
#     every Sandbox pod; the upgrade follows at once.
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

# The chart's Certificates and Issuer need cert-manager running (its webhook
# validates them).
CTX="$CTX" "$ROOT/hack/cert-manager-up.sh"

# A branch may have installed the CRDs as a release of their own (boxe-crds):
# forget that release, keeping the CRDs.
kubectl --context "$CTX" -n "$NS" delete secret -l owner=helm,name=boxe-crds --ignore-not-found >/dev/null
# Remove the retired boxe-crd-revision policy before applying CRDs that no
# longer carry schema-revision, so upgrading an existing cluster succeeds.
kubectl --context "$CTX" delete validatingadmissionpolicybinding,validatingadmissionpolicy boxe-crd-revision --ignore-not-found >/dev/null

kubectl --context "$CTX" apply --server-side --force-conflicts --field-manager=helm -f "$CHART/crds/"
kubectl --context "$CTX" wait --for=condition=Established crd --all --timeout=60s >/dev/null

# The trust domain this tree renders, against the cluster's.
if have="$(kubectl --context "$CTX" -n "$NS" get configmap boxe-install -o jsonpath='{.data.trustDomain}' 2>/dev/null)"; then
  want="$("$HELM" template boxe "$CHART" --namespace "$NS" "${VALUES[@]}" "$@" --show-only templates/settings.yaml |
    kubectl --context "$CTX" create --dry-run=client -f - -l app.kubernetes.io/part-of=boxe -o jsonpath='{.data.trustDomain}')"
  if [ "$have" != "$want" ]; then
    echo "boxe-install has trust domain $have, this tree $want: replacing it"
    kubectl --context "$CTX" -n "$NS" delete configmap boxe-install --wait=true
  fi
fi

"$HELM" --kube-context "$CTX" upgrade --install boxe "$CHART" \
  --namespace "$NS" --create-namespace "${VALUES[@]}" \
  --server-side=true --force-conflicts --take-ownership "$@"
