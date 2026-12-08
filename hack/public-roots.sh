#!/usr/bin/env bash
# Publish the public roots that Guests trust next to the boxe MITM root, as
# ClusterTrustBundle boxe.dev:public-roots:mozilla (signer boxe.dev/public-roots).
#
# Source: Mozilla's NSS root set as extracted by the curl project
# (https://curl.se/docs/caextract.html), pinned by date and SHA-256 below.
# Update: set CACERT_DATE and CACERT_SHA256 to a newer extract, run this script
# again (idempotent, server-side apply). Kubelets refresh projected
# clusterTrustBundle volumes in place; Sandboxes read the bundle when they
# start, so running Sandboxes keep the set they started with.
#
#   hack/public-roots.sh            # apply to kind-boxe
#   BOXE_CONTEXT=<context> hack/public-roots.sh   # apply to another cluster
#   hack/public-roots.sh --print    # print the manifest only
set -euo pipefail
CACERT_DATE=2026-11-05
CACERT_SHA256=427c064216761a1e72a8b30f0d954d08cb6e4435a82091fb865afd20c8497285
CTX=${BOXE_CONTEXT:-kind-boxe}
# The kind test VM's cluster unless BOXE_CONTEXT names another: only then
# does it need hack/env.sh (VM, KUBECONFIG), which needs Lima.
if [ "${1:-}" != --print ] && [ -z "${BOXE_CONTEXT:-}" ]; then eval "$("$(dirname "$0")/env.sh")"; fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/cacert.pem" "https://curl.se/ca/cacert-${CACERT_DATE}.pem"
echo "${CACERT_SHA256}  $tmp/cacert.pem" | shasum -a 256 -c - >/dev/null || {
  echo "public-roots: checksum mismatch for cacert-${CACERT_DATE}.pem" >&2; exit 1; }

# A ClusterTrustBundle holds PEM certificate blocks only: drop the comments.
{
  cat <<EOF
apiVersion: certificates.k8s.io/v1
kind: ClusterTrustBundle
metadata:
  name: boxe.dev:public-roots:mozilla
  labels:
    app.kubernetes.io/part-of: boxe
    boxe.dev/trust-bundle: public-roots
  annotations:
    boxe.dev/source: https://curl.se/ca/cacert-${CACERT_DATE}.pem
    boxe.dev/source-sha256: ${CACERT_SHA256}
spec:
  signerName: boxe.dev/public-roots
  trustBundle: |
EOF
  awk '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/ { print "    " $0 }' "$tmp/cacert.pem"
} >"$tmp/ctb.yaml"

if [ "${1:-}" = --print ]; then cat "$tmp/ctb.yaml"; exit 0; fi
kubectl --context "$CTX" apply --server-side --field-manager boxe-public-roots -f "$tmp/ctb.yaml"
