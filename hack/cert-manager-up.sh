#!/usr/bin/env bash
# Install cert-manager, which the boxe chart requires, on the boxe kind
# cluster (of the Lima VM $VM), from the pinned upstream release manifest.
# The manifest is downloaded once into bin/cache/ and checked against
# CERT_MANAGER_SHA256 before every apply; a download or checksum failure
# stops the install. Idempotent: run by make cluster-up and by
# hack/helm-deploy.sh before every install.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CERT_MANAGER_VERSION="v1.20.2"
CERT_MANAGER_SHA256="1ce11cae912adecc69e6bb623435fafc9ed21505f9efff98bd71d7b80f01db1f"
URL="https://github.com/cert-manager/cert-manager/releases/download/${CERT_MANAGER_VERSION}/cert-manager.yaml"
CACHE="$ROOT/bin/cache/cert-manager-${CERT_MANAGER_VERSION}.yaml"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    echo "cert-manager-up: neither sha256sum nor shasum found" >&2
    return 1
  fi
}

# A cached manifest that fails the check is downloaded again.
if [[ ! -f "$CACHE" || "$(sha256 "$CACHE")" != "$CERT_MANAGER_SHA256" ]]; then
  mkdir -p "$(dirname "$CACHE")"
  tmp="$(mktemp "$CACHE.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  if ! curl -fsSL --retry 3 -o "$tmp" "$URL"; then
    echo "cert-manager-up: download of $URL failed" >&2
    exit 1
  fi
  got="$(sha256 "$tmp")"
  if [[ "$got" != "$CERT_MANAGER_SHA256" ]]; then
    echo "cert-manager-up: $URL has sha256 $got, want $CERT_MANAGER_SHA256" >&2
    exit 1
  fi
  mv -f "$tmp" "$CACHE"
fi

eval "$("$ROOT/hack/env.sh")"  # VM: which VM's cluster (its KUBECONFIG)
CTX="${CTX:-kind-boxe}"
kubectl --context "$CTX" apply --server-side --force-conflicts -f "$CACHE" >/dev/null
kubectl --context "$CTX" wait --for=condition=Established crd/certificates.cert-manager.io crd/issuers.cert-manager.io --timeout=60s >/dev/null
kubectl --context "$CTX" -n cert-manager rollout status deploy --timeout=180s
