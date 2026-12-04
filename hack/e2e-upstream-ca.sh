#!/usr/bin/env bash
# The e2e upstream CA: one CA every e2e origin's certificate is signed with
# (test/e2e/upstreamca_test.go), which boxe-egress trusts for upstream TLS
# through ConfigMap boxe-system/boxe-egress-upstream-ca.
#
# boxe-egress reads that ConfigMap only when its pod starts, so a suite that
# installed a CA of its own had to restart the gateway twice, and could not
# share the cluster. The CA's key is kept in Secret
# boxe-system/boxe-e2e-upstream-ca, made once and reused, so the ConfigMap
# does not change between runs. It is a test cluster's object: it trusts
# nothing outside the e2e origins.
#
# make deploy and make gate run this before they restart the components.
set -euo pipefail
CTX="${CTX:-kind-boxe}"
NS=boxe-system
SECRET=boxe-e2e-upstream-ca
k() { kubectl --context "$CTX" -n "$NS" "$@"; }

if ! k get secret "$SECRET" >/dev/null 2>&1; then
  d="$(mktemp -d)"
  trap 'rm -rf "$d"' EXIT
  # RSA: Floci's TLS stack reads only RSA keys, and its leaf is signed here.
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$d/tls.key" -out "$d/tls.crt" -days 3650 \
    -subj "/O=boxe e2e/CN=boxe e2e upstream CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  k create secret tls "$SECRET" --cert="$d/tls.crt" --key="$d/tls.key" >/dev/null
  echo "created the e2e upstream CA (secret $NS/$SECRET)"
fi
crt="$(k get secret "$SECRET" -o jsonpath='{.data.tls\.crt}' | base64 -d)"
k create configmap boxe-egress-upstream-ca --from-literal=ca.pem="$crt" --dry-run=client -o yaml |
  kubectl --context "$CTX" apply --server-side --force-conflicts --field-manager=boxe-e2e -f - >/dev/null
