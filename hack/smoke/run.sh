#!/usr/bin/env bash
# Full-path egress checks from inside the smoke Sandbox (hack/smoke/egress.yaml).
set -uo pipefail
x() { kubectl --context kind-boxe -n boxe-smoke exec smoke -- "$@"; }

echo "1. inspected, real host (gateway's MITM CA):"
x sh -c 'curl -sS -m 10 --cacert /etc/boxe/trust/boxe-mitm.pem https://example.com/ | grep -o "<title>[^<]*</title>"'
x sh -c 'curl -sS -m 10 --cacert /etc/boxe/trust/boxe-mitm.pem -v https://example.com/ -o /dev/null 2>&1 | grep -E "issuer:" | head -1'
echo "2. passthrough (origin's own certificate, public trust):"
x sh -c 'curl -sS -m 10 -o /dev/null -w "%{http_code}\n" https://www.example.org/; curl -sS -m 10 -v https://www.example.org/ -o /dev/null 2>&1 | grep -E "issuer:" | head -1'
echo "3. not in policy (expect failure):"
x curl -sS -m 10 -o /dev/null -w "%{http_code}\n" https://www.google.com/
echo "4. allowed name, attacker IP (expect the real example.com):"
x sh -c 'curl -sS -m 10 --cacert /etc/boxe/trust/boxe-mitm.pem --resolve example.com:443:203.0.113.10 https://example.com/ | grep -o "<title>[^<]*</title>"'
echo "5. raw IP (expect failure):"
x curl -sS -m 10 -k -o /dev/null -w "%{http_code}\n" https://1.1.1.1/
echo "6. Host header mismatch (expect 403):"
x curl -sS -m 10 --cacert /etc/boxe/trust/boxe-mitm.pem -o /dev/null -w "%{http_code}\n" -H "Host: www.google.com" https://example.com/
