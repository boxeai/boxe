#!/usr/bin/env bash
# Slice 2 Gate 1: Live two-node Firecracker Sandbox + boxe-egress channel-auth
# + real cross-node impersonation refusal (HTTP 403 node_mismatch) on boxe-fc-dev.
set -euo pipefail

export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/boxe-fc-dev.config}"
CTX="${CTX:-boxe-fc-dev}"
NS="fc-gate2"

cleanup() {
  kubectl --context "$CTX" delete ns "$NS" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  kubectl --context "$CTX" delete sandboxclass fc-gate2-fc1 fc-gate2-fc2 --ignore-not-found >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> 1. Creating namespace, SandboxClasses (fc1 & fc2), and EgressPolicy"
kubectl --context "$CTX" apply -f - <<'EOF'
apiVersion: v1
kind: Namespace
metadata:
  name: fc-gate2
---
apiVersion: boxe.ai/v1alpha1
kind: SandboxClass
metadata:
  name: fc-gate2-fc1
spec:
  image:
    default: docker.io/library/alpine:3.21
    allowed: ["*"]
  resources:
    default: {cpu: "1", memory: 512Mi}
  labels:
    boxe.ai/profile: gate2
  placement:
    nodeSelector:
      kubernetes.io/hostname: boxe-fc-1
---
apiVersion: boxe.ai/v1alpha1
kind: SandboxClass
metadata:
  name: fc-gate2-fc2
spec:
  image:
    default: docker.io/library/alpine:3.21
    allowed: ["*"]
  resources:
    default: {cpu: "1", memory: 512Mi}
  labels:
    boxe.ai/profile: gate2
  placement:
    nodeSelector:
      kubernetes.io/hostname: boxe-fc-2
---
apiVersion: boxe.ai/v1alpha1
kind: EgressPolicy
metadata:
  name: allow-example
  namespace: fc-gate2
spec:
  sandboxSelector:
    matchLabels:
      boxe.ai/profile: gate2
  rules:
  - http:
      hosts: [example.com]
      routes:
      - methods: [GET, HEAD]
        paths: [/]
EOF

echo "==> 2. Creating Sandbox sbx-fc1 (on boxe-fc-1) and sbx-fc2 (on boxe-fc-2)"
kubectl --context "$CTX" apply -f - <<'EOF'
apiVersion: boxe.ai/v1alpha1
kind: Sandbox
metadata:
  name: sbx-fc1
  namespace: fc-gate2
spec:
  className: fc-gate2-fc1
  command: ["/bin/sh", "-c", "echo sandbox-fc1-booted; sleep 300"]
---
apiVersion: boxe.ai/v1alpha1
kind: Sandbox
metadata:
  name: sbx-fc2
  namespace: fc-gate2
spec:
  className: fc-gate2-fc2
  command: ["/bin/sh", "-c", "echo sandbox-fc2-booted; sleep 300"]
EOF

echo "==> 3. Waiting for both Firecracker Anchor Pods to reach Ready"
kubectl --context "$CTX" -n "$NS" wait --for=condition=Ready pod/sbx-fc1 pod/sbx-fc2 --timeout=120s
kubectl --context "$CTX" -n "$NS" get pods -o wide

echo "==> 4. Verifying Guest egress (positive allow + negative deny + zero secrets)"
ALLOW_OUT="$(kubectl --context "$CTX" -n "$NS" exec sbx-fc1 -- /app guest-exec --sock /var/run/boxe-runner/guest.sock -- sh -c 'wget -qO- -T 10 http://example.com | head -n 5')"
echo "$ALLOW_OUT" | grep -qi "Example Domain" || { echo "FAIL: allowed http://example.com did not return Example Domain: $ALLOW_OUT"; exit 1; }
echo "  [PASS] Guest -> boxe-egress -> http://example.com (200 OK)"

if kubectl --context "$CTX" -n "$NS" exec sbx-fc1 -- /app guest-exec --sock /var/run/boxe-runner/guest.sock -- sh -c 'wget -qO- -T 5 http://neverssl.com' >/dev/null 2>&1; then
  echo "FAIL: denied http://neverssl.com succeeded"
  exit 1
fi
echo "  [PASS] Guest -> http://neverssl.com denied by boxe-egress"

SECRETS_CHECK="$(kubectl --context "$CTX" -n "$NS" exec sbx-fc1 -- /app guest-exec --sock /var/run/boxe-runner/guest.sock -- sh -c 'test ! -e /var/run/secrets && echo NO_SECRETS')"
echo "$SECRETS_CHECK" | grep -q "NO_SECRETS" || { echo "FAIL: unexpected /var/run/secrets in Guest"; exit 1; }
echo "  [PASS] Zero Kubernetes ServiceAccount tokens inside Firecracker Guest"

echo "==> 5. Proving REAL TWO-NODE cross-node impersonation refusal (boxe-fc-1 runner claiming sbx-fc2 on boxe-fc-2 -> 403 node_mismatch)"
RUNNER_FC1="$(kubectl --context "$CTX" -n boxe-system get pods -l app.kubernetes.io/name=boxe-runner --field-selector spec.nodeName=boxe-fc-1 -o jsonpath='{.items[0].metadata.name}')"
RUNNER_FC2="$(kubectl --context "$CTX" -n boxe-system get pods -l app.kubernetes.io/name=boxe-runner --field-selector spec.nodeName=boxe-fc-2 -o jsonpath='{.items[0].metadata.name}')"
SBX2_UID="$(kubectl --context "$CTX" -n "$NS" get sandbox sbx-fc2 -o jsonpath='{.metadata.uid}')"
POD2_UID="$(kubectl --context "$CTX" -n "$NS" get pod sbx-fc2 -o jsonpath='{.metadata.uid}')"

TMPDIR="$(mktemp -d)"
trap 'kill "${PF_PID:-0}" 2>/dev/null || true; rm -rf "$TMPDIR"; cleanup' EXIT

kubectl --context "$CTX" -n boxe-system get secret boxe-runner-id -o jsonpath='{.data.tls\.crt}' | base64 -d > "$TMPDIR/tls.crt"
kubectl --context "$CTX" -n boxe-system get secret boxe-runner-id -o jsonpath='{.data.tls\.key}' | base64 -d > "$TMPDIR/tls.key"
kubectl --context "$CTX" -n boxe-system get secret boxe-runner-id -o jsonpath='{.data.ca\.crt}' | base64 -d > "$TMPDIR/ca.crt"

TOK_FC1="$(kubectl --context "$CTX" -n boxe-system create token boxe-runner --audience=boxe-egress --bound-object-kind=Pod --bound-object-name="$RUNNER_FC1")"
TOK_FC2="$(kubectl --context "$CTX" -n boxe-system create token boxe-runner --audience=boxe-egress --bound-object-kind=Pod --bound-object-name="$RUNNER_FC2")"

kubectl --context "$CTX" -n boxe-system port-forward svc/boxe-egress 18443:8443 >/dev/null 2>&1 &
PF_PID=$!
sleep 2

# Build a minimal valid DNS query for example.com (A record).
python3 -c '
import sys, struct
q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
sys.stdout.buffer.write(q)
' > "$TMPDIR/dns.bin"

# 5a. Cross-node: boxe-fc-1 runner token claiming sbx-fc2 (on boxe-fc-2) MUST return 403 node_mismatch.
CROSS_HDR="$TMPDIR/cross.hdr"
CROSS_CODE="$(curl -sk --http2 --cert "$TMPDIR/tls.crt" --key "$TMPDIR/tls.key" \
  -D "$CROSS_HDR" -o /dev/null -w '%{http_code}' \
  -X POST "https://127.0.0.1:18443/dns-query" \
  -H "Content-Type: application/dns-message" \
  -H "Authorization: Bearer $TOK_FC1" \
  -H "X-Boxe-Runner-Namespace: $NS" \
  -H "X-Boxe-Runner-Sandbox: sbx-fc2" \
  -H "X-Boxe-Runner-Sandbox-UID: $SBX2_UID" \
  -H "X-Boxe-Runner-Pod-UID: $POD2_UID" \
  -H "X-Boxe-Runner-Instance-UID: cross-probe" \
  --data-binary "@$TMPDIR/dns.bin")"
echo "  Cross-node status=$CROSS_CODE"
grep -i "boxe-deny-reason" "$CROSS_HDR" || true
[ "$CROSS_CODE" = "403" ] || { echo "FAIL: expected 403 for cross-node impersonation, got $CROSS_CODE"; exit 1; }
grep -qi "boxe-deny-reason: node_mismatch" "$CROSS_HDR" || { echo "FAIL: expected boxe-deny-reason: node_mismatch"; cat "$CROSS_HDR"; exit 1; }
echo "  [PASS] Cross-node impersonation (boxe-fc-1 -> sbx-fc2 on boxe-fc-2) refused with 403 node_mismatch"

# 5b. Same-node: boxe-fc-2 runner token claiming sbx-fc2 (on boxe-fc-2) MUST return 200.
SAME_CODE="$(curl -sk --http2 --cert "$TMPDIR/tls.crt" --key "$TMPDIR/tls.key" \
  -o /dev/null -w '%{http_code}' \
  -X POST "https://127.0.0.1:18443/dns-query" \
  -H "Content-Type: application/dns-message" \
  -H "Authorization: Bearer $TOK_FC2" \
  -H "X-Boxe-Runner-Namespace: $NS" \
  -H "X-Boxe-Runner-Sandbox: sbx-fc2" \
  -H "X-Boxe-Runner-Sandbox-UID: $SBX2_UID" \
  -H "X-Boxe-Runner-Pod-UID: $POD2_UID" \
  -H "X-Boxe-Runner-Instance-UID: same-probe" \
  --data-binary "@$TMPDIR/dns.bin")"
echo "  Same-node status=$SAME_CODE"
[ "$SAME_CODE" = "200" ] || { echo "FAIL: expected 200 for same-node runner, got $SAME_CODE"; exit 1; }
echo "  [PASS] Same-node runner (boxe-fc-2 -> sbx-fc2 on boxe-fc-2) accepted with 200 OK"

echo "==> SLICE 2 GATE 1: PASS"
