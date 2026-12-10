#!/usr/bin/env bash
# Slice 3 + Slice 4 E2E on boxe-fc-dev:
#   - Live SandboxSnapshot creation (Full memory + XFS-reflinked disks)
#   - 3-way concurrent fromSnapshot fork with state preservation, clone
#     uniqueness (boot_id, machine-id, hostname, urandom), and live egress
#   - ClassChanged refusal when SandboxClass generation advances
#   - In-place spec.paused=true -> Paused -> spec.paused=false -> Ready
#   - Controller-owned boxe.ai/runner-snapshot finalizer + on-node GC
set -euo pipefail

export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/boxe-fc-dev.config}"
CTX="${CTX:-boxe-fc-dev}"
NS="fc-slice34"

cleanup() {
  kubectl --context "$CTX" delete ns "$NS" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  kubectl --context "$CTX" delete sandboxclass fc-slice34 --ignore-not-found >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> 1. Creating namespace, SandboxClass, and EgressPolicy"
kubectl --context "$CTX" apply -f - <<'EOF'
apiVersion: v1
kind: Namespace
metadata:
  name: fc-slice34
---
apiVersion: boxe.ai/v1alpha1
kind: SandboxClass
metadata:
  name: fc-slice34
spec:
  image:
    default: docker.io/library/alpine:3.21
    allowed: ["*"]
  resources:
    default: {cpu: 500m, memory: 512Mi}
  labels:
    boxe.ai/profile: slice34
  placement:
    nodeSelector:
      kubernetes.io/hostname: boxe-fc-1
---
apiVersion: boxe.ai/v1alpha1
kind: EgressPolicy
metadata:
  name: allow-example
  namespace: fc-slice34
spec:
  sandboxSelector:
    matchLabels:
      boxe.ai/profile: slice34
  rules:
  - http:
      hosts: [example.com]
      routes:
      - methods: [GET, HEAD]
        paths: [/]
EOF

echo "==> 2. Booting seed-box and writing live state"
kubectl --context "$CTX" apply -f - <<'EOF'
apiVersion: boxe.ai/v1alpha1
kind: Sandbox
metadata:
  name: seed-box
  namespace: fc-slice34
spec:
  className: fc-slice34
  command: ["/bin/sh", "-c", "echo SEED_STATE_42 > /tmp/seed-marker; sleep 600"]
EOF

kubectl --context "$CTX" -n "$NS" wait --for=condition=Ready pod/seed-box --timeout=120s
MARKER="$(kubectl --context "$CTX" -n "$NS" exec seed-box -- /app guest-exec --sock /var/run/boxe-runner/guest.sock -- cat /tmp/seed-marker)"
[ "$MARKER" = "SEED_STATE_42" ] || { echo "FAIL: seed marker=$MARKER"; exit 1; }
echo "  [PASS] seed-box Ready with /tmp/seed-marker=SEED_STATE_42"

echo "==> 3. Creating SandboxSnapshot snap-1"
kubectl --context "$CTX" apply -f - <<'EOF'
apiVersion: boxe.ai/v1alpha1
kind: SandboxSnapshot
metadata:
  name: snap-1
  namespace: fc-slice34
spec:
  sourceSandbox: seed-box
EOF

for _ in $(seq 1 60); do
  PHASE="$(kubectl --context "$CTX" -n "$NS" get sandboxsnapshot snap-1 -o jsonpath='{.status.phase}' 2>/dev/null || true)"
  if [ "$PHASE" = "Ready" ]; then
    break
  fi
  if [ "$PHASE" = "Failed" ]; then
    kubectl --context "$CTX" -n "$NS" get sandboxsnapshot snap-1 -o yaml
    exit 1
  fi
  sleep 1
done
[ "$PHASE" = "Ready" ] || { echo "FAIL: snap-1 did not reach Ready (phase=$PHASE)"; kubectl --context "$CTX" -n "$NS" get sandboxsnapshot snap-1 -o yaml; exit 1; }
SNAP_UID="$(kubectl --context "$CTX" -n "$NS" get sandboxsnapshot snap-1 -o jsonpath='{.metadata.uid}')"
echo "  [PASS] snap-1 Ready (uid=$SNAP_UID, node=$(kubectl --context "$CTX" -n "$NS" get sandboxsnapshot snap-1 -o jsonpath='{.status.node}'))"

# Verify seed-box survived snapshotting and still has egress.
kubectl --context "$CTX" -n "$NS" exec seed-box -- /app guest-exec --sock /var/run/boxe-runner/guest.sock -- sh -c 'wget -qO- -T 10 http://example.com | grep -qi "Example Domain"'
echo "  [PASS] seed-box resumed cleanly after snapshot with live egress"

echo "==> 4. Forking 3 concurrent Sandboxes from snap-1"
kubectl --context "$CTX" apply -f - <<'EOF'
apiVersion: boxe.ai/v1alpha1
kind: Sandbox
metadata: {name: fork-1, namespace: fc-slice34}
spec: {className: fc-slice34, fromSnapshot: snap-1}
---
apiVersion: boxe.ai/v1alpha1
kind: Sandbox
metadata: {name: fork-2, namespace: fc-slice34}
spec: {className: fc-slice34, fromSnapshot: snap-1}
---
apiVersion: boxe.ai/v1alpha1
kind: Sandbox
metadata: {name: fork-3, namespace: fc-slice34}
spec: {className: fc-slice34, fromSnapshot: snap-1}
EOF

kubectl --context "$CTX" -n "$NS" wait --for=condition=Ready pod/fork-1 pod/fork-2 pod/fork-3 --timeout=120s
echo "  [PASS] fork-1, fork-2, fork-3 all Ready"

BOOT_IDS=""
MACH_IDS=""
URANDS=""
for f in fork-1 fork-2 fork-3; do
  M="$(kubectl --context "$CTX" -n "$NS" exec "$f" -- /app guest-exec --sock /var/run/boxe-runner/guest.sock -- cat /tmp/seed-marker)"
  [ "$M" = "SEED_STATE_42" ] || { echo "FAIL: $f marker=$M"; exit 1; }
  BID="$(kubectl --context "$CTX" -n "$NS" exec "$f" -- /app guest-exec --sock /var/run/boxe-runner/guest.sock -- cat /proc/sys/kernel/random/boot_id)"
  MID="$(kubectl --context "$CTX" -n "$NS" exec "$f" -- /app guest-exec --sock /var/run/boxe-runner/guest.sock -- cat /etc/machine-id)"
  UR="$(kubectl --context "$CTX" -n "$NS" exec "$f" -- /app guest-exec --sock /var/run/boxe-runner/guest.sock -- sh -c 'od -An -tx1 -N16 /dev/urandom | tr -d " \n"')"
  kubectl --context "$CTX" -n "$NS" exec "$f" -- /app guest-exec --sock /var/run/boxe-runner/guest.sock -- sh -c 'wget -qO- -T 10 http://example.com | grep -qi "Example Domain"'
  BOOT_IDS="${BOOT_IDS}${BID}\n"
  MACH_IDS="${MACH_IDS}${MID}\n"
  URANDS="${URANDS}${UR}\n"
  echo "  [PASS] $f: marker OK, egress OK, boot_id=$BID"
done

[ "$(printf "%b" "$BOOT_IDS" | sort -u | wc -l | tr -d ' ')" = "3" ] || { echo "FAIL: duplicate boot_id"; exit 1; }
[ "$(printf "%b" "$MACH_IDS" | sort -u | wc -l | tr -d ' ')" = "3" ] || { echo "FAIL: duplicate machine-id"; exit 1; }
[ "$(printf "%b" "$URANDS" | sort -u | wc -l | tr -d ' ')" = "3" ] || { echo "FAIL: duplicate urandom"; exit 1; }
echo "  [PASS] All 3 forks have distinct boot_id, machine-id, and urandom"

echo "==> 5. Proving ClassChanged refusal when SandboxClass is edited"
kubectl --context "$CTX" patch sandboxclass fc-slice34 --type=merge -p '{"spec":{"env":[{"name":"BUMP","value":"1"}]}}'
kubectl --context "$CTX" apply -f - <<'EOF'
apiVersion: boxe.ai/v1alpha1
kind: Sandbox
metadata: {name: fork-stale, namespace: fc-slice34}
spec: {className: fc-slice34, fromSnapshot: snap-1}
EOF
for _ in $(seq 1 30); do
  REASON="$(kubectl --context "$CTX" -n "$NS" get sandbox fork-stale -o jsonpath='{.status.conditions[?(@.type=="PodCreated")].reason}' 2>/dev/null || true)"
  if [ "$REASON" = "ClassChanged" ]; then
    break
  fi
  sleep 1
done
[ "$REASON" = "ClassChanged" ] || { echo "FAIL: expected ClassChanged, got $REASON"; exit 1; }
echo "  [PASS] fork-stale refused with ClassChanged after SandboxClass edit"

echo "==> 6. Proving Slice 4 in-place spec.paused=true -> Paused -> spec.paused=false -> Ready"
kubectl --context "$CTX" -n "$NS" patch sandbox seed-box --type=merge -p '{"spec":{"paused":true}}'
for _ in $(seq 1 30); do
  P="$(kubectl --context "$CTX" -n "$NS" get sandbox seed-box -o jsonpath='{.status.phase}' 2>/dev/null || true)"
  if [ "$P" = "Paused" ]; then
    break
  fi
  sleep 1
done
[ "$P" = "Paused" ] || { echo "FAIL: expected seed-box phase Paused, got $P"; exit 1; }
echo "  [PASS] seed-box transitioned to Phase: Paused"

kubectl --context "$CTX" -n "$NS" patch sandbox seed-box --type=merge -p '{"spec":{"paused":false}}'
kubectl --context "$CTX" -n "$NS" wait --for=condition=Ready pod/seed-box --timeout=60s
M2="$(kubectl --context "$CTX" -n "$NS" exec seed-box -- /app guest-exec --sock /var/run/boxe-runner/guest.sock -- cat /tmp/seed-marker)"
[ "$M2" = "SEED_STATE_42" ] || { echo "FAIL: post-resume marker=$M2"; exit 1; }
kubectl --context "$CTX" -n "$NS" exec seed-box -- /app guest-exec --sock /var/run/boxe-runner/guest.sock -- sh -c 'wget -qO- -T 10 http://example.com | grep -qi "Example Domain"'
echo "  [PASS] seed-box resumed cleanly with intact state and live egress"

echo "==> 7. Proving SandboxSnapshot GC (boxe.ai/runner-snapshot finalizer)"
kubectl --context "$CTX" -n "$NS" delete sandboxsnapshot snap-1 --timeout=60s
echo "  [PASS] snap-1 deleted cleanly after runner GC + controller finalizer removal"

echo "==> SLICE 3 & SLICE 4 E2E: PASS"
