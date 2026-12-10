#!/usr/bin/env bash
# Live hostile-root confinement & boxe-runner restart/re-adoption test on the
# local Lima Firecracker cluster (boxe-fc-local).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
NAME="${BOXE_FC_LOCAL_VM:-boxe-fc-local}"
KUBECONFIG_PATH="${BOXE_FC_LOCAL_KUBECONFIG:-${HOME}/.kube/${NAME}.config}"
CTX="${BOXE_CONTEXT:-${NAME}}"
NS="boxe-confinement-test"
CLASS="confinement-root"
SBX="hostile-root"

export KUBECONFIG="${KUBECONFIG_PATH}"

k() {
  kubectl --context "${CTX}" "$@"
}

host_exec() {
  if [ "${BOXE_HOST_LOCAL:-0}" = "1" ]; then
    "$@"
  else
    limactl shell "${NAME}" "$@"
  fi
}

cleanup() {
  k delete namespace "${NS}" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  k delete sandboxclass "${CLASS}" --ignore-not-found >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> [1/6] Building boxectl"
mkdir -p "${ROOT}/bin"
(cd "${ROOT}" && go build -o bin/boxectl ./cmd/boxectl)
BOXECTL="${ROOT}/bin/boxectl"

echo "==> [2/6] Creating test namespace, SandboxClass (${CLASS}), EgressPolicy, and Sandbox (${SBX})"
cleanup
# Wait if previous namespace is still terminating.
for _ in $(seq 1 30); do
  if ! k get namespace "${NS}" >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

k apply -f - <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: ${NS}
  labels:
    boxe.ai/enabled: "true"
---
apiVersion: boxe.ai/v1alpha1
kind: SandboxClass
metadata:
  name: ${CLASS}
spec:
  image:
    default: alpine:3.21
    allowed:
    - alpine
  resources:
    default: {cpu: "1", memory: "256Mi"}
    max: {cpu: "2", memory: "512Mi"}
  security:
    level: Root
---
apiVersion: boxe.ai/v1alpha1
kind: EgressPolicy
metadata:
  name: allow-example
  namespace: ${NS}
spec:
  sandboxSelector:
    matchLabels:
      boxe.ai/class: ${CLASS}
  rules:
  - https:
      hosts: [example.com]
      routes:
      - methods: [GET]
        paths: [/]
---
apiVersion: boxe.ai/v1alpha1
kind: Sandbox
metadata:
  name: ${SBX}
  namespace: ${NS}
spec:
  className: ${CLASS}
  command: ["/bin/sh", "-c", "sleep 3600"]
EOF

echo "==> [3/6] Waiting for Sandbox ${NS}/${SBX} to become Ready"
for i in $(seq 1 90); do
  phase="$(k -n "${NS}" get sandbox "${SBX}" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
  if [ "${phase}" = "Ready" ]; then
    break
  fi
  if [ "${i}" = "90" ]; then
    echo "FAIL: Sandbox did not become Ready (phase=${phase})" >&2
    k -n "${NS}" describe sandbox "${SBX}" || true
    k -n "${NS}" describe pod "${SBX}" || true
    exit 1
  fi
  sleep 2
done
echo "    Sandbox is Ready."

# Verify Anchor Pod deny-all NetworkPolicy was reconciled by boxe-controller.
k -n "${NS}" get networkpolicy boxe-anchor-deny-all >/dev/null
echo "    Verified boxe-anchor-deny-all NetworkPolicy exists in ${NS}."

# Verify boxe-runner /readyz, /healthz, and /metrics.
RUNNER_POD="$(k -n boxe-system get pods -l app.kubernetes.io/name=boxe-runner -o jsonpath='{.items[0].metadata.name}')"
RUNNER_IP="$(k -n boxe-system get pod "${RUNNER_POD}" -o jsonpath='{.status.podIP}')"
host_exec curl -sf "http://${RUNNER_IP}:8081/healthz" >/dev/null
host_exec curl -sf "http://${RUNNER_IP}:8081/readyz" >/dev/null
host_exec curl -sf "http://${RUNNER_IP}:9091/metrics" | grep -q 'boxe_runner_vms_active'
echo "    Verified boxe-runner /healthz, /readyz, and /metrics."

exec_guest() {
  "${BOXECTL}" sandbox exec --context "${CTX}" -n "${NS}" "${SBX}" -- /bin/sh -c "$1"
}

echo "==> [4/6] Proving allowed egress and hostile-root confinement inside Firecracker Guest"

# Positive: allowed GET https://example.com succeeds.
BODY="$(exec_guest 'wget -q -T 10 -O - https://example.com')"
echo "${BODY}" | grep -qi "Example Domain"
echo "    PASS: GET https://example.com succeeded (200)."

# Negative 1: uncovered host (google.com) denied.
if exec_guest 'wget -q -T 5 -O - https://google.com >/dev/null 2>&1'; then
  echo "FAIL: uncovered host https://google.com was allowed!" >&2
  exit 1
fi
echo "    PASS: uncovered host https://google.com denied."

# Negative 2: direct IP TCP (1.1.1.1:443) denied.
if exec_guest 'wget -q -T 4 --no-check-certificate -O - https://1.1.1.1/ >/dev/null 2>&1'; then
  echo "FAIL: direct IP TCP https://1.1.1.1/ was allowed!" >&2
  exit 1
fi
echo "    PASS: direct IP TCP 1.1.1.1:443 denied."

# Negative 3: direct public DNS (1.1.1.1:53) for an uncovered host denied.
if exec_guest 'nslookup -timeout=2 google.com 1.1.1.1 >/dev/null 2>&1'; then
  echo "FAIL: direct public DNS to 1.1.1.1:53 was allowed!" >&2
  exit 1
fi
echo "    PASS: direct public DNS 1.1.1.1:53 denied."

# Negative 4: ICMP ping denied (both external and gateway).
if exec_guest 'ping -c 1 -W 2 1.1.1.1 >/dev/null 2>&1'; then
  echo "FAIL: ICMP ping to 1.1.1.1 was allowed!" >&2
  exit 1
fi
if exec_guest 'ping -c 1 -W 2 10.200.0.1 >/dev/null 2>&1'; then
  echo "FAIL: ICMP ping to gateway 10.200.0.1 was allowed!" >&2
  exit 1
fi
echo "    PASS: ICMP ping denied."

# Negative 5: IPv6 denied.
if exec_guest 'nc -6 -z -w 2 2606:4700:4700::1111 443 >/dev/null 2>&1'; then
  echo "FAIL: IPv6 egress was allowed!" >&2
  exit 1
fi
echo "    PASS: IPv6 egress denied."

echo "==> [5/6] Restarting boxe-runner DaemonSet Pod (chaos / re-adoption test)"
POD_UID="$(k -n "${NS}" get pod "${SBX}" -o jsonpath='{.metadata.uid}')"
UNIT="boxe-vm-${POD_UID}.service"
PID_BEFORE="$(host_exec systemctl show -p MainPID --value "${UNIT}")"
if [ -z "${PID_BEFORE}" ] || [ "${PID_BEFORE}" = "0" ]; then
  echo "FAIL: could not determine MainPID of ${UNIT} before restart" >&2
  exit 1
fi
echo "    Before restart: ${UNIT} MainPID=${PID_BEFORE}"

k -n boxe-system delete pod -l app.kubernetes.io/name=boxe-runner --wait=true
k -n boxe-system rollout status daemonset/boxe-runner --timeout=180s

PID_AFTER="$(host_exec systemctl show -p MainPID --value "${UNIT}")"
if [ "${PID_BEFORE}" != "${PID_AFTER}" ]; then
  echo "FAIL: VM restarted during boxe-runner restart! before=${PID_BEFORE} after=${PID_AFTER}" >&2
  exit 1
fi
echo "    PASS: ${UNIT} survived with identical MainPID=${PID_AFTER}."

# Verify host nftables fence is still intact in the VM's netns.
host_exec sudo ip netns exec "bx-${POD_UID}" nft list table inet boxe_fence >/dev/null
host_exec sudo ip netns exec "bx-${POD_UID}" nft list table arp boxe_fence_arp >/dev/null
echo "    PASS: host nftables fence (boxe_fence + boxe_fence_arp) preserved across restart."

echo "==> [6/6] Verifying exec and egress recovery after boxe-runner re-adoption"
# Retry briefly while re-adopted bridge/terminator settle.
RECOVERED=0
for _ in $(seq 1 20); do
  if BODY2="$(exec_guest 'wget -q -T 10 -O - https://example.com' 2>/dev/null)" && echo "${BODY2}" | grep -qi "Example Domain"; then
    RECOVERED=1
    break
  fi
  sleep 1
done
if [ "${RECOVERED}" != "1" ]; then
  echo "FAIL: exec + GET https://example.com did not recover after boxe-runner restart" >&2
  exit 1
fi
echo "    PASS: exec and GET https://example.com recovered cleanly after boxe-runner restart."

if exec_guest 'wget -q -T 5 -O - https://google.com >/dev/null 2>&1'; then
  echo "FAIL: uncovered host https://google.com allowed after boxe-runner restart!" >&2
  exit 1
fi
echo "    PASS: uncovered host https://google.com still denied after restart."

echo "==> ALL LIVE CONFINEMENT & RE-ADOPTION CHECKS PASSED!"
