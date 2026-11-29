#!/usr/bin/env bash
# Start N Kata pods at once on one sandbox node and report how long they take
# to become Ready and how many sandbox-creation attempts failed.
# Usage: hack/kata-boot-test.sh [N] [node] [runtimeclass]
# CPU=<limit> and MEM=<limit> set container limits, which Kata adds to the VM size.
set -euo pipefail
eval "$("$(dirname "$0")/env.sh")"  # VM: which VM's cluster (its KUBECONFIG)
N="${1:-4}"; NODE="${2:-boxe-worker}"; RC="${3:-kata-qemu-runtime-rs}"
CTX=kind-boxe; NS=boxe-boottest
k() { kubectl --context "$CTX" -n "$NS" "$@"; }
kubectl --context "$CTX" create namespace "$NS" --dry-run=client -o yaml | kubectl --context "$CTX" apply -f - >/dev/null
k delete pod --all --force --grace-period=0 >/dev/null 2>&1 || true
k delete events --all >/dev/null 2>&1 || true
for i in $(seq 1 "$N"); do
  cat <<YAML | k apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: boot-$i}
spec:
  runtimeClassName: $RC
  nodeSelector: {kubernetes.io/hostname: $NODE}
  tolerations: [{key: boxe.dev/sandbox-node, operator: Exists}]
  terminationGracePeriodSeconds: 0
  containers:
  - name: c
    image: alpine:3.22
    command: [sleep, "3600"]
    resources: {limits: {${CPU:+cpu: "$CPU",} ${MEM:+memory: "$MEM"}}}
YAML
done
T0=$(date +%s)
status=ok
pods=$(for i in $(seq 1 "$N"); do echo "pod/boot-$i"; done)
# shellcheck disable=SC2086
k wait --for=condition=Ready $pods --timeout="${BOOT_TIMEOUT:-300}s" >/dev/null || status=timeout
echo "pods=$N cpu=${CPU:-none} mem=${MEM:-none} node=$NODE runtimeclass=$RC result=$status elapsed=$(( $(date +%s) - T0 ))s sandbox_failures=$(k get events -o jsonpath='{range .items[?(@.reason=="FailedCreatePodSandBox")]}{.count}{"\n"}{end}' | awk '{s+=$1} END {print s+0}')"
[ "${KEEP:-}" = 1 ] || k delete pod --all --force --grace-period=0 >/dev/null 2>&1
