#!/usr/bin/env bash
# Measure Sandbox start-up on the VM's kind cluster (hack/bootbench): sets up
# namespace boxe-bench with class bench (the curl image, 512Mi, Kata) and a
# policy, pulls the image onto both sandbox nodes with one warm-up run per
# node, then runs N Sandboxes one after another. Run it under the cluster
# lock on a quiet cluster: hack/cluster-lock.sh run bench hack/bootbench.sh 10
set -euo pipefail
export LC_ALL=C
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"
N="${1:-10}"
kubectl --context kind-boxe apply -f - >/dev/null <<'YAML'
apiVersion: v1
kind: Namespace
metadata: {name: boxe-bench}
---
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: SandboxClass
metadata: {name: bench}
spec:
  runtimeClassName: kata-qemu
  image: {default: "curlimages/curl:8.17.0"}
  resources:
    default: {cpu: 500m, memory: 512Mi}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: use-bench, namespace: boxe-bench}
rules:
- {apiGroups: [boxe.samueltorres.github.io], resources: [sandboxclasses], resourceNames: [bench], verbs: [use]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: use-bench, namespace: boxe-bench}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: use-bench}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: "system:authenticated"}]
YAML
kubectl --context kind-boxe wait --for=condition=Accepted sandboxclass.boxe.samueltorres.github.io/bench --timeout=60s >/dev/null
cd "$ROOT"
echo "warm-up (image pull on each node):"
go run ./hack/bootbench --runs 2 >/dev/null
go run ./hack/bootbench --runs "$N"

# What a person waits for: boxectl sandbox create, end to end.
go build -o "$ROOT/bin/boxectl" ./cmd/boxectl
mkdir -p "$ROOT/.work"
echo
echo "boxectl sandbox create, wall clock (s):"
times=()
for i in $(seq 1 "$N"); do
  name="bx-$(date +%s)-$i"
  # boxectl's stdout is dropped; its stderr comes back ahead of the time.
  t=$(perl -MTime::HiRes=time -e '$s=time; open(STDOUT, ">", "/dev/null"); system(@ARGV)==0 or exit 1; printf STDERR "%.2f", time-$s' \
    "$ROOT/bin/boxectl" sandbox create "$name" --class bench -n boxe-bench --context kind-boxe -- sleep infinity 2>&1 >/dev/null) ||
    { echo "boxectl sandbox create failed: $t"; t=""; }
  t="${t##*$'\n'}"
  times+=("$t")
  "$ROOT/bin/boxectl" sandbox delete "$name" -n boxe-bench --context kind-boxe >/dev/null 2>&1
  kubectl --context kind-boxe -n boxe-bench wait --for=delete pod/"$name" --timeout=120s >/dev/null 2>&1 || true
done
printf '%s\n' "${times[@]}" | sort -n | awk '{a[NR]=$1} END {m=(NR%2)?a[(NR+1)/2]:(a[NR/2]+a[NR/2+1])/2; printf "  median %.2f  min %.2f  max %.2f  (n=%d)\n", m, a[1], a[NR], NR}'
