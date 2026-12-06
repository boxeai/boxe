#!/usr/bin/env bash
# For each storage option in dind.yaml: wait for dockerd in the Kata guest,
# build a two-layer image, run it, and report the storage driver and timings.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CTX=kind-boxe; NS=boxe-docker
k() { kubectl --context "$CTX" -n "$NS" "$@"; }
kubectl --context "$CTX" create namespace "$NS" --dry-run=client -o yaml | kubectl --context "$CTX" apply -f - >/dev/null
k delete pod --all --force --grace-period=0 >/dev/null 2>&1
k apply -f "$ROOT/hack/kata-docker/dind.yaml" >/dev/null
k wait --for=condition=Ready pod --all --timeout=300s >/dev/null || true
for pod in dind-virtiofs dind-memory dind-loop; do
  echo "=== $pod"
  ok=""
  for _ in $(seq 1 60); do k exec "$pod" -- docker info >/dev/null 2>&1 && { ok=1; break; }; sleep 3; done
  if [ -z "$ok" ]; then echo "dockerd not ready"; k logs "$pod" --tail 5 2>&1; continue; fi
  k exec "$pod" -- docker info --format 'driver={{.Driver}} cgroup=v{{.CgroupVersion}} kernel={{.KernelVersion}}'
  k exec "$pod" -- sh -c 'mount | grep " /var/lib/docker " | cut -d" " -f1-5'
  # shellcheck disable=SC2016 # expanded by the Guest's shell
  k exec "$pod" -- sh -c '
    set -e
    mkdir -p /tmp/b && cd /tmp/b
    printf "FROM alpine:3.22\nRUN apk add --no-cache curl\nRUN echo built-in-kata > /msg\nCMD [\"sh\",\"-c\",\"cat /msg; curl -sI https://example.com | head -1\"]\n" > Dockerfile
    t0=$(date +%s); docker build -q -t boxe-test . >/dev/null; t1=$(date +%s)
    echo "build ok in $((t1-t0))s, layers: $(docker history -q boxe-test | wc -l)"
    docker run --rm boxe-test
    docker run --rm --privileged alpine:3.22 sh -c "echo nested privileged container ok"
  ' 2>&1 | tail -6
done
