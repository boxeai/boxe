#!/usr/bin/env bash
# Sets the kind nodes' kubelet syncFrequency to deploy/kind/cluster.yaml's
# (10 s): how soon a running pod's projected volumes follow their source.
# A cluster made before that setting gets it here; each node's kubelet is
# restarted only if its value differs, which leaves running pods alone.
# make gate runs it.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"  # VM, KUBECONFIG, DOCKER_HOST
WANT=10s
for n in $(kind get nodes --name boxe); do
  have="$(docker exec "$n" sh -c "sed -n 's/^syncFrequency: //p' /var/lib/kubelet/config.yaml")"
  [ "$have" = "$WANT" ] && continue
  echo "kubelet on $n: syncFrequency $have -> $WANT"
  docker exec "$n" sh -c "sed -i 's/^syncFrequency: .*/syncFrequency: $WANT/' /var/lib/kubelet/config.yaml && systemctl restart kubelet"
done
kubectl --context "${CTX:-kind-boxe}" wait --for=condition=Ready node --all --timeout=180s >/dev/null
