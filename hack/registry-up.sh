#!/usr/bin/env bash
# The local image registry of the kind cluster "boxe" on the Lima VM $VM
# (default boxe): kind's documented local-registry pattern, for the local
# test VMs only (Q213, P5.14). Idempotent; hack/kind-up.sh runs it.
#
#   hack/registry-up.sh        create or restart the registry and wire every node
#   hack/registry-up.sh gc     delete untagged manifests and unreferenced blobs
#                              (run it while nothing pushes: hold the cluster lock)
#
# - Container kind-registry (registry:2) in the VM's Docker, on the kind
#   network, restarted with Docker, storing in the volume kind-registry, so
#   it keeps its images across VM restarts. Its port is published on the
#   VM's 127.0.0.1:5001 only, where the VM's Docker pushes to it
#   (hack/image-push.sh; Docker treats a loopback registry as insecure, so
#   plain HTTP needs no daemon setting).
# - On every node, containerd resolves localhost:5001 through
#   /etc/containerd/certs.d/localhost:5001/hosts.toml to
#   http://kind-registry:5000, so the name a pod uses,
#   localhost:5001/boxe/<name>:dev, is the name the VM pushed.
# - ConfigMap kube-public/local-registry-hosting (KEP-1755) advertises it.
#
# Production clusters never use this: they take boxe's images from their
# own registry through a kustomize overlay (docs/install.md).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"
NAME=kind-registry
PORT=5001
# registry:2 (2.8.3), the image index.
IMAGE=registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373
CERTS_D=/etc/containerd/certs.d

if [ "${1:-}" = gc ]; then
  docker exec "$NAME" registry garbage-collect --delete-untagged /etc/docker/registry/config.yml >/dev/null
  echo "registry $NAME: garbage collected ($(docker exec "$NAME" du -sh /var/lib/registry | cut -f1) stored)"
  exit 0
fi
[ $# -eq 0 ] || { echo "usage: $0 [gc]" >&2; exit 2; }

running="$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null || true)"
if [ -z "$running" ]; then
  docker volume create "$NAME" >/dev/null
  docker run -d --name "$NAME" --restart=always \
    -p "127.0.0.1:$PORT:5000" \
    -v "$NAME:/var/lib/registry" \
    -e REGISTRY_STORAGE_DELETE_ENABLED=true \
    "$IMAGE" >/dev/null
elif [ "$running" != true ]; then
  docker start "$NAME" >/dev/null
fi
if [ "$(docker inspect -f '{{json .NetworkSettings.Networks.kind}}' "$NAME")" = null ]; then
  docker network connect kind "$NAME"
fi

for node in $(kind get nodes --name boxe); do
  # kind's node images read registry hosts from $CERTS_D (config_path); a
  # node that does not would ignore the mirror and fail every pull.
  if ! docker exec "$node" containerd config dump 2>/dev/null | grep -q "config_path = '$CERTS_D'\|config_path = \"$CERTS_D\""; then
    echo "node $node: containerd does not read $CERTS_D (config_path); recreate the cluster with this kind" >&2
    exit 1
  fi
  docker exec -i "$node" sh -ec "mkdir -p '$CERTS_D/localhost:$PORT' && cat > '$CERTS_D/localhost:$PORT/hosts.toml'" <<EOF
[host."http://$NAME:5000"]
EOF
done

kubectl --context kind-boxe apply -f - >/dev/null <<EOF
apiVersion: v1
kind: ConfigMap
metadata:
  name: local-registry-hosting
  namespace: kube-public
data:
  localRegistryHosting.v1: |
    host: "localhost:$PORT"
    help: "https://kind.sigs.k8s.io/docs/user/local-registry/"
EOF
echo "registry $NAME is ready: push to localhost:$PORT (hack/image-push.sh)"
