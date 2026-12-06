#!/usr/bin/env bash
# The local image registry of the kind cluster "boxe" on the Lima VM $VM
# (default boxe): kind's documented local-registry pattern, for the local
# test VMs only. Idempotent; hack/kind-up.sh runs it.
#
#   hack/registry-up.sh        create or restart the registry and wire every node
#   hack/registry-up.sh gc     delete untagged manifests and unreferenced blobs,
#                              the nodes' unused superseded builds and the
#                              VM Docker's dangling images
#                              (run it while nothing pushes: hold the cluster lock)
#
# - Container kind-registry (registry:3) in the VM's Docker, on the kind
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
# own registry, set in the boxe chart's values (docs/install.md).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"
NAME=kind-registry
PORT=5001
# registry:3 (distribution 3), the image index. Not registry:2: its
# garbage-collect --delete-untagged deletes the platform manifests of a
# tagged image index, which is what the VM's Docker pushes (containerd image
# store, with an attestation manifest), so every image broke after a gc.
IMAGE=registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c
CERTS_D=/etc/containerd/certs.d

if [ "${1:-}" = gc ]; then
  # A registry nothing was pushed to yet has no repositories directory, and
  # garbage-collect fails on it; there is nothing to collect then.
  if docker exec "$NAME" test -d /var/lib/registry/docker/registry/v2/repositories; then
    docker exec "$NAME" registry garbage-collect --delete-untagged /etc/distribution/config.yml >/dev/null 2>&1
    # The running registry caches blob descriptors in memory and garbage
    # collection does not clear that cache: it would keep answering HEAD for
    # deleted blobs, docker push would skip them, and nodes would then fail
    # to pull with "short read". Restart it so the cache starts empty.
    docker restart "$NAME" >/dev/null
    for _ in $(seq 1 30); do
      docker exec "$NAME" wget -q -O /dev/null http://127.0.0.1:5000/v2/ 2>/dev/null && break
      sleep 1
    done
  fi
  echo "registry $NAME: garbage collected ($(docker exec "$NAME" du -sh /var/lib/registry | cut -f1) stored)"
  # On the nodes, superseded builds of the registry's images that no
  # container uses (hack/image-push.sh removes most as it goes).
  for node in $(kind get nodes --name boxe); do
    for id in $(docker exec "$node" crictl images --no-trunc | awk -v r="localhost:$PORT/" 'index($1, r) == 1 && $2 == "<none>" {print $3}' | sort -u); do
      [ -n "$(docker exec "$node" crictl ps -a -q --image "$id")" ] || docker exec "$node" crictl rmi "$id" >/dev/null 2>&1 || true
    done
  done
  # In the VM's Docker, the untagged images each rebuild leaves (dangling only).
  docker image prune -f >/dev/null
  exit 0
fi
[ $# -eq 0 ] || { echo "usage: $0 [gc]" >&2; exit 2; }

running="$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null || true)"
# A registry from another image (an older version of this script) is
# replaced; the volume, and so the stored images, stay.
if [ -n "$running" ] && [ "$(docker inspect -f '{{.Config.Image}}' "$NAME")" != "$IMAGE" ]; then
  docker stop "$NAME" >/dev/null
  docker container rm "$NAME" >/dev/null
  running=
fi
if [ -z "$running" ]; then
  docker volume create "$NAME" >/dev/null
  docker pull -q "$IMAGE" >/dev/null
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

restarted=
for node in $(kind get nodes --name boxe); do
  docker exec -i "$node" sh -ec "mkdir -p '$CERTS_D/localhost:$PORT' && cat > '$CERTS_D/localhost:$PORT/hosts.toml'" <<EOF
[host."http://$NAME:5000"]
EOF
  # containerd reads $CERTS_D only with config_path set. deploy/kind/cluster.yaml
  # sets it at creation (containerdConfigPatches, as kind documents); a node
  # of an older cluster gets the same lines here and a containerd restart,
  # which leaves running containers alone.
  if ! docker exec "$node" sh -c 'containerd config dump 2>/dev/null' | grep -Eq "^ *config_path = ['\"]${CERTS_D}['\"]"; then
    docker exec -i "$node" sh -ec 'cat >> /etc/containerd/config.toml && systemctl restart containerd' <<EOF

# Added by boxe's hack/registry-up.sh.
[plugins."io.containerd.grpc.v1.cri".registry]
  config_path = "$CERTS_D"
EOF
    restarted=1
  fi
done
if [ -n "$restarted" ]; then
  kubectl --context kind-boxe wait --for=condition=Ready node --all --timeout=180s >/dev/null
fi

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
