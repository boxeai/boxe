#!/usr/bin/env bash
# Push images built in the VM's Docker to the VM's local registry
# (hack/registry-up.sh) and refresh the kind nodes that already hold
# them. Replaces `kind load docker-image`, which left an import-<date>
# reference per load on every node and filled the VM's disk.
#
#   hack/image-push.sh REF...
#
# REF names an image in the VM's Docker. boxe/<name>:<tag> is tagged and
# pushed as localhost:5001/boxe/<name>:<tag>, the name the kind manifests and
# tests use; a REF already under localhost:5001/ is pushed as it is.
#
# Pods pull with imagePullPolicy IfNotPresent, and a node that holds a tag
# does not pull it again when the tag moves. So every node that holds the
# image pulls it again here (crictl pull, through the registry mirror), and
# the next pod started there runs the new build; a node without it pulls it
# when a pod first needs it. The node's previous build of that tag is
# removed when no container uses it; one still in use is left to the
# kubelet's image garbage collection.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"
REGISTRY=localhost:5001

[ $# -gt 0 ] || { echo "usage: $0 REF..." >&2; exit 2; }
if [ "$(docker inspect -f '{{.State.Running}}' kind-registry 2>/dev/null)" != true ]; then
  echo "the local registry kind-registry is not running on VM ${VM:-boxe}: run hack/registry-up.sh" >&2
  exit 1
fi
nodes="$(kind get nodes --name boxe)"
for ref in "$@"; do
  case "$ref" in
    "$REGISTRY"/*) dst="$ref" ;;
    *) dst="$REGISTRY/$ref"; docker tag "$ref" "$dst" ;;
  esac
  docker push -q "$dst" >/dev/null
  for n in $nodes; do
    old="$(docker exec "$n" crictl inspecti -o go-template --template '{{.status.id}}' "$dst" 2>/dev/null || true)"
    [ -n "$old" ] || continue
    docker exec "$n" crictl pull "$dst" >/dev/null
    # The build the tag left behind goes too, unless a container uses it.
    new="$(docker exec "$n" crictl inspecti -o go-template --template '{{.status.id}}' "$dst")"
    if [ "$old" != "$new" ] && [ -z "$(docker exec "$n" crictl ps -a -q --image "$old")" ]; then
      docker exec "$n" crictl rmi "$old" >/dev/null 2>&1 || true
    fi
  done
  echo "image $dst pushed"
done
