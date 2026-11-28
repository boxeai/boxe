#!/usr/bin/env bash
# Create (or reuse) the kind cluster "boxe" on the boxe Lima VM. Idempotent.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"
CLUSTER=boxe
CONTEXT="kind-$CLUSTER"

if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  kind create cluster --config "$ROOT/deploy/kind/cluster.yaml" --wait 180s
fi

# Sandbox nodes need three things kind's node image lacks for Kata:
# - /dev/kvm usable by the VMM;
# - a D-Bus system bus, which Kata's Rust runtime uses to create systemd cgroups;
# - a /dev/shm large enough to back guest memory (Docker gives containers 64 MB,
#   and Kata maps the whole guest RAM from a file there). Not persistent across
#   node restarts: re-run this script after restarting the VM.
for node in $(kind get nodes --name "$CLUSTER"); do
  [ "$(docker exec "$node" sh -c 'test -c /dev/kvm && echo y')" = y ] || continue
  docker exec "$node" chmod 666 /dev/kvm
  if ! docker exec "$node" test -S /run/dbus/system_bus_socket; then
    docker exec "$node" sh -c 'export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq >/dev/null && apt-get install -y -qq dbus >/dev/null
      systemctl start dbus.socket dbus.service'
  fi
  docker exec "$node" mount -o remount,size="${BOXE_NODE_SHM:-12G}" /dev/shm
done

# Taint the sandbox nodes so only workloads that tolerate it run there. New
# nodes get this taint, and the startup taint boxe.dev/not-enforcing, from
# the JoinConfiguration in deploy/kind/cluster.yaml; this covers clusters
# created before that.
kubectl --context "$CONTEXT" taint nodes -l boxe.dev/sandbox-node=true \
  boxe.dev/sandbox-node=true:NoSchedule --overwrite >/dev/null

# The control-plane node doubles as the node for platform services (controllers,
# gateways), so it takes ordinary workloads.
kubectl --context "$CONTEXT" taint nodes "$CLUSTER-control-plane" \
  node-role.kubernetes.io/control-plane:NoSchedule- >/dev/null 2>&1 || true

kubectl --context "$CONTEXT" wait --for=condition=Ready nodes --all --timeout=180s >/dev/null
echo "kind cluster $CLUSTER is ready (kubectl context $CONTEXT)"
