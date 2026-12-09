#!/usr/bin/env bash
# Create (or reuse) the kind cluster "boxe" on the Lima VM $VM (default boxe).
# Idempotent. On a VM other than boxe the kubeconfig is ~/.kube/boxe-$VM.config
# (hack/env.sh), and the API server gets a fixed host port: Lima forwards it to
# the Mac, where a random one could collide with another VM's.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"
VM="${VM:-${BOXE_LIMA_NAME:-boxe}}"
CLUSTER=boxe
CONTEXT="kind-$CLUSTER"

if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  config="$ROOT/deploy/kind/cluster.yaml"
  if [ "$VM" != boxe ]; then
    # boxeN gets 16440+N; any other name must set BOXE_KIND_API_PORT.
    port="${BOXE_KIND_API_PORT:-}"
    if [ -z "$port" ] && [[ "$VM" =~ ^boxe([0-9]+)$ ]]; then port=$(( 16440 + BASH_REMATCH[1] )); fi
    [ -n "$port" ] || { echo "set BOXE_KIND_API_PORT for VM $VM" >&2; exit 1; }
    mkdir -p "$(dirname "$KUBECONFIG")"
    config="$(mktemp)"
    trap 'rm -f "$config"' EXIT
    { cat "$ROOT/deploy/kind/cluster.yaml"; printf '  apiServerAddress: 127.0.0.1\n  apiServerPort: %s\n' "$port"; } > "$config"
  fi
  kind create cluster --config "$config"
fi
# A VM's own kubeconfig file, rewritten if it went missing.
[ "$VM" = boxe ] || kind export kubeconfig --name "$CLUSTER" >/dev/null

# Cilium is the cluster's CNI (disableDefaultCNI in deploy/kind/cluster.yaml);
# nodes become Ready once it is running.
"$ROOT/hack/cilium-up.sh"

# Sandbox nodes need three things kind's node image lacks for Kata:
# - /dev/kvm usable by the VMM;
# - a D-Bus system bus, which Kata's Rust runtime uses to create systemd cgroups;
# - a /dev/shm large enough to back guest memory (Docker gives containers 64 MB,
#   and Kata maps the whole guest RAM from a file there).
# Also /var/run/netns, which boxe-node mounts as a hostPath Directory: nothing
# creates it on a fresh node until the first named netns. Not persistent
# across node restarts: re-run this script after restarting the VM.
for node in $(kind get nodes --name "$CLUSTER"); do
  [ "$(docker exec "$node" sh -c 'test -c /dev/kvm && echo y')" = y ] || continue
  docker exec "$node" chmod 666 /dev/kvm
  if ! docker exec "$node" test -S /run/dbus/system_bus_socket; then
    docker exec "$node" sh -c 'export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq >/dev/null && apt-get install -y -qq dbus >/dev/null
      systemctl start dbus.socket dbus.service'
  fi
  docker exec "$node" mount -o remount,size="${BOXE_NODE_SHM:-12G}" /dev/shm
  docker exec "$node" mkdir -p /var/run/netns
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

# The local image registry the nodes pull boxe's images from.
"$ROOT/hack/registry-up.sh"
echo "kind cluster $CLUSTER is ready (kubectl context $CONTEXT)"
