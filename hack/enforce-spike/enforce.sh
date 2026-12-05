#!/usr/bin/env bash
# Enforcement spike driver. Runs against the boxe kind cluster from the Mac.
#   enforce.sh init NODE                install the ruleset, exempt system pods, start the listener
#   enforce.sh add NAMESPACE POD        register a Sandbox pod's interface
#   enforce.sh del NAMESPACE POD        unregister it
#   enforce.sh iface NAMESPACE POD      print the pod's host-side interface
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
eval "$("$ROOT/hack/env.sh")"
CTX=kind-boxe
EXEMPT_NAMESPACES="${EXEMPT_NAMESPACES:-kube-system local-path-storage}"

# host_iface NODE NAMESPACE POD: find the host end of the pod's veth from its network
# namespace (works for any CNI that gives pods a veth into the root namespace).
host_iface() {
  local node=$1 ns=$2 pod=$3
  docker exec "$node" sh -c '
    id=$(crictl pods --namespace "$1" --name "^$2\$" --state ready -q | head -1)
    [ -n "$id" ] || { echo "no ready sandbox for $1/$2" >&2; exit 1; }
    netns=$(crictl inspectp "$id" | grep -o "\"/var/run/netns/[^\"]*\"" | head -1 | tr -d "\"")
    [ -n "$netns" ] || { echo "no netns for $1/$2" >&2; exit 1; }
    # /sys is not re-mounted by nsenter, so read the peer index from ip(8): "eth0@if12".
    idx=$(nsenter --net="$netns" ip -o link show eth0 | sed -n "s/^[0-9]*: eth0@if\([0-9]*\):.*/\1/p")
    ip -o link | awk -F": " -v i="$idx" "\$1==i {sub(/@.*/, \"\", \$2); print \$2}"
  ' _ "$ns" "$pod"
}

pod_node() { kubectl --context "$CTX" -n "$1" get pod "$2" -o jsonpath='{.spec.nodeName}'; }
pod_ip() { kubectl --context "$CTX" -n "$1" get pod "$2" -o jsonpath='{.status.podIP}'; }

case "$1" in
  init)
    node=$2
    docker cp "$ROOT/hack/enforce-spike/ruleset.nft" "$node:/boxe-ruleset.nft" >/dev/null
    docker exec "$node" sh -c '
      nft list table inet boxe >/dev/null 2>&1 && nft delete table inet boxe
      nft -f /boxe-ruleset.nft
      for i in $(ip -o route show default | sed -n "s/.* dev \([^ ]*\).*/\1/p" | sort -u); do
        nft add element inet boxe node_iface "{ $i }" && echo "node interface $i"
      done'
    for ns in $EXEMPT_NAMESPACES; do
      for pod in $(kubectl --context "$CTX" -n "$ns" get pods --field-selector spec.nodeName="$node" -o jsonpath='{range .items[?(@.spec.hostNetwork!=true)]}{.metadata.name}{" "}{end}'); do
        ifc=$(host_iface "$node" "$ns" "$pod") && docker exec "$node" nft add element inet boxe exempt "{ $ifc }" && echo "exempt $ns/$pod $ifc"
      done
    done
    docker cp "$ROOT/bin/spike" "$node:/usr/local/bin/boxe-spike" >/dev/null
    docker exec "$node" sh -c 'pkill -f "[b]oxe-spike listen" || true'
    docker exec -d "$node" sh -c 'exec boxe-spike listen > /var/log/boxe-spike.log 2>&1'
    echo "ruleset and listener installed on $node"
    ;;
  add)
    ns=$2 pod=$3 node=$(pod_node "$2" "$3") ip=$(pod_ip "$2" "$3")
    ifc=$(host_iface "$node" "$ns" "$pod")
    # One listener serves the spike; per-Sandbox ports are exercised by the maps.
    docker exec "$node" nft add element inet boxe sandbox_src "{ $ifc : $ip }"
    docker exec "$node" nft add element inet boxe tunnel_port "{ $ifc : 15001 }"
    docker exec "$node" nft add element inet boxe dns_port "{ $ifc : 15053 }"
    docker exec "$node" nft add element inet boxe sandbox_addr "{ $ifc . $ip }"
    docker exec "$node" nft add element inet boxe sandbox_listener "{ $ifc . 15001, $ifc . 15053 }"
    echo "registered $ns/$pod on $node: iface=$ifc ip=$ip"
    ;;
  del)
    ns=$2 pod=$3 node=$(pod_node "$2" "$3")
    ifc=$(host_iface "$node" "$ns" "$pod")
    ip=$(pod_ip "$2" "$3")
    for m in sandbox_src tunnel_port dns_port; do docker exec "$node" nft delete element inet boxe $m "{ $ifc }" || true; done
    docker exec "$node" nft delete element inet boxe sandbox_addr "{ $ifc . $ip }" || true
    docker exec "$node" nft delete element inet boxe sandbox_listener "{ $ifc . 15001, $ifc . 15053 }" || true
    ;;
  iface)
    host_iface "$(pod_node "$2" "$3")" "$2" "$3"
    ;;
  *) echo "unknown command $1" >&2; exit 1 ;;
esac
