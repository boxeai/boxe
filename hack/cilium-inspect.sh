#!/usr/bin/env bash
# Print what is on each sandbox node's pod veths of a kind cluster whose CNI
# is Cilium (the e2e-cilium workflow): the TCX and tc chains in run order
# (bpftool, from the node's cilium-agent), quarantine marks, the Sandbox
# interfaces boxe-node registered, and the node's taints. Changes nothing.
#
# Summary lines start with a keyword, so a run's samples can be counted:
#   == <node>
#   taints <node> <taints>
#   quarantined <node> <veth> <mark>
#   tcx <node> <dev> <hook> <programs, first to last>
#   tc <node> <dev> <qdisc>
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"
CTX="${CTX:-kind-boxe}"
K="kubectl --context $CTX"

date -u +%FT%TZ
for node in $($K get nodes -l boxe.dev/sandbox-node=true -o jsonpath='{.items[*].metadata.name}'); do
  echo "== $node"
  echo "taints $node $($K get node "$node" -o jsonpath='{range .spec.taints[*]}{.key}:{.effect} {end}')"
  # ip -o puts a link's alias (its ifalias) on its own line.
  docker exec "$node" ip -d -o link show type veth |
    awk -v n="$node" '{ split($2, a, "@"); dev = a[1] } / alias boxe-quarantine/ { sub(/.* alias /, ""); print "quarantined " n " " dev " " $0 }'
  docker exec "$node" ip -br link show type veth
  cil="$($K -n kube-system get pods -l k8s-app=cilium --field-selector "spec.nodeName=$node" -o name | head -1)"
  if [ -n "$cil" ]; then
    net="$($K -n kube-system exec "$cil" -c cilium-agent -- bpftool net show 2>&1)"
    echo "$net"
    # "lxcX(12) tcx/ingress boxe_head prog_id 5" -> tcx <node> lxcX tcx/ingress boxe_head cil_from_container
    echo "$net" | awk -v n="$node" '$2 ~ /^tcx\// { split($1, d, "("); k = d[1] " " $2; if (!(k in p)) o[++c] = k; p[k] = p[k] " " $3 }
      END { for (i = 1; i <= c; i++) print "tcx " n " " o[i] p[o[i]] }'
  else
    echo "no cilium-agent on $node"
  fi
  for dev in $(docker exec "$node" ip -br link show type veth | awk '{ split($1, a, "@"); print a[1] }'); do
    docker exec "$node" tc qdisc show dev "$dev" | awk -v n="$node" -v d="$dev" '$2 == "clsact" || $2 == "ingress" { print "tc " n " " d " " $2 }'
  done
  echo "-- inet boxe sets"
  docker exec "$node" sh -c 'nft list map inet boxe sandbox_src; nft list set inet boxe node_iface; nft list set inet boxe exempt' 2>&1 | grep -E 'elements|^\s+[a-z0-9"]' | head -40
  echo "-- inet boxe counters"
  docker exec "$node" nft list table inet boxe 2>&1 | grep -E 'counter packets [1-9]' | head -40
done
