#!/usr/bin/env bash
# P5.1 threat matrix (docs/security.md): takes the node confinement
# away on sandbox nodes for a red run, and puts it back.
#
#   nft.sh open NODE...            weaken table inet boxe on each node
#   nft.sh restore NODE...         put the real rule set back and check it
#
# The e2e suites call it through tmDisableNFT (test/e2e/threat_test.go),
# which registers the restore as a test cleanup before it opens.
#
# boxe-node owns table inet boxe, so not even root on the node can change
# it while boxe-node runs. "open" therefore first keeps boxe-node off the
# given nodes, with a node affinity on the DaemonSet (this rolls boxe-node on
# every node; the Sandboxes must exist before, since nothing registers new
# ones meanwhile). The table stays in the kernel, unowned, and "open"
# replaces, in place, the rules that make a Sandbox's traffic go to its
# Tunnel or nowhere, with a bare counter (no verdict, so the packet goes on
# to the chain's accept policy):
#   redirect_sandboxes     the TCP redirect to the Sandbox's Tunnel
#   pod_interface          the drop of other UDP, ICMP ("sandbox non-tcp, non-dns")
#   input_from_sandboxes   the drop of Sandbox traffic to the node not via a redirect
#   forward_sandboxes      the drops of forwarded traffic from and to Sandboxes
# The standing drop of unregistered pods stays. DNS still goes to the
# relay's port, but no relay listens (it runs in boxe-node): the red run's
# probes use addresses, not names.
#
# "restore" removes the affinity. The returning boxe-node finds the table
# not as built, taints the node, rebuilds it whole in one nft transaction
# from its registrations, owned again, health-checks and removes the taint.
# restore waits until every chain lists exactly as before "open" (nft -s, no
# counters or handles), the table is owned again and the taint is gone, and
# fails loudly otherwise. The snapshot is kept in $TM_NFT_STATE (default
# ${TMPDIR:-/tmp}/boxe-threat-nft, boxe-threat-nft-$VM on a VM other than
# boxe), one file per node; "open" refuses a node that already has one (an
# earlier run not restored).
set -euo pipefail
cd "$(dirname "$0")/../../.."
eval "$(hack/env.sh)"
CTX=${CTX:-kind-boxe}
vm=${VM:-${BOXE_LIMA_NAME:-boxe}}
[ "$vm" = boxe ] && vm= || vm=-$vm
STATE=${TM_NFT_STATE:-${TMPDIR:-/tmp}/boxe-threat-nft$vm}
CHAINS=(ingress_from_pods pod_interface redirect_sandboxes input_from_sandboxes forward_sandboxes output_to_sandboxes)
mkdir -p "$STATE"

chains() { # node: the chains as nft lists them, stateless
  local c
  for c in "${CHAINS[@]}"; do docker exec "$1" nft -s list chain inet boxe "$c"; done
}

counts() { # node: each chain's number of rules
  local c
  for c in "${CHAINS[@]}"; do
    printf '%s=%s ' "$c" "$(docker exec "$1" nft -a list chain inet boxe "$c" | grep -c -v -e 'chain .* { # handle' -e '^table' -e '^\s*}' -e 'type .* hook' )"
  done
}

handle() { # node chain pattern: the handle of the one rule matching pattern
  local hs
  hs=$(docker exec "$1" nft -a list chain inet boxe "$2" | grep -F -- "$3" | sed -nE 's/.*# handle ([0-9]+)$/\1/p')
  if [[ $(wc -w <<<"$hs") -ne 1 ]]; then
    echo "nft.sh: $1 chain $2: want one rule matching '$3', found handles '$hs'" >&2
    return 1
  fi
  echo "$hs"
}

agent_off() { # node...: keep boxe-node off these nodes, wait until it is gone
  local values n
  values=$(printf '"%s",' "$@"); values="[${values%,}]"
  kubectl --context "$CTX" -n boxe-system patch ds boxe-node --type=json -p \
    "[{\"op\":\"add\",\"path\":\"/spec/template/spec/affinity\",\"value\":{\"nodeAffinity\":{\"requiredDuringSchedulingIgnoredDuringExecution\":{\"nodeSelectorTerms\":[{\"matchExpressions\":[{\"key\":\"kubernetes.io/hostname\",\"operator\":\"NotIn\",\"values\":$values}]}]}}}}]" >/dev/null
  for n in "$@"; do
    local deadline=$((SECONDS + 120))
    while [[ -n "$(kubectl --context "$CTX" -n boxe-system get pods -l app.kubernetes.io/name=boxe-node --field-selector "spec.nodeName=$n" -o name)" ]]; do
      ((SECONDS > deadline)) && { echo "nft.sh: boxe-node still on $n after 120 s" >&2; return 1; }
      sleep 1
    done
  done
}

agent_on() { # let boxe-node back on every node
  kubectl --context "$CTX" -n boxe-system patch ds boxe-node --type=json -p '[{"op":"remove","path":"/spec/template/spec/affinity"}]' >/dev/null 2>&1 || true
  kubectl --context "$CTX" -n boxe-system rollout status ds/boxe-node --timeout=180s
}

agent_ready() { # node
  kubectl --context "$CTX" -n boxe-system get pods -l app.kubernetes.io/name=boxe-node \
    --field-selector "spec.nodeName=$1" -o jsonpath='{.items[*].status.containerStatuses[*].ready}' | grep -qx true
}

open1() { # node, with boxe-node off it and its snapshot taken
  local n=$1 spec before
  before=$(counts "$n")
  for spec in "redirect_sandboxes|@tunnel_port" "pod_interface|\"sandbox non-tcp, non-dns\"" \
    "input_from_sandboxes|\"sandbox to node, not via redirect\"" \
    "forward_sandboxes|\"forward from sandbox\"" "forward_sandboxes|\"forward to sandbox\""; do
    local chain=${spec%%|*} pat=${spec#*|} h
    h=$(handle "$n" "$chain" "$pat")
    docker exec "$n" nft replace rule inet boxe "$chain" handle "$h" counter
    echo "nft.sh: $n: $chain rule $pat (handle $h) replaced by a bare counter"
  done
  if [[ "$(counts "$n")" != "$before" ]]; then
    echo "nft.sh: $n: a chain changed its rule count ($before -> $(counts "$n"))" >&2
    return 1
  fi
}

restore1() {
  local n=$1 snap="$STATE/$1.chains"
  if [[ ! -e "$snap" ]]; then
    echo "nft.sh: $n: no snapshot, nothing was opened"
    return 0
  fi
  local deadline=$((SECONDS + 120))
  until diff -q <(chains "$n" 2>/dev/null) "$snap" >/dev/null; do
    if ((SECONDS > deadline)); then
      echo "nft.sh: $n: the rule set was NOT restored within 120 s. Diff:" >&2
      diff <(chains "$n" 2>&1) "$snap" >&2 || true
      echo "nft.sh: repair by hand: make sure boxe-node runs on $n (it rebuilds a table it does not own)" >&2
      return 1
    fi
    sleep 1
  done
  local tbl
  tbl=$(docker exec "$n" nft list table inet boxe)
  if ! grep -q 'flags owner,persist' <<<"$tbl"; then
    echo "nft.sh: $n: the rebuilt table is not owned by boxe-node" >&2
    return 1
  fi
  until ! kubectl --context "$CTX" get node "$n" -o jsonpath='{.spec.taints[*].key}' | grep -qw boxe.dev/not-enforcing; do
    if ((SECONDS > deadline)); then
      echo "nft.sh: $n: rule set restored but the boxe.dev/not-enforcing taint is still on" >&2
      return 1
    fi
    sleep 1
  done
  rm -f "$snap"
  echo "nft.sh: $n: rule set restored (all ${#CHAINS[@]} chains as before), taint off"
}

cmd=${1:-}; shift || true
case "$cmd" in
open)
  for n in "$@"; do
    [[ -e "$STATE/$n.chains" ]] && { echo "nft.sh: $STATE/$n.chains exists: an earlier open of $n was not restored; run: $0 restore $n" >&2; exit 1; }
    agent_ready "$n" || { echo "nft.sh: boxe-node is not ready on $n; refusing" >&2; exit 1; }
  done
  for n in "$@"; do chains "$n" >"$STATE/$n.chains.tmp" && mv "$STATE/$n.chains.tmp" "$STATE/$n.chains"; done
  agent_off "$@"
  for n in "$@"; do open1 "$n"; done ;;
restore)
  agent_on
  rc=0
  for n in "$@"; do restore1 "$n" || rc=1; done
  exit $rc ;;
*)
  sed -n '2,/^set -euo/p' "$0" | sed '$d' >&2
  exit 2 ;;
esac
