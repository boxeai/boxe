#!/usr/bin/env bash
# The host-wide lock on one VM's kind cluster: whoever runs `make gate` (or
# anything else that owns the cluster) holds it. One lock per VM, so two gates
# on two VMs run at once:
#   VM=boxe (default)   /tmp/boxe-cluster.lock      (the original path)
#   VM=boxe2            /tmp/boxe-cluster-boxe2.lock
# A lock is a directory made with mkdir (atomic), holding a file "owner":
# "<label> <UTC time> pid <pid>".
#
#   hack/cluster-lock.sh path               print this VM's lock path
#   hack/cluster-lock.sh status             print its owner, or "free"
#   hack/cluster-lock.sh run LABEL CMD...   take the lock, run CMD, release it
#                                           (EXIT trap); if it is held, wait up
#                                           to BOXE_LOCK_WAIT seconds (default
#                                           0), then fail with status 75
set -euo pipefail
VM="${VM:-${BOXE_LIMA_NAME:-boxe}}"
if [ "$VM" = boxe ]; then LOCK=/tmp/boxe-cluster.lock; else LOCK="/tmp/boxe-cluster-$VM.lock"; fi

case "${1:-}" in
  path) echo "$LOCK" ;;
  status) cat "$LOCK/owner" 2>/dev/null || echo free ;;
  run)
    [ $# -ge 3 ] || { echo "usage: $0 run LABEL CMD..." >&2; exit 2; }
    label=$2; shift 2
    deadline=$(( $(date +%s) + ${BOXE_LOCK_WAIT:-0} ))
    until mkdir "$LOCK" 2>/dev/null; do
      if [ "$(date +%s)" -ge "$deadline" ]; then
        echo "$LOCK is held: $(cat "$LOCK/owner" 2>/dev/null || echo '(no owner file)')" >&2
        exit 75
      fi
      sleep 10
    done
    trap 'rm -rf "$LOCK"' EXIT
    echo "$label $(date -u +%Y-%m-%dT%H:%M:%SZ) pid $$" > "$LOCK/owner"
    BOXE_CLUSTER_LOCKED=1 "$@"
    ;;
  *) echo "usage: $0 path|status|run LABEL CMD..." >&2; exit 2 ;;
esac
