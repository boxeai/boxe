#!/usr/bin/env bash
# Run the Days 1-3 Firecracker + dockerd + kind snapshot/fork spike.
#
# On bare-metal Linux (x86_64): runs directly on the host (requires root/sudo
# and /dev/kvm). Defaults: 8192 MiB RAM, 4 vCPUs, 50 restore iters, 5 clones.
#
# On macOS: creates/uses dedicated Lima arm64 VM "boxe-fc-spike" (never touches
# boxe/boxe2) and runs functional smoke validation (3072 MiB, 2 vCPUs, 10 iters).
set -euo pipefail

D="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$D/../.." && pwd)"
SPIKE_WORKDIR="${SPIKE_WORKDIR:-/var/lib/fc-spike}"
REPORT_JSON="${SPIKE_REPORT_JSON:-/tmp/fc-spike-report.json}"

if [ "$(uname -s)" = Darwin ]; then
  VM_NAME="${SPIKE_VM:-boxe-fc-spike}"
  "$D/vm-up.sh"

  echo "==> Syncing spike sources into Lima VM $VM_NAME"
  tar -C "$ROOT" -cf - go.mod go.sum hack/kind-fork-spike \
    | limactl shell "$VM_NAME" bash -c 'rm -rf /tmp/boxe-fc-spike-src && mkdir -p /tmp/boxe-fc-spike-src && tar -C /tmp/boxe-fc-spike-src -xf -'

  args_q=""
  for a in "$@"; do
    args_q+=" $(printf '%q' "$a")"
  done
  vm_report="/tmp/fc-spike-vm-report.json"
  limactl shell "$VM_NAME" bash -c "cd /tmp/boxe-fc-spike-src && SPIKE_WORKDIR='$SPIKE_WORKDIR' SPIKE_REPORT_JSON='$vm_report' ./hack/kind-fork-spike/run.sh$args_q"
  limactl shell "$VM_NAME" cat "$vm_report" > "$REPORT_JSON"
  echo "Report saved locally to $REPORT_JSON"
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  exec sudo --preserve-env=SPIKE_WORKDIR,SPIKE_REPORT_JSON,FC_VERSION,KERNEL_VERSION,FORCE_REBUILD,KIND_VERSION,KUBECTL_VERSION "$0" "$@"
fi

export PATH="/usr/local/go/bin:$PATH"

"$D/setup-host.sh"
"$D/build-kernel.sh"
"$D/build-rootfs.sh"

echo "==> Building fc-spike host runner"
(cd "$ROOT" && go build -o "$SPIKE_WORKDIR/bin/fc-spike" ./hack/kind-fork-spike/fc-spike)

echo "==> Running fc-spike"
"$SPIKE_WORKDIR/bin/fc-spike" --workdir "$SPIKE_WORKDIR" --report-json "$REPORT_JSON" "$@"
