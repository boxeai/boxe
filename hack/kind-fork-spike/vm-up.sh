#!/usr/bin/env bash
# Start (or reuse) a dedicated Lima VM for the Firecracker kind-fork spike.
# Refuses boxe and boxe2 so the main cluster VMs are never altered.
set -euo pipefail

if [ "${BOXE_SPIKE_HOST:-0}" = 1 ] || [ "$(uname -s)" = Linux ]; then
  echo "Running directly on Linux host; no Lima VM needed."
  exit 0
fi

NAME="${SPIKE_VM:-boxe-fc-spike}"
CPUS="${SPIKE_VM_CPUS:-6}"
MEMORY="${SPIKE_VM_MEMORY:-18}"
DISK="${SPIKE_VM_DISK:-100}"

case "$NAME" in
  boxe|boxe2)
    echo "Refusing to use $NAME for spike; set SPIKE_VM to a dedicated VM (default: boxe-fc-spike)." >&2
    exit 1
    ;;
esac

if ! command -v limactl >/dev/null; then
  echo "limactl not found: brew install lima" >&2
  exit 1
fi

status="$(limactl list --format '{{.Status}}' "$NAME" 2>/dev/null || true)"
if [ -n "$status" ]; then
  have="$(limactl list --format '{{.CPUs}} {{.Memory}}' "$NAME")"
  want="$CPUS $(( MEMORY * 1024 * 1024 * 1024 ))"
  if [ "$have" != "$want" ]; then
    echo "Resizing Lima VM $NAME to $CPUS CPUs, ${MEMORY} GiB"
    [ "$status" = Running ] && limactl stop "$NAME"
    limactl edit --tty=false --cpus="$CPUS" --memory="$MEMORY" "$NAME"
    status=Stopped
  fi
fi

case "$status" in
  Running) ;;
  Stopped) limactl start --tty=false "$NAME" ;;
  "")
    limactl start --tty=false --name="$NAME" template:docker-rootful \
      --cpus="$CPUS" --memory="$MEMORY" --disk="$DISK" --nested-virt
    ;;
  *) echo "Lima VM $NAME is in state $status" >&2; exit 1 ;;
esac

# arm64 hosts with guest kernels >= 6.19 need L1 KVM to trap Group 1 EOI writes,
# or virtio interrupts in L2 microVMs stall (matches hack/lima-up.sh).
needs_trap() {
  # shellcheck disable=SC2016 # expanded inside the VM
  limactl shell "$NAME" bash -c '
    [ "$(uname -m)" = aarch64 ] || exit 1
    v=$(uname -r | cut -d. -f1-2); maj=${v%%.*}; min=${v#*.}
    [ "$maj" -gt 6 ] || { [ "$maj" -eq 6 ] && [ "$min" -ge 19 ]; }'
}
has_trap() {
  limactl shell "$NAME" grep -q 'kvm-arm.vgic_v3_group1_trap=1' /proc/cmdline
}
if needs_trap && ! has_trap; then
  echo "Setting kvm-arm.vgic_v3_group1_trap=1 on $NAME and restarting"
  limactl shell "$NAME" sudo tee /etc/default/grub.d/99-vgic-trap.cfg >/dev/null <<'CFG'
GRUB_CMDLINE_LINUX_DEFAULT="${GRUB_CMDLINE_LINUX_DEFAULT:-} kvm-arm.vgic_v3_group1_trap=1"
CFG
  limactl shell "$NAME" sudo update-grub
  limactl stop "$NAME"
  limactl start --tty=false "$NAME"
fi

# 4K hugetlbfs is off (required for page-cache-shared Firecracker clones), while
# THP=always lets L1 KVM back anonymous Guest RAM with 2 MB pages under nested virt.
limactl shell "$NAME" sudo sysctl -w vm.nr_hugepages=0 >/dev/null
limactl shell "$NAME" bash -c 'echo always | sudo tee /sys/kernel/mm/transparent_hugepage/enabled >/dev/null'
limactl shell "$NAME" test -c /dev/kvm || { echo "/dev/kvm missing in VM $NAME" >&2; exit 1; }
echo "Spike Lima VM $NAME is ready with /dev/kvm."
