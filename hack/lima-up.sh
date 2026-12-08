#!/usr/bin/env bash
# Start (or reuse) the Lima VM $VM (default boxe): rootful Docker with nested
# virtualisation, so kind nodes inside it can open /dev/kvm. Idempotent.
#
# Size: 6 CPUs, 18 GiB for every VM (boxe, and a second gate's, e.g.
# VM=boxe2). BOXE_LIMA_* override.
# Careful: an existing VM whose CPUs or memory differ is stopped and resized.
set -euo pipefail

# BOXE_DOCKER=host (hack/env.sh): the host's own Docker runs kind, with no VM.
# The host must offer what this script sets up in a VM: /dev/kvm, the huge
# pages and the inotify limits (.github/workflows/e2e.yaml sets them on a runner).
if [ "${BOXE_DOCKER:-vm}" = host ]; then
  echo "BOXE_DOCKER=host: no Lima VM"
  exit 0
fi

NAME="${VM:-${BOXE_LIMA_NAME:-boxe}}"
CPUS="${BOXE_LIMA_CPUS:-6}"
MEMORY="${BOXE_LIMA_MEMORY:-18}"
DISK="${BOXE_LIMA_DISK:-100}"

if ! command -v limactl >/dev/null; then
  echo "limactl not found: brew install lima" >&2
  exit 1
fi

status="$(limactl list --format '{{.Status}}' "$NAME" 2>/dev/null || true)"

# Resize an existing VM whose CPU or memory differs from what is asked for.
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
# or virtio interrupts in L2 microVMs stall (see Substrate docs/dev/microvm-local.md).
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
  echo "Setting kvm-arm.vgic_v3_group1_trap=1 on the VM kernel and restarting the VM"
  limactl shell "$NAME" sudo tee /etc/default/grub.d/99-vgic-trap.cfg >/dev/null <<'CFG'
GRUB_CMDLINE_LINUX_DEFAULT="${GRUB_CMDLINE_LINUX_DEFAULT:-} kvm-arm.vgic_v3_group1_trap=1"
CFG
  limactl shell "$NAME" sudo update-grub
  limactl stop "$NAME"
  limactl start --tty=false "$NAME"
fi

# Kata guests are backed by 2 MB huge pages on this setup (deploy/kata/values.yaml).
# The pool is the VM's memory less 8 GiB, so 18 GiB gives 5120 x 2 MB =
# 10 GiB, shared by all guests. Each guest takes 1 GiB plus its pod's memory
# limit; a full gate peaks at about 8.8 GiB, and ran out at 6 GiB. The 8 GiB
# are for the VM's kernel, Docker, the three kind nodes and the platform's
# pods, which use about 3.2 GiB; but Kubernetes subtracts the pool from each
# node's schedulable memory, and with 4 GiB left pods did not schedule.
HUGEPAGES="${BOXE_LIMA_HUGEPAGES:-$(( (MEMORY - 8) * 512 ))}"
limactl shell "$NAME" sudo sh -c "echo vm.nr_hugepages=$HUGEPAGES > /etc/sysctl.d/90-boxe-hugepages.conf && sysctl -q -p /etc/sysctl.d/90-boxe-hugepages.conf"
limactl shell "$NAME" grep -E 'HugePages_(Total|Free)' /proc/meminfo

# kind nodes and the pods in them share the VM's inotify limits; the default of
# 128 instances runs out (envoy --mode validate failed). kind recommends these.
limactl shell "$NAME" sudo sh -c 'printf "fs.inotify.max_user_instances=512\nfs.inotify.max_user_watches=524288\n" > /etc/sysctl.d/91-boxe-inotify.conf && sysctl -q -p /etc/sysctl.d/91-boxe-inotify.conf'

limactl shell "$NAME" test -c /dev/kvm || { echo "/dev/kvm missing in VM $NAME" >&2; exit 1; }
echo "Lima VM $NAME is running with /dev/kvm. Run: eval \"\$(hack/env.sh)\""
