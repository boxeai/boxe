#!/usr/bin/env bash
# Print the exports for one boxe Lima VM. Usage: eval "$(hack/env.sh)"
#
# VM picks the Lima VM (default boxe; BOXE_LIMA_NAME is the older name for
# it). Every VM runs its own Docker and its own kind cluster named "boxe",
# whose kubectl context is always kind-boxe, so each VM other than boxe keeps
# its kubeconfig in its own file, ~/.kube/boxe-$VM.config, and the exports
# carry VM too: a shell set up for boxe2 stays on boxe2. VM=boxe prints
# DOCKER_HOST only, as before, and leaves KUBECONFIG alone; it refuses a
# KUBECONFIG that names another VM's file (a shell set up for that VM).
#
# Output: one "export NAME=value" line per variable (the e2e tests parse it).
set -euo pipefail
VM="${VM:-${BOXE_LIMA_NAME:-boxe}}"
if [ "$VM" = boxe ] && [[ "${KUBECONFIG:-}" == */.kube/boxe-*.config ]]; then
  echo "hack/env.sh: VM=boxe but KUBECONFIG=$KUBECONFIG is another VM's; unset one of them" >&2
  exit 1
fi
dir="$(limactl list --format '{{.Dir}}' "$VM")"
echo "export DOCKER_HOST=unix://${dir}/sock/docker.sock"
if [ "$VM" != boxe ]; then
  echo "export VM=$VM"
  echo "export KUBECONFIG=$HOME/.kube/boxe-$VM.config"
fi
