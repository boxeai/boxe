#!/usr/bin/env bash
# Tear down the local Firecracker Lima VM (boxe-fc-local) and its kubeconfig.
set -euo pipefail

NAME="${BOXE_FC_LOCAL_VM:-boxe-fc-local}"
limactl delete -f "${NAME}" 2>/dev/null || true
rm -f "${HOME}/.kube/${NAME}.config"
echo "Deleted local Firecracker VM ${NAME}."
