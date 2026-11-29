#!/usr/bin/env bash
# Delete the kind cluster "boxe" from the Lima VM $VM (default boxe). Leaves
# the VM running.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"
kind delete cluster --name boxe
