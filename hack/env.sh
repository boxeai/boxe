#!/usr/bin/env bash
# Print the DOCKER_HOST export for the boxe Lima VM. Usage: eval "$(hack/env.sh)"
set -euo pipefail
NAME="${BOXE_LIMA_NAME:-boxe}"
dir="$(limactl list --format '{{.Dir}}' "$NAME")"
echo "export DOCKER_HOST=unix://${dir}/sock/docker.sock"
