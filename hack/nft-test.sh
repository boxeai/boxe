#!/usr/bin/env bash
# Run internal/enforce's kernel tests in a throwaway network namespace on a
# kind node, so they never touch the node's own rule set.
#   hack/nft-test.sh [NODE]     default NODE: boxe-worker
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"
NODE="${1:-boxe-worker}"
ARCH="$(go env GOARCH)"
BIN="$(mktemp -d)/enforce.test"
CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go test -c -o "$BIN" "$ROOT/internal/enforce"
docker exec -i "$NODE" sh -c 'cat > /root/enforce.test && chmod +x /root/enforce.test' < "$BIN"
ns="boxe-nfttest-$$"
docker exec "$NODE" sh -c "ip netns add $ns && trap 'ip netns del $ns; rm -f /root/enforce.test' EXIT && \
  ip netns exec $ns env BOXE_NFT_TEST=1 /root/enforce.test -test.v -test.count=1"
