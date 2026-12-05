#!/usr/bin/env bash
# Envoy egress spike: run Envoy, the toy ext_proc and minter, and the test origins on
# the boxe Lima VM's Docker, then drive them with the client.
#   run.sh up       build, generate PKI, start everything
#   run.sh test     run the client
#   run.sh logs     show Envoy, ext_proc and minter logs
#   run.sh down     remove the containers and network
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
eval "$("$HERE/../env.sh")"
ENVOY_IMAGE="envoyproxy/envoy:v1.39.5"   # Substrate's pin (cmd/dataplane/envoy/Dockerfile)
NET=boxe-p06-net
IMG=boxe-p06-spike:dev

case "${1:-}" in
  up)
    (cd "$HERE" && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o bin/spike ./cmd/spike)
    (cd "$HERE" && go run ./cmd/spike gen run)
    docker build -q -t "$IMG" -f "$HERE/Dockerfile" "$HERE/bin" >/dev/null
    docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
    docker run --rm -v "$HERE/envoy.yaml:/etc/envoy/envoy.yaml:ro" -v "$HERE/run:/pki:ro" "$ENVOY_IMAGE" \
      envoy --mode validate -c /etc/envoy/envoy.yaml --log-level warn
    for c in boxe-p06-extproc boxe-p06-minter boxe-p06-origin boxe-p06-envoy; do docker rm -f "$c" >/dev/null 2>&1 || true; done
    docker run -d --name boxe-p06-extproc --network "$NET" "$IMG" extproc >/dev/null
    docker run -d --name boxe-p06-minter --network "$NET" -v "$HERE/run:/pki:ro" "$IMG" minter -pki /pki >/dev/null
    docker run -d --name boxe-p06-origin --network "$NET" -v "$HERE/run:/pki:ro" -u 0 \
      --network-alias api.test --network-alias pass.test --network-alias plain.test --network-alias deny.test --network-alias a.wild.test \
      "$IMG" upstream -pki /pki >/dev/null
    docker run -d --name boxe-p06-envoy --network "$NET" -v "$HERE/envoy.yaml:/etc/envoy/envoy.yaml:ro" -v "$HERE/run:/pki:ro" \
      "$ENVOY_IMAGE" envoy -c /etc/envoy/envoy.yaml --log-level warn >/dev/null
    sleep 2
    docker ps --filter name=boxe-p06- --format '{{.Names}} {{.Status}}'
    ;;
  test)
    docker run --rm --network "$NET" -v "$HERE/run:/pki:ro" "$IMG" client -pki /pki -gateway boxe-p06-envoy:8443
    ;;
  logs)
    for c in boxe-p06-envoy boxe-p06-extproc boxe-p06-minter boxe-p06-origin; do echo "=== $c"; docker logs "$c" 2>&1 | tail -"${2:-40}"; done
    ;;
  down)
    for c in boxe-p06-extproc boxe-p06-minter boxe-p06-origin boxe-p06-envoy; do docker rm -f "$c" >/dev/null 2>&1 || true; done
    docker network rm "$NET" >/dev/null 2>&1 || true
    ;;
  *) echo "usage: $0 up|test|logs|down" >&2; exit 1 ;;
esac
