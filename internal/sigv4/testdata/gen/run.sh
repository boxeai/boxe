#!/usr/bin/env bash
# Regenerate the SDK round-trip fixtures in ../sdk/ by running each generator
# in a container with a pinned toolchain and pinned SDK versions:
#
#   go/      aws-sdk-go-v2      (go.mod, go.sum)
#   python/  botocore           (requirements.txt)
#   js/      AWS SDK for JS v3  (package.json, package-lock.json)
#
# Usage, from anywhere: internal/sigv4/testdata/gen/run.sh [go|python|js]...
# Needs Docker; on the boxe Lima VM run `eval "$(hack/env.sh)"` first. The
# sources go in over stdin (tar), so nothing is mounted from the host.
# No network access is needed beyond fetching the pinned packages: every
# generator captures its requests in-process and never sends them.
set -euo pipefail
cd "$(dirname "$0")"
export COPYFILE_DISABLE=1 # no macOS xattrs in the tar streams

GO_IMAGE=golang:1.27.3-alpine
PYTHON_IMAGE=python:3.13-alpine
# Debian, not Alpine, for node: musl's resolver gets SERVFAIL for
# registry.npmjs.org through the Lima VM's DNS forwarder.
NODE_IMAGE=node:24-bookworm-slim

gen_go() {
	tar c -C go . | docker run --rm -i -e GOFLAGS=-mod=readonly -e GOTOOLCHAIN=local "$GO_IMAGE" \
		sh -c 'mkdir /w && tar x -C /w && cd /w && go run .'
}

gen_python() {
	tar c -C python . | docker run --rm -i "$PYTHON_IMAGE" \
		sh -c 'mkdir /w && tar x -C /w && cd /w &&
			pip install -q --no-cache-dir --root-user-action=ignore --disable-pip-version-check -r requirements.txt >&2 &&
			python -I gen.py'
}

gen_js() {
	tar c -C js gen.mjs package.json package-lock.json | docker run --rm -i "$NODE_IMAGE" \
		sh -c 'mkdir /w && tar x -C /w && cd /w && npm ci --silent --no-audit --no-fund >&2 && node gen.mjs'
}

targets=("$@")
[ ${#targets[@]} -gt 0 ] || targets=(go python js)
for t in "${targets[@]}"; do
	out="../sdk/$t.json"
	"gen_$t" >"$out.tmp"
	mv "$out.tmp" "$out"
	echo "wrote internal/sigv4/testdata/sdk/$t.json"
done
