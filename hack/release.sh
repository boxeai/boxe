#!/usr/bin/env bash
# Build and publish a boxe release: the boxe server image and the Guest base
# image for linux/amd64 and linux/arm64, and the boxe chart, to one OCI
# registry; and build boxectl for Linux and macOS, for the GitHub release.
#
#   hack/release.sh [--dry-run] VERSION
#
# VERSION is a semantic version, with or without a leading v (tag v1.2.3
# releases 1.2.3). Build metadata (+...) is refused: OCI tags cannot hold it.
#
# Everything goes under one registry path, RELEASE_REGISTRY, by default
# ghcr.io/<owner>/boxe with <owner> the GitHub owner of this repository
# ($GITHUB_REPOSITORY_OWNER in Actions, else the origin remote):
#
#   <registry>/boxe:<version>          cmd/boxe (all server components + forwarder)
#   <registry>/sandbox-base:<version>  images/sandbox-base
#   <registry>/charts/boxe:<version>   the chart: helm install oci://<registry>/charts/boxe
#
# boxectl, the client CLI, is not an image: it is built for linux and darwin,
# amd64 and arm64, into bin/release/<version>/boxectl/ as
# boxectl_<version>_<os>_<arch> with their SHA-256 sums in
# boxectl_<version>_checksums.txt (.github/workflows/release.yaml attaches
# them to the GitHub release and signs the checksums with cosign).
#
# The packaged chart has version and appVersion set to the version, and its
# image.registry default set to the registry, so its default images are the
# ones this release built. Before anything is pushed the packaged chart is
# linted and rendered, and every boxe image it renders must be one this
# release builds, and every component image one it renders.
#
# --dry-run builds every image for every platform (into the build cache
# only), packages and checks the chart, and pushes nothing. Without it the
# images are pushed with SLSA provenance and an SBOM attached, then the
# chart, and the tree must be clean. The pushed digests are written to
# bin/release/<version>/digests.txt, one <repository>@<digest> per line, for
# signing (.github/workflows/release.yaml signs them with cosign).
#
# Needs docker buildx with a builder that builds for every platform (the
# sandbox base image runs RUN steps, so the foreign one needs QEMU binfmt),
# helm, jq, and for a push, docker and helm logged in to the registry.
#
# Other variables: RELEASE_PLATFORMS (default linux/amd64,linux/arm64),
# HELM (default helm), MAKE (default make).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

die() { echo "release: $*" >&2; exit 1; }

dry_run=false
if [ "${1:-}" = --dry-run ]; then dry_run=true; shift; fi
[ $# -eq 1 ] || { echo "usage: $0 [--dry-run] VERSION" >&2; exit 2; }

SEMVER='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
version="${1#v}"
[[ "$version" =~ $SEMVER ]] || die "version '$1' is not a semantic version (MAJOR.MINOR.PATCH[-PRERELEASE], optional leading v)"

HELM="${HELM:-helm}"
MAKE="${MAKE:-make}"
PLATFORMS="${RELEASE_PLATFORMS:-linux/amd64,linux/arm64}"

# The GitHub owner and repository: from Actions, else from the origin remote.
repo="${GITHUB_REPOSITORY:-}"
if [ -z "$repo" ]; then
  url="$(git remote get-url origin 2>/dev/null || true)"
  repo="$(printf '%s\n' "$url" | sed -nE 's#^(https://|ssh://git@|git@)github\.com[:/]([^/]+/[^/]+)$#\2#p')"
  repo="${repo%.git}"
fi
owner="${GITHUB_REPOSITORY_OWNER:-${repo%%/*}}"
if [ -z "${RELEASE_REGISTRY:-}" ]; then
  [ -n "$owner" ] || die "cannot tell the GitHub owner from the origin remote; set RELEASE_REGISTRY"
  RELEASE_REGISTRY="ghcr.io/$(printf '%s' "$owner" | tr '[:upper:]' '[:lower:]')/boxe"
fi
REGISTRY="${RELEASE_REGISTRY%/}"
source_url="${repo:+https://github.com/$repo}"
revision="$(git rev-parse HEAD)"

if ! $dry_run && [ -n "$(git status --porcelain)" ]; then
  die "the tree has uncommitted changes; a release is built from a commit"
fi
for t in docker "$HELM" jq go sha256sum; do command -v "$t" >/dev/null || die "$t is needed"; done
docker buildx version >/dev/null 2>&1 || die "docker buildx is needed"

# The component images: every cmd/ binary but boxectl, as in the Makefile.
components=()
for d in cmd/*/; do
  c="$(basename "$d")"
  [ "$c" = boxectl ] || components+=("$c")
done
arches=()
IFS=, read -r -a plats <<<"$PLATFORMS"
for p in "${plats[@]}"; do
  case "$p" in linux/*) arches+=("${p#linux/}") ;; *) die "platform $p is not linux/<arch>" ;; esac
done

OUT="bin/release/$version"
rm -rf "$OUT"
mkdir -p "$OUT"
echo "release $version to $REGISTRY ($PLATFORMS)$($dry_run && echo ', dry run: nothing is pushed')"

# 1. The chart, packaged and checked before any image is built.
stage="$OUT/chart"
mkdir -p "$stage"
cp -R deploy/charts/boxe "$stage/"
values="$stage/boxe/values.yaml"
awk -v reg="$REGISTRY" '
  /^image:/ { inimage = 1; print; next }
  inimage && /^  registry: / { print "  registry: " reg; done = 1; inimage = 0; next }
  /^[^ #]/ { inimage = 0 }
  { print }
  END { if (!done) exit 1 }
' "$values" >"$values.new" || die "no image.registry line in the chart's values.yaml"
mv "$values.new" "$values"
"$HELM" package "$stage/boxe" --version "$version" --app-version "$version" -d "$OUT" >/dev/null
chart="$OUT/boxe-$version.tgz"
[ -f "$chart" ] || die "helm package left no $chart"
"$HELM" lint --strict --namespace boxe-system "$chart" >/dev/null || die "helm lint --strict of the packaged chart failed"

shown="$("$HELM" show chart "$chart")"
grep -qx "version: $version" <<<"$shown" || die "packaged chart's version is not $version"
grep -qx "appVersion: $version" <<<"$shown" || die "packaged chart's appVersion is not $version"

# Every boxe image the chart renders by default is one this release builds,
# and every component image is rendered; Envoy (envoy.image) is the only
# other image.
"$HELM" template boxe "$chart" --namespace boxe-system \
  | sed -nE \
      -e 's/^[[:space:]]*(- )?image:[[:space:]]*"?([^"[:space:]]+)"?[[:space:]]*$/\2/p' \
      -e 's/^[[:space:]]*- --forwarder-image="?([^"[:space:]]+)"?[[:space:]]*$/\1/p' \
  | sort -u >"$OUT/chart-images.txt"
envoy="$("$HELM" show values "$chart" | sed -nE 's/^  image: "?(envoyproxy\/[^"[:space:]]+)"?$/\1/p')"
[ -n "$envoy" ] || die "no envoy.image in the packaged chart's values"
for c in "${components[@]}"; do echo "$REGISTRY/$c:$version"; done | sort -u >"$OUT/component-images.txt"
grep -vxF "$envoy" "$OUT/chart-images.txt" >"$OUT/chart-boxe-images.txt" || true
if ! diff -u "$OUT/component-images.txt" "$OUT/chart-boxe-images.txt" >"$OUT/images.diff"; then
  cat "$OUT/images.diff" >&2
  die "the packaged chart's images (+) differ from the images this release builds (-)"
fi
echo "chart $chart: version and appVersion $version, renders ${#components[@]} component image(s) at $REGISTRY/<name>:$version"

# 2. The binaries for every architecture, with the version stamped in.
for a in "${arches[@]}"; do
  "$MAKE" --no-print-directory build ARCH="$a" VERSION="$version" >/dev/null
done

# boxectl for the machines people run it on. -trimpath keeps the build
# directory out of the binaries, so the same commit gives the same files.
ldflags="-s -w -X github.com/boxeai/boxe/internal/version.Version=$version"
mkdir -p "$OUT/boxectl"
for os in linux darwin; do
  for a in amd64 arm64; do
    CGO_ENABLED=0 GOOS="$os" GOARCH="$a" go build -trimpath -ldflags "$ldflags" \
      -o "$OUT/boxectl/boxectl_${version}_${os}_$a" ./cmd/boxectl
  done
done
(cd "$OUT/boxectl" && sha256sum boxectl_"${version}"_*_* >"boxectl_${version}_checksums.txt")
echo "boxectl $version built for linux and darwin, amd64 and arm64, in $OUT/boxectl"

# 3. The images. A dry run builds into the build cache only.
if $dry_run; then
  output=(--output type=cacheonly)
else
  output=(--push --provenance=mode=max --sbom=true)
fi
labels=(--label "org.opencontainers.image.version=$version" --label "org.opencontainers.image.revision=$revision")
[ -z "$source_url" ] || labels+=(--label "org.opencontainers.image.source=$source_url")
: >"$OUT/digests.txt"
build() { # build NAME CONTEXT [docker buildx args...]
  local name="$1" context="$2"; shift 2
  local ref="$REGISTRY/$name:$version" meta="$OUT/metadata-$name.json"
  docker buildx build --quiet --platform "$PLATFORMS" "${labels[@]}" "${output[@]}" \
    --metadata-file "$meta" -t "$ref" "$@" "$context" >/dev/null
  if $dry_run; then
    echo "image $ref built"
  else
    local digest
    digest="$(jq -r '."containerimage.digest" // empty' "$meta")"
    [ -n "$digest" ] || die "no digest for $ref in $meta"
    echo "$REGISTRY/$name@$digest" >>"$OUT/digests.txt"
    echo "image $ref pushed ($digest)"
  fi
}
for c in "${components[@]}"; do
  build "$c" bin -f Dockerfile.release --build-arg CMD="$c"
done
build sandbox-base images/sandbox-base

# 4. The chart, once every image it names is in the registry.
if $dry_run; then
  echo "dry run: pushed nothing; would push $chart to oci://$REGISTRY/charts"
  exit 0
fi
pushed="$("$HELM" push "$chart" "oci://$REGISTRY/charts" 2>&1)" || { echo "$pushed" >&2; die "helm push failed"; }
digest="$(sed -nE 's/^Digest: (sha256:[0-9a-f]+)$/\1/p' <<<"$pushed")"
[ -n "$digest" ] || { echo "$pushed" >&2; die "no digest in helm push's output"; }
echo "$REGISTRY/charts/boxe@$digest" >>"$OUT/digests.txt"
echo "chart oci://$REGISTRY/charts/boxe:$version pushed ($digest)"
echo "digests in $OUT/digests.txt"
