#!/usr/bin/env bash
# Runs every native Go fuzz target of the module, one after another, each for
# FUZZTIME (default 60s) with FUZZPARALLEL workers (default 2).
#
#   hack/fuzz.sh                  run every target
#   hack/fuzz.sh PATTERN...       run the targets whose "pkg:Name" contains a PATTERN
#                                 (a PATTERN with a ":" must equal it)
#   hack/fuzz.sh -list            print the targets, one "pkg:Name" per line
#   hack/fuzz.sh -list-json       print them as a JSON array (the CI matrix)
#
# A target is a func Fuzz* in a *_test.go file under api/, cmd/ or internal/
# (hack/ holds other modules). A crash leaves its input in the package's
# testdata/fuzz/<Name>/; commit it as a regression once the bug is fixed.
# The exit status is non-zero if any target failed; the rest still run.
set -euo pipefail
cd "$(dirname "$0")/.."

FUZZTIME=${FUZZTIME:-60s}
FUZZPARALLEL=${FUZZPARALLEL:-2}

targets() {
  find api cmd internal -name '*_test.go' -print0 |
    xargs -0 grep -H -o '^func Fuzz[A-Za-z0-9_]*' |
    sed -E 's#^(.*)/[^/]*_test\.go:func (Fuzz[A-Za-z0-9_]*)$#\1:\2#' | sort -u
}

case "${1:-}" in
-list) targets; exit 0 ;;
-list-json)
  targets | awk 'BEGIN { printf "[" } { printf "%s\"%s\"", (NR > 1 ? "," : ""), $0 } END { print "]" }'
  exit 0 ;;
esac

selected=()
while IFS= read -r t; do
  if [ $# -eq 0 ]; then selected+=("$t"); continue; fi
  for p in "$@"; do
    if [[ "$p" == *:* && "$t" == "$p" || "$p" != *:* && "$t" == *"$p"* ]]; then selected+=("$t"); break; fi
  done
done < <(targets)
if [ ${#selected[@]} -eq 0 ]; then
  echo "no fuzz target matches: $*" >&2
  exit 1
fi

failed=()
for t in "${selected[@]}"; do
  pkg=${t%%:*} name=${t##*:}
  echo "=== fuzz $pkg $name ($FUZZTIME, $FUZZPARALLEL workers)"
  if ! go test "./$pkg" -run '^$' -fuzz "^${name}\$" -fuzztime "$FUZZTIME" -parallel "$FUZZPARALLEL"; then
    failed+=("$t")
  fi
done
if [ ${#failed[@]} -gt 0 ]; then
  printf 'FAILED: %s\n' "${failed[@]}" >&2
  exit 1
fi
echo "all ${#selected[@]} fuzz targets passed"
