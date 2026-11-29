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
# FUZZLOGDIR, if set, also gets each target's output in <pkg>-<Name>.log.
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

# Killed (INT, TERM, HUP), the run stops: the current go test and its
# workers are killed and no further target starts. It also stops before
# the next target, or within seconds during one, once the process that
# started it has gone.
parent=$PPID
child=
# killtree sends TERM to a process and all its descendants (go test, the
# test binary, its fuzz workers), children first.
killtree() {
  local c
  for c in $(pgrep -P "$1" 2>/dev/null); do killtree "$c"; done
  kill -TERM "$1" 2>/dev/null || true
}
stop() {
  trap - INT TERM HUP
  if [ -n "$child" ]; then
    killtree "$child"
    wait "$child" 2>/dev/null || true
  fi
  echo "fuzz run stopped" >&2
  exit 130
}
trap stop INT TERM HUP
# The watchdog stops the run within seconds of the parent's death, even
# one that could not signal (SIGKILL).
( while kill -0 "$parent" 2>/dev/null; do sleep 5; done; kill -TERM $$ 2>/dev/null ) &
watchdog=$!
trap 'kill $watchdog 2>/dev/null || true' EXIT

failed=()
for t in "${selected[@]}"; do
  if ! kill -0 "$parent" 2>/dev/null || [ "$(ps -o ppid= -p $$ | tr -d ' ')" != "$parent" ]; then
    echo "parent $parent is gone; not starting $t" >&2
    exit 130
  fi
  pkg=${t%%:*} name=${t##*:}
  log=/dev/null
  if [ -n "${FUZZLOGDIR:-}" ]; then
    mkdir -p "$FUZZLOGDIR"
    log=$FUZZLOGDIR/$(echo "$t" | tr '/:' '--').log
  fi
  echo "=== fuzz $pkg $name ($FUZZTIME, $FUZZPARALLEL workers) start $(date -u +%FT%TZ)" | tee "$log"
  # In the background and waited for, so a signal is handled at once.
  go test "./$pkg" -run '^$' -fuzz "^${name}\$" -fuzztime "$FUZZTIME" -parallel "$FUZZPARALLEL" \
    > >(tee -a "$log") 2>&1 &
  child=$!
  rc=0
  wait "$child" || rc=$?
  child=
  echo "=== exit $rc end $(date -u +%FT%TZ)" | tee -a "$log"
  if [ "$rc" -ne 0 ]; then
    failed+=("$t")
  fi
done
if [ ${#failed[@]} -gt 0 ]; then
  printf 'FAILED: %s\n' "${failed[@]}" >&2
  exit 1
fi
echo "all ${#selected[@]} fuzz targets passed"
