#!/usr/bin/env bash
# The nightly verdict: make gate-full GATE_TIMING=production on origin/main,
# every e2e suite on the production timings, on VM boxe.
#
#   hack/nightly-gate.sh             run it now
#   hack/nightly-gate.sh --install   run it every night at 02:30 (a launchd
#                                    agent for this user, this checkout)
#   hack/nightly-gate.sh --uninstall stop running it
#
# It runs in its own worktree (../boxe-nightly beside this checkout,
# detached at origin/main), takes the cluster lock (waiting up to two hours
# for a session's run), and keeps the Mac awake while it runs. It does not
# start a stopped VM: a VM someone stopped stays stopped, and the night is
# logged as skipped. Logs: ~/Library/Logs/boxe-nightly/<date>.log, the last
# line "nightly <commit>: PASS|FAIL|SKIP ...". A launchd job that missed its
# hour while the Mac slept runs when it wakes.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LABEL=dev.boxe.nightly-gate
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOGDIR="$HOME/Library/Logs/boxe-nightly"
WT="$(dirname "$ROOT")/boxe-nightly"

case "${1:-}" in
--install)
  mkdir -p "$LOGDIR" "$(dirname "$PLIST")"
  cat >"$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>$ROOT/hack/nightly-gate.sh</string></array>
  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>2</integer><key>Minute</key><integer>30</integer></dict>
  <key>EnvironmentVariables</key><dict>
    <key>PATH</key><string>$PATH</string>
    <key>HOME</key><string>$HOME</string>
  </dict>
  <key>StandardOutPath</key><string>$LOGDIR/launchd.log</string>
  <key>StandardErrorPath</key><string>$LOGDIR/launchd.log</string>
</dict>
</plist>
EOF
  launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
  launchctl bootstrap "gui/$(id -u)" "$PLIST"
  echo "installed $LABEL: hack/nightly-gate.sh at 02:30 every night; logs in $LOGDIR"
  exit 0
  ;;
--uninstall)
  launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
  rm -f "$PLIST"
  echo "uninstalled $LABEL"
  exit 0
  ;;
"") ;;
*) echo "usage: $0 [--install|--uninstall]" >&2; exit 2 ;;
esac

mkdir -p "$LOGDIR"
LOG="$LOGDIR/$(date +%Y-%m-%d).log"
exec >>"$LOG" 2>&1
echo "== $(date -u +%FT%TZ) nightly gate"

git -C "$ROOT" fetch -q origin main
if [ -d "$WT" ]; then
  git -C "$WT" checkout -q --detach origin/main
else
  git -C "$ROOT" worktree add -q --detach "$WT" origin/main
fi
commit="$(git -C "$WT" rev-parse --short HEAD)"

if [ "$(limactl list --format '{{.Status}}' boxe 2>/dev/null)" != Running ]; then
  echo "nightly $commit: SKIP (VM boxe is not running)"
  exit 0
fi

cd "$WT"
eval "$(hack/env.sh)"
start=$(date +%s)
rc=0
caffeinate -i env BOXE_LOCK_WAIT=7200 hack/cluster-lock.sh run nightly make gate-full GATE_TIMING=production || rc=$?
mins=$(( ($(date +%s) - start) / 60 ))
if [ "$rc" = 0 ]; then
  echo "nightly $commit: PASS in $mins min"
else
  failed="$(grep -E '^--- FAIL: Test[A-Za-z0-9]+ ' "$LOG" | awk '{print $3}' | sort -u | tr '\n' ' ')"
  echo "nightly $commit: FAIL (exit $rc) in $mins min: ${failed:-see the log}"
fi
find "$LOGDIR" -name '20*.log' -mtime +14 -delete
exit "$rc"
