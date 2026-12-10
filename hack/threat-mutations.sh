#!/usr/bin/env bash
# Threat matrix (docs/security.md): the "fails without its
# mitigation" run for every mitigation that lives in Go code or in a
# manifest that a running component reads at start, and so cannot be taken
# away on the live cluster without rebuilding or redeploying a component.
#
# For each mutation: copy the working tree (tracked and untracked, not
# ignored) into a scratch directory, run the guarding unit tests there
# unmodified (they must pass), apply the one mutation that removes the
# mitigation (a literal replacement that must match exactly once), run the
# same tests again, and require them to fail with a test failure, not a
# build error. The working tree itself is never modified.
#
#   hack/threat-mutations.sh            every mutation
#   hack/threat-mutations.sh ID...      only these
#   hack/threat-mutations.sh -list      the IDs
#
# THREAT_MUTATION_LOG, if set, is a directory that gets each run's output as
# <ID>.base.log and <ID>.mutated.log. THREAT_MUTATION_JOBS (default 4) controls
# how many mutations run concurrently; set to 1 for sequential output. The exit
# status is non-zero if any mutation did not apply, its baseline failed, or its
# tests still passed.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD

# id|file|package|test regexp|what is removed
MUTATIONS=(
  "uid-check|internal/egress/authn.go|./internal/egress|^TestAuthenticate|the Egress Gateway's pod UID check against the live pod"
  "source-ip-check|internal/egress/authn.go|./internal/egress|^TestAuthenticate|the Egress Gateway's source IP check against pod.Status.PodIP"
  "secret-namespace|internal/credprovider/k8s.go|./internal/credprovider|^TestFetchSecret$|the k8s provider's namespace-policy check before any read: an ungranted namespace's Secret is read"
  "host-sni|internal/egress/extproc.go|./internal/egress|^TestRequests$|the Egress Gateway's inner Host against server name check (host_sni_mismatch)"
  "ssrf-block|internal/egress/extproc.go|./internal/egress|^TestRequests$|the Egress Gateway's SSRF check refusing loopback, IMDS, and localhost even under wildcard rules"
  "dial-by-name|deploy/charts/boxe/envoy/boxe-egress/envoy.yaml|./internal/egress|^TestUpstreamsDialledByName$|the re-origination cluster's dynamic forward proxy (dial the policed name), replaced by the Guest's original destination"
  "routes|internal/policy/route.go|./internal/policy|^Test|the route match: a request no route allows is allowed"
  "canonical-path|internal/policy/route.go|./internal/policy|^Test|the canonical-path check: an ambiguous path is matched as sent"
  "dns-coverage|internal/dnsrelay/relay.go|./internal/dnsrelay|^Test|the DNS relay's coverage decision: every name is answered"
  "trace-connect|internal/policy/route.go|./internal/policy|^TestCredentialSlotRefusesTraceAndConnect$|TRACE and CONNECT refused on a credential slot even with routes omitted"
  "pod-runtime-class|deploy/charts/boxe/templates/boxe-sandbox-pod.yaml|./internal/sandboxpod|^TestSandboxPodPolicy$|admission's allowed-RuntimeClass rule on Sandbox pods"
  "pod-token|deploy/charts/boxe/templates/boxe-sandbox-pod.yaml|./internal/sandboxpod|^TestSandboxPodPolicy$|admission's automountServiceAccountToken: false rule on Sandbox pods"
  "pod-probes|deploy/charts/boxe/templates/boxe-sandbox-pod.yaml|./internal/sandboxpod|^TestSandboxPodPolicy$|admission's exec-only probe rule on Sandbox pods"
  "class-own-labels|deploy/charts/boxe/templates/boxe-sandbox-class.yaml|./internal/sandboxreconcile|^TestClassOwnLabelGuard$|admission's guard on a class's own boxe.ai/ labels on a Sandbox pod"
  "settings-trust-domain|deploy/charts/boxe/templates/boxe-install-settings.yaml|./internal/sandboxreconcile|^TestInstallSettingsGuard$|admission's refusal to change the install's trust domain"
  "egress-runtime-class|internal/egress/authn.go|./internal/egress|^TestAuthenticate|boxe-egress's refusal of a Sandbox pod off the allowed RuntimeClasses"
  "identity-runtime-class|internal/identity/token.go|./internal/identity|^TestMintSandboxToken|boxe-identity's refusal to mint a Sandbox Token for a pod off the allowed RuntimeClasses"
)

# old and new text of each mutation (literal; old must occur exactly once).
old_new() {
  case "$1" in
  uid-check)
    OLD=$'\tif string(pod.UID) != tok.PodUID {\n\t\treturn nil, &Refusal{Status: 403, Reason: ReasonPodUIDMismatch}\n\t}'
    NEW=$'\t_ = tok.PodUID' ;;
  source-ip-check)
    OLD=$'\tif err != nil || !podIP.Is4() || !sourceIP.IsValid() || sourceIP.Unmap() != podIP.Unmap() {'
    NEW=$'\tif false && (err != nil || !podIP.Is4() || !sourceIP.IsValid() || sourceIP.Unmap() != podIP.Unmap()) {' ;;
  secret-namespace)
    OLD=$'\tif !s.policy.Allowed(sbxNS, secretNS) {'
    NEW=$'\tif false && !s.policy.Allowed(sbxNS, secretNS) {' ;;
  host-sni)
    OLD=$'\tif tls && norm != strings.TrimSuffix(sni, ".") {'
    NEW=$'\tif false {' ;;
  ssrf-block)
    OLD=$'\tif isBlockedUpstreamHost(norm) {'
    NEW=$'\tif false {' ;;
  dial-by-name)
    OLD=$'  - name: egress_forward_proxy\n    lb_policy: CLUSTER_PROVIDED'
    NEW=$'  - name: egress_forward_proxy\n    type: ORIGINAL_DST\n    lb_policy: CLUSTER_PROVIDED' ;;
  routes)
    OLD=$'\treturn deny(ReasonNoMatchingRoute, nil)\n}\n\n// neverCredentialed'
    NEW=$'\treturn Decision{Verdict: Inspect, Reason: ReasonAllowed, Rule: &first, Credential: s.alts[0].cred, Audit: s.isAudit}\n}\n\n// neverCredentialed' ;;
  canonical-path)
    OLD=$'\tpath, err := pathmatch.Canonicalize(r.Path)\n\tif err != nil {'
    NEW=$'\tpath, err := r.Path, error(nil)\n\tif err != nil {' ;;
  dns-coverage)
    OLD=$'\td := pol.DecideName(qr.q.Name.String())\n'
    NEW=$'\td := pol.DecideName(qr.q.Name.String())\n\td.Reason, d.Verdict = policy.ReasonAllowed, policy.Inspect\n' ;;
  trace-connect)
    OLD=$'\tif s.alts[0].cred != nil && neverCredentialed(r.Method) {'
    NEW=$'\tif false {' ;;
  pod-runtime-class)
    OLD=$'  - expression: variables.runtimeClass != \'\' && variables.runtimeClass in variables.allowed\n'
    NEW=$'  - expression: "true"\n' ;;
  pod-token)
    OLD=$'  - expression: object.spec.?automountServiceAccountToken.orValue(true) == false\n'
    NEW=$'  - expression: "true"\n' ;;
  pod-probes)
    OLD=$'  - expression: size(variables.badProbes) == 0\n'
    NEW=$'  - expression: "true"\n' ;;
  class-own-labels)
    OLD=$'      size(variables.newClassLabels) == 0 ||'
    NEW=$'      true ||' ;;
  settings-trust-domain)
    OLD=$'      object.data[\'trustDomain\'] == oldObject.data[\'trustDomain\'])'
    NEW=$'      true)' ;;
  egress-runtime-class)
    OLD=$'\tif !sandboxpod.RuntimeClassAllowed(pod, a.AllowedRuntimeClasses) {'
    NEW=$'\tif false {' ;;
  identity-runtime-class)
    OLD=$'\tif !sandboxpod.RuntimeClassAllowed(pod, s.runtimeClasses) {'
    NEW=$'\tif false {' ;;
  *) echo "unknown mutation $1" >&2; return 1 ;;
  esac
}

replace() { # file old new
  python3 -I -c '
import sys
p, o, n = sys.argv[1:]
s = open(p).read()
c = s.count(o)
if c != 1:
    sys.exit("%s: the text to mutate occurs %d times, want 1" % (p, c))
open(p, "w").write(s.replace(o, n))
' "$@"
}

if [[ "${1:-}" == "-list" ]]; then
  for m in "${MUTATIONS[@]}"; do IFS='|' read -r id _ _ _ what <<<"$m"; echo "$id: $what"; done
  exit 0
fi

want=("$@")
logdir=${THREAT_MUTATION_LOG:-}
[[ -n "$logdir" ]] && mkdir -p "$logdir"
jobs=${THREAT_MUTATION_JOBS:-4}
if ! [[ "$jobs" =~ ^[1-9][0-9]*$ ]]; then
  echo "THREAT_MUTATION_JOBS must be a positive integer, got: $jobs" >&2
  exit 1
fi
tmp=$(mktemp -d "${TMPDIR:-/tmp}/boxe-mutation.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/base" "$tmp/jobs"
git ls-files -z -co --exclude-standard | rsync -a --from0 --files-from=- ./ "$tmp/base/"

run_one() {
  local id=$1 file=$2 pkg=$3 run=$4 what=$5
  local src="$tmp/jobs/$id/src"
  echo "=== $id: removes $what"
  mkdir -p "$src"
  rsync -a "$tmp/base/" "$src/"
  local OLD='' NEW='' OLD2='' NEW2='' OLD3='' NEW3=''
  old_new "$id"
  # Tests that read the install read the chart as make render renders it.
  local base
  base=$( (cd "$src" && make -s render && go test -count=1 -run "$run" "$pkg") 2>&1) || {
    echo "$base" | tail -20
    echo "FAIL $id: the unmodified tests do not pass"
    return 1
  }
  [[ -n "$logdir" ]] && echo "$base" >"$logdir/$id.base.log"
  echo "    baseline: $(echo "$base" | tail -1)"
  if ! replace "$src/$file" "$OLD" "$NEW" ||
    { [[ -n "$OLD2" ]] && ! replace "$src/$file" "$OLD2" "$NEW2"; } ||
    { [[ -n "$OLD3" ]] && ! replace "$src/$file" "$OLD3" "$NEW3"; }; then
    echo "FAIL $id: mutation did not apply"
    return 1
  fi
  echo "    mutated $file:"
  diff -u "$ROOT/$file" "$src/$file" | sed -n '3,$p' | grep '^[-+]' | sed 's/^/      /' || true
  local out rc
  set +e
  out=$( (cd "$src" && make -s render && go test -count=1 -run "$run" "$pkg") 2>&1)
  rc=$?
  set -e
  [[ -n "$logdir" ]] && echo "$out" >"$logdir/$id.mutated.log"
  if ((rc == 0)); then
    echo "$out" | tail -5
    echo "FAIL $id: the tests still pass without the mitigation"
    return 1
  fi
  if grep -q -e '\[build failed\]' -e '\[setup failed\]' <<<"$out" || ! grep -q -- '--- FAIL' <<<"$out"; then
    echo "$out" | tail -20
    echo "FAIL $id: the mutated tree does not build or no test failed"
    return 1
  fi
  echo "    red: $(grep -c -- '--- FAIL' <<<"$out") failing (sub)tests, first ones:"
  grep -- '--- FAIL' <<<"$out" | head -6 | sed 's/^ */      /'
  grep -m3 -E '^\s+[a-z_]+_test\.go:[0-9]+:' <<<"$out" | sed 's/^ */      /' || true
  echo "ok  $id"
}

ids=()
active_jobs=()
for m in "${MUTATIONS[@]}"; do
  IFS='|' read -r id file pkg run what <<<"$m"
  if ((${#want[@]})) && [[ " ${want[*]} " != *" $id "* ]]; then continue; fi
  ids+=("$id")
  while ((${#active_jobs[@]} >= jobs)); do
    next_jobs=()
    for entry in "${active_jobs[@]}"; do
      jid=${entry%%:*}
      jpid=${entry##*:}
      if [[ -f "$tmp/jobs/$jid.done" ]]; then
        wait "$jpid" || true
      else
        next_jobs+=("$entry")
      fi
    done
    active_jobs=("${next_jobs[@]+"${next_jobs[@]}"}")
    ((${#active_jobs[@]} >= jobs)) && sleep 0.2
  done
  (
    trap 'touch "$tmp/jobs/'"$id"'.done"' EXIT
    if ! run_one "$id" "$file" "$pkg" "$run" "$what" >"$tmp/jobs/$id.out" 2>&1; then
      touch "$tmp/jobs/$id.fail"
    fi
  ) &
  active_jobs+=("$id:$!")
done
wait

failed=0
for id in "${ids[@]}"; do
  cat "$tmp/jobs/$id.out"
  if [[ -f "$tmp/jobs/$id.fail" ]]; then
    failed=1
  fi
done
exit $failed
