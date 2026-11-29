#!/usr/bin/env bash
# P5.1 threat matrix (docs/threat-matrix.md): the "fails without its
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
# <ID>.base.log and <ID>.mutated.log. The exit status is non-zero if any
# mutation did not apply, its baseline failed, or its tests still passed.
set -euo pipefail
cd "$(dirname "$0")/.."

# id|file|package|test regexp|what is removed
MUTATIONS=(
  "uid-check|internal/egress/authn.go|./internal/egress|^TestAuthenticate|the Egress Gateway's Sandbox UID and pod UID checks against the live objects (tunnel steps 6, 9 and the UIDs of 11)"
  "node-check|internal/identity/server.go|./internal/identity|^TestChecks$|boxe-identity's check that the pod runs on the calling boxe-node's node"
  "secret-label|internal/credprovider/k8s.go|./internal/credprovider|^TestFetchSecret$|the k8s provider's boxe.dev/credential label check (D11), kept after the grant table"
  "secret-namespace|internal/credprovider/k8s.go|./internal/credprovider|^TestFetchSecret$|the k8s provider's grant table (D91, which replaced the same-namespace rule): an ungranted namespace is read"
  "host-sni|internal/egress/extproc.go|./internal/egress|^TestRequests$|the Egress Gateway's inner Host against server name check (host_sni_mismatch)"
  "dial-by-name|deploy/boxe/boxe-egress.yaml|./internal/egress|^TestUpstreamsDialledByName$|the re-origination cluster's dynamic forward proxy (dial the policed name), replaced by the Guest's original destination"
  "routes|internal/policy/route.go|./internal/policy|^Test|the route match: a request no route allows is allowed"
  "canonical-path|internal/policy/route.go|./internal/policy|^Test|the canonical-path check: an ambiguous path is matched as sent"
  "dns-coverage|internal/dnsrelay/relay.go|./internal/dnsrelay|^Test|the DNS relay's coverage decision: every name is answered"
  "ingress-default-deny|internal/ingresspolicy/ingresspolicy.go|./internal/ingresspolicy|^Test|ingress default deny: a Sandbox no IngressPolicy selects admits every Caller"
  "trace-connect|internal/policy/route.go|./internal/policy|^TestCredentialSlotRefusesTraceAndConnect$|D59: TRACE and CONNECT refused on a credential slot even with routes omitted"
  "pod-runtime-class|deploy/boxe/boxe-sandbox-pod.yaml|./internal/sandboxpod|^TestSandboxPodPolicy$|P5.10: admission's allowed-RuntimeClass rule on Sandbox pods"
  "pod-token|deploy/boxe/boxe-sandbox-pod.yaml|./internal/sandboxpod|^TestSandboxPodPolicy$|P5.10: admission's automountServiceAccountToken: false rule on Sandbox pods"
  "pod-probes|deploy/boxe/boxe-sandbox-pod.yaml|./internal/sandboxpod|^TestSandboxPodPolicy$|P5.10: admission's exec-only probe rule on Sandbox pods"
  "node-runtime-class|internal/nodeagent/reconcile.go|./internal/nodeagent|^TestRuntimeClassNotAllowed$|P5.10: boxe-node's refusal to register a Sandbox pod off the allowed RuntimeClasses"
  "identity-runtime-class|internal/identity/server.go|./internal/identity|^TestChecks$|P5.10: boxe-identity's refusal to certify a Sandbox pod off the allowed RuntimeClasses"
)

# old and new text of each mutation (literal; old must occur exactly once).
old_new() {
  case "$1" in
  uid-check)
    OLD=$'\tif string(sbx.UID) != id.SandboxUID {\n\t\treturn nil, &Refusal{Status: 403, Reason: ReasonSandboxUIDMismatch, Peer: peer}\n\t}'
    NEW=$'\t_ = sbx'
    OLD2=$'\tif string(pod.UID) != id.PodUID {\n\t\treturn nil, &Refusal{Status: 403, Reason: ReasonPodUIDMismatch, Peer: peer}\n\t}'
    NEW2=''
    OLD3=$'\t\tstring(b.SandboxUID) != id.SandboxUID || string(b.PodUID) != id.PodUID || b.SPIFFEID != v.SPIFFEID.String() {'
    NEW3=$'\t\tb.SPIFFEID != v.SPIFFEID.String() {'
    ;;
  node-check)
    OLD=$'\tif pod.Spec.NodeName == "" || pod.Spec.NodeName != node {'
    NEW=$'\tif false {' ;;
  secret-label)
    OLD=$'\tif sec.Labels[EnabledLabel] != "true" {'
    NEW=$'\tif false {' ;;
  secret-namespace)
    OLD=$'\tcase !allowed:'
    NEW=$'\tcase !allowed && false:' ;;
  host-sni)
    OLD=$'\tif tls && norm != strings.TrimSuffix(sni, ".") {'
    NEW=$'\tif false {' ;;
  dial-by-name)
    OLD=$'      - name: egress_forward_proxy\n        lb_policy: CLUSTER_PROVIDED'
    NEW=$'      - name: egress_forward_proxy\n        type: ORIGINAL_DST\n        lb_policy: CLUSTER_PROVIDED' ;;
  routes)
    OLD=$'\treturn deny(ReasonNoMatchingRoute, nil)\n}\n\n// neverCredentialed'
    NEW=$'\treturn Decision{Verdict: Inspect, Reason: ReasonAllowed, Rule: &first, Credential: s.alts[0].cred, Audit: s.isAudit}\n}\n\n// neverCredentialed' ;;
  canonical-path)
    OLD=$'\tpath, err := pathmatch.Canonicalize(r.Path)\n\tif err != nil {'
    NEW=$'\tpath, err := r.Path, error(nil)\n\tif err != nil {' ;;
  dns-coverage)
    OLD=$'\td := pol.DecideName(qr.q.Name.String())\n'
    NEW=$'\td := pol.DecideName(qr.q.Name.String())\n\td.Reason, d.Verdict = policy.ReasonAllowed, policy.Inspect\n' ;;
  ingress-default-deny)
    OLD=$'\treturn deny(ReasonNoPolicy)\n}'
    NEW=$'\treturn Decision{Allowed: true, Reason: ReasonAllowed, Rule: &RuleRef{}}\n}' ;;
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
  node-runtime-class)
    OLD=$'\t\tcase b.State.HasIdentity() && !sandboxpod.RuntimeClassAllowed(pod, r.SandboxRuntimeClasses):'
    NEW=$'\t\tcase false:' ;;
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
tmp=$(mktemp -d "${TMPDIR:-/tmp}/boxe-mutation.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

failed=0
for m in "${MUTATIONS[@]}"; do
  IFS='|' read -r id file pkg run what <<<"$m"
  if ((${#want[@]})) && [[ " ${want[*]} " != *" $id "* ]]; then continue; fi
  echo "=== $id: removes $what"
  rm -rf "$tmp/src" && mkdir -p "$tmp/src"
  git ls-files -z -co --exclude-standard | rsync -a --from0 --files-from=- ./ "$tmp/src/"
  OLD2='' NEW2='' OLD3='' NEW3=''
  old_new "$id"
  base=$( (cd "$tmp/src" && go test -count=1 -run "$run" "$pkg") 2>&1) || {
    echo "$base" | tail -20
    echo "FAIL $id: the unmodified tests do not pass"; failed=1; continue
  }
  [[ -n "$logdir" ]] && echo "$base" >"$logdir/$id.base.log"
  echo "    baseline: $(echo "$base" | tail -1)"
  if ! replace "$tmp/src/$file" "$OLD" "$NEW" ||
    { [[ -n "$OLD2" ]] && ! replace "$tmp/src/$file" "$OLD2" "$NEW2"; } ||
    { [[ -n "$OLD3" ]] && ! replace "$tmp/src/$file" "$OLD3" "$NEW3"; }; then
    echo "FAIL $id: mutation did not apply"; failed=1; continue
  fi
  echo "    mutated $file:"
  (cd "$tmp/src" && diff -u <(cd "$OLDPWD" && cat "$file") "$file" | sed -n '3,$p' | grep '^[-+]' | sed 's/^/      /') || true
  set +e
  out=$( (cd "$tmp/src" && go test -count=1 -run "$run" "$pkg") 2>&1)
  rc=$?
  set -e
  [[ -n "$logdir" ]] && echo "$out" >"$logdir/$id.mutated.log"
  if ((rc == 0)); then
    echo "$out" | tail -5
    echo "FAIL $id: the tests still pass without the mitigation"; failed=1; continue
  fi
  if grep -q -e '\[build failed\]' -e '\[setup failed\]' <<<"$out" || ! grep -q -- '--- FAIL' <<<"$out"; then
    echo "$out" | tail -20
    echo "FAIL $id: the mutated tree does not build or no test failed"; failed=1; continue
  fi
  echo "    red: $(grep -c -- '--- FAIL' <<<"$out") failing (sub)tests, first ones:"
  grep -- '--- FAIL' <<<"$out" | head -6 | sed 's/^ */      /'
  grep -m3 -E '^\s+[a-z_]+_test\.go:[0-9]+:' <<<"$out" | sed 's/^ */      /' || true
  echo "ok  $id"
done
exit $failed
