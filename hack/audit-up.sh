#!/usr/bin/env bash
# The kind test cluster's API server audit log. Idempotent.
#
#   hack/audit-up.sh          write deploy/kind/audit-policy.yaml to
#                             boxe-control-plane and add --audit-policy-file
#                             and --audit-log-path to the kube-apiserver
#                             static pod (restarts the API server once),
#                             and restarts it again whenever the policy changes
#   hack/audit-up.sh --down   remove exactly those lines again
#
# What changes on boxe-control-plane, exactly:
#   /etc/kubernetes/boxe-audit/policy.yaml          new
#   /var/log/boxe-audit/audit.log                   written by the API server
#   /etc/kubernetes/manifests/kube-apiserver.yaml   lines added, each tagged
#     - --audit-policy-file=/etc/kubernetes/boxe-audit/policy.yaml
#     - --audit-log-path=/var/log/boxe-audit/audit.log
#     - --audit-log-maxsize=50 and --audit-log-maxbackup=2
#     two volumeMounts and two hostPath volumes (boxe-audit-policy, boxe-audit-log)
# It leaves every other line alone, so it composes with hack/oidc-up.sh.
# The policy logs only writes to boxe Sandboxes and SandboxClaims, at
# Metadata level: who did what, never a body.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"
CTX=kind-boxe
NODE=boxe-control-plane
DIR=/etc/kubernetes/boxe-audit
LOGDIR=/var/log/boxe-audit
MANIFEST=/etc/kubernetes/manifests/kube-apiserver.yaml
K="kubectl --context $CTX"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

wait_apiserver() {
  for _ in $(seq 1 90); do
    if $K get --raw /readyz >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  echo "kube-apiserver not ready after 180 s" >&2
  return 1
}

wait_cilium() {
  if ! $K -n kube-system get ds cilium >/dev/null 2>&1; then
    return 0
  fi
  for _ in $(seq 1 36); do
    if $K -n kube-system exec ds/cilium -c cilium-agent -- cilium-dbg status --brief >/dev/null 2>&1; then
      return 0
    fi
    sleep 5
  done
  echo "cilium-agent did not reconnect to kube-apiserver after 180 s" >&2
  return 1
}

docker cp "$NODE:$MANIFEST" "$TMP/kube-apiserver.yaml"
cp "$TMP/kube-apiserver.yaml" "$TMP/kube-apiserver.orig.yaml"

if [ "${1:-}" = "--down" ]; then
  python3 - "$TMP/kube-apiserver.yaml" > "$TMP/new.yaml" <<'PY'
import sys
lines = open(sys.argv[1]).read().split("\n")
out, skip = [], 0
for l in lines:
    if skip:
        skip -= 1
        continue
    if l.startswith("    - --audit-"):
        continue
    if l in ("    - mountPath: /etc/kubernetes/boxe-audit", "    - mountPath: /var/log/boxe-audit"):
        skip = 1
        continue
    out.append(l)
# volumes: drop the hostPath entries whose name is boxe-audit-*
res, i = [], 0
while i < len(out):
    if out[i] == "  - hostPath:" and i + 3 < len(out) and out[i + 3].startswith("    name: boxe-audit-"):
        i += 4
        continue
    res.append(out[i])
    i += 1
print("\n".join(res), end="")
PY
  if cmp -s "$TMP/new.yaml" "$TMP/kube-apiserver.yaml"; then
    echo "no audit flags; nothing to do"
    exit 0
  fi
  docker cp "$TMP/new.yaml" "$NODE:$MANIFEST"
  echo "kube-apiserver manifest restored; waiting for it"
  sleep 15
  wait_apiserver
  exit 0
fi

docker exec "$NODE" mkdir -p "$DIR" "$LOGDIR"
docker cp "$NODE:$DIR/policy.yaml" "$TMP/policy.old.yaml" 2>/dev/null || : > "$TMP/policy.old.yaml"
docker cp "$ROOT/deploy/kind/audit-policy.yaml" "$NODE:$DIR/policy.yaml"
echo "wrote $NODE:$DIR/policy.yaml"
if grep -q -- "--audit-policy-file=" "$TMP/kube-apiserver.yaml"; then
  if cmp -s "$TMP/policy.old.yaml" "$ROOT/deploy/kind/audit-policy.yaml"; then
    echo "kube-apiserver already has an audit log with this policy"
    exit 0
  fi
  # The API server reads the policy file only at start: restart it. The
  # kubelet starts the static pod's container again.
  echo "audit policy changed; restarting kube-apiserver"
  docker exec "$NODE" sh -c 'crictl ps --name kube-apiserver -q | xargs -r crictl stop' >/dev/null
  sleep 15
  wait_apiserver
  wait_cilium
  exit 0
fi
python3 - "$TMP/kube-apiserver.yaml" "$DIR" "$LOGDIR" > "$TMP/new.yaml" <<'PY'
import sys
path, d, logd = sys.argv[1:]
lines = open(path).read().split("\n")
out, done = [], set()
for l in lines:
    out.append(l)
    if l == "    - kube-apiserver" and "flag" not in done:
        out += ["    - --audit-policy-file=" + d + "/policy.yaml", "    - --audit-log-path=" + logd + "/audit.log",
                "    - --audit-log-maxsize=50", "    - --audit-log-maxbackup=2"]
        done.add("flag")
    elif l == "    volumeMounts:" and "mount" not in done:
        out += ["    - mountPath: " + d, "      name: boxe-audit-policy", "      readOnly: true",
                "    - mountPath: " + logd, "      name: boxe-audit-log"]
        done.add("mount")
    elif l == "  volumes:" and "volume" not in done:
        out += ["  - hostPath:", "      path: " + d, "      type: DirectoryOrCreate", "    name: boxe-audit-policy",
                "  - hostPath:", "      path: " + logd, "      type: DirectoryOrCreate", "    name: boxe-audit-log"]
        done.add("volume")
if done != {"flag", "mount", "volume"}:
    sys.exit("unexpected kube-apiserver manifest layout: " + ",".join(sorted(done)))
print("\n".join(out), end="")
PY
docker cp "$TMP/new.yaml" "$NODE:$MANIFEST"
echo "kube-apiserver manifest updated; waiting for the restart"
sleep 15
if ! wait_apiserver; then
  echo "reverting" >&2
  docker cp "$TMP/kube-apiserver.orig.yaml" "$NODE:$MANIFEST"
  sleep 10
  wait_apiserver
  exit 1
fi
wait_cilium
echo "audit log at $NODE:$LOGDIR/audit.log"
