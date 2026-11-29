#!/usr/bin/env bash
# The kind test cluster's OIDC provider and the API server's trust in it
# (P4.5, D2). Idempotent.
#
#   hack/oidc-up.sh          build and load image boxe/e2e-oidc:dev, create
#                            the provider's material once (Secret
#                            boxe-test-oidc/oidc-idp, never replaced), deploy
#                            deploy/kind/oidc-idp.yaml, write
#                            deploy/kind/oidc-authentication.yaml (with the
#                            CA) to boxe-control-plane and add
#                            --authentication-config to the kube-apiserver
#                            static pod (a backup of the manifest is kept in
#                            /etc/kubernetes/boxe-authn/, outside the
#                            kubelet's manifest directory)
#   hack/oidc-up.sh --down   restore the API server's manifest from that
#                            backup (the provider itself is left running)
#
# What changes on boxe-control-plane, exactly:
#   /etc/kubernetes/boxe-authn/authentication.yaml     new
#   /etc/kubernetes/boxe-authn/kube-apiserver.yaml.orig new (backup)
#   /etc/kubernetes/manifests/kube-apiserver.yaml      three lines added:
#     - --authentication-config=/etc/kubernetes/boxe-authn/authentication.yaml
#     volumeMounts: {mountPath: /etc/kubernetes/boxe-authn, name: boxe-authn, readOnly: true}
#     volumes: {hostPath: {path: /etc/kubernetes/boxe-authn, type: DirectoryOrCreate}, name: boxe-authn}
# kind creates clusters with no --oidc-* flags, which structured
# authentication would conflict with. Only adding the flag restarts the API
# server (the kubelet sees the manifest change); later edits of the
# configuration file are re-read live.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
eval "$("$ROOT/hack/env.sh")"
CTX=kind-boxe
NODE=boxe-control-plane
NS=boxe-test-oidc
IP=10.96.250.10
DIR=/etc/kubernetes/boxe-authn
MANIFEST=/etc/kubernetes/manifests/kube-apiserver.yaml
FLAG="--authentication-config=$DIR/authentication.yaml"
K="kubectl --context $CTX"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

wait_apiserver() {
  for _ in $(seq 1 90); do
    if $K get --raw /readyz >/dev/null 2>&1; then
      $K get nodes
      return 0
    fi
    sleep 2
  done
  echo "kube-apiserver not ready after 180 s" >&2
  return 1
}

if [ "${1:-}" = "--down" ]; then
  if docker exec "$NODE" test -f "$DIR/kube-apiserver.yaml.orig"; then
    docker exec "$NODE" cp "$DIR/kube-apiserver.yaml.orig" "$MANIFEST"
    echo "kube-apiserver manifest restored; waiting for it"
    sleep 10
    wait_apiserver
  else
    echo "no backup at $NODE:$DIR/kube-apiserver.yaml.orig; nothing to restore"
  fi
  exit 0
fi

# The image.
ARCH="$(go env GOARCH)"
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -o "$TMP/e2e-oidc" ./test/e2e/people/oidc)
docker build -q --build-arg CMD=e2e-oidc -t boxe/e2e-oidc:dev -f "$ROOT/Dockerfile" "$TMP" >/dev/null
kind load docker-image boxe/e2e-oidc:dev --name boxe >/dev/null
echo "image boxe/e2e-oidc:dev loaded"

# The provider's material, once.
$K apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Namespace
metadata: {name: $NS}
EOF
if ! $K -n "$NS" get secret oidc-idp >/dev/null 2>&1; then
  (cd "$ROOT" && go run ./test/e2e/people/oidc gen -dir "$TMP/m" -ip "$IP")
  $K -n "$NS" create secret generic oidc-idp \
    $(for f in ca.crt tls.crt tls.key signing.pem client-secret config.json; do printf -- '--from-file=%s=%s ' "$f" "$TMP/m/$f"; done) >/dev/null
  echo "secret $NS/oidc-idp created"
fi
$K apply -f "$ROOT/deploy/kind/oidc-idp.yaml"
$K -n "$NS" rollout restart deploy/oidc-idp >/dev/null
$K -n "$NS" rollout status deploy/oidc-idp --timeout=120s

# The API server's configuration.
$K -n "$NS" get secret oidc-idp -o jsonpath='{.data.ca\.crt}' | base64 -d > "$TMP/ca.crt"
python3 - "$ROOT/deploy/kind/oidc-authentication.yaml" "$TMP/ca.crt" > "$TMP/authentication.yaml" <<'PY'
import sys
tmpl, ca = open(sys.argv[1]).read(), open(sys.argv[2]).read().strip()
lines = tmpl.split("\n")
if lines.count("@CA@") != 1 or tmpl.count("@CA@") != 1:
    sys.exit("the template must hold exactly one @CA@ line")
print("\n".join("\n".join("      " + c for c in ca.splitlines()) if l == "@CA@" else l for l in lines), end="")
PY
# A configuration the API server cannot load stops it: check its shape first.
python3 - "$TMP/authentication.yaml" <<'PY'
import sys
try:
    import yaml
except ImportError:
    sys.exit(0)
c = yaml.safe_load(open(sys.argv[1]))
assert c["kind"] == "AuthenticationConfiguration" and "BEGIN CERTIFICATE" in c["jwt"][0]["issuer"]["certificateAuthority"], c
PY
docker exec "$NODE" mkdir -p "$DIR"
docker cp "$TMP/authentication.yaml" "$NODE:$DIR/authentication.yaml"
echo "wrote $NODE:$DIR/authentication.yaml"

docker cp "$NODE:$MANIFEST" "$TMP/kube-apiserver.yaml"
if grep -q -- "--authentication-config=" "$TMP/kube-apiserver.yaml"; then
  echo "kube-apiserver already has --authentication-config"
  exit 0
fi
if grep -q -- "--oidc-" "$TMP/kube-apiserver.yaml"; then
  echo "kube-apiserver has --oidc-* flags; they conflict with structured authentication" >&2
  exit 1
fi
docker exec "$NODE" sh -c "test -f $DIR/kube-apiserver.yaml.orig || cp $MANIFEST $DIR/kube-apiserver.yaml.orig"
python3 - "$TMP/kube-apiserver.yaml" "$FLAG" "$DIR" > "$TMP/kube-apiserver.new.yaml" <<'PY'
import sys
path, flag, d = sys.argv[1:]
lines = open(path).read().split("\n")
out, done = [], set()
for l in lines:
    out.append(l)
    if l == "    - kube-apiserver" and "flag" not in done:
        out.append("    - " + flag); done.add("flag")
    elif l == "    volumeMounts:" and "mount" not in done:
        out += ["    - mountPath: " + d, "      name: boxe-authn", "      readOnly: true"]; done.add("mount")
    elif l == "  volumes:" and "volume" not in done:
        out += ["  - hostPath:", "      path: " + d, "      type: DirectoryOrCreate", "    name: boxe-authn"]; done.add("volume")
if done != {"flag", "mount", "volume"}:
    sys.exit("unexpected kube-apiserver manifest layout: " + ",".join(sorted(done)))
print("\n".join(out), end="")
PY
docker cp "$TMP/kube-apiserver.new.yaml" "$NODE:$MANIFEST"
echo "kube-apiserver manifest updated; waiting for the restart"
sleep 15
if ! wait_apiserver; then
  echo "reverting" >&2
  docker exec "$NODE" cp "$DIR/kube-apiserver.yaml.orig" "$MANIFEST"
  sleep 10
  wait_apiserver
  exit 1
fi
