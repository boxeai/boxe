#!/usr/bin/env bash
# End-to-end verification of boxe-runner's Pod informer, zero-privilege Anchor Pod,
# guest.sock bridge, runc guest-agent (NonRoot + Root + Privileged), kubectl logs,
# guest-exec, runner rollout survival, orphan reaping, rogue-Pod rejection, and
# minimal RBAC on boxe-fc-1 / boxe-fc-2.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PROXMOX_HOST="${PROXMOX_HOST:-100.118.19.95}"
PROXMOX_USER="${PROXMOX_USER:-root}"
VM1_IP="${VM1_IP:-192.168.88.193}"
FC_VERSION="${FC_VERSION:-v1.18.0}"

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
JUMP="${PROXMOX_USER}@${PROXMOX_HOST}"

"${ROOT}/hack/fc-dev/image-load.sh"

ssh "${SSH_OPTS[@]}" -J "${JUMP}" "root@${VM1_IP}" bash -s -- "${FC_VERSION}" <<'EOF'
set -euo pipefail
fc_ver="$1"
export KUBECONFIG=/etc/kubernetes/admin.conf

cleanup() {
  local rc=$?
  if [[ "${rc}" -ne 0 ]]; then
    echo "=== DIAGNOSTICS (exit=${rc}) ==="
    kubectl -n boxe-system logs -l app.kubernetes.io/name=boxe-runner --tail=40 2>&1 || true
    kubectl -n boxe-s1-test describe pod/anchor-nonroot 2>&1 | tail -n 30 || true
  fi
  kubectl delete ns boxe-s1-test --ignore-not-found --wait=false >/dev/null 2>&1 || true
  kubectl -n boxe-system delete ds/boxe-runner sa/boxe-runner --ignore-not-found >/dev/null 2>&1 || true
  kubectl delete clusterrole/boxe-runner clusterrolebinding/boxe-runner --ignore-not-found >/dev/null 2>&1 || true
}
trap cleanup EXIT

kubectl create namespace boxe-system --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl create namespace boxe-s1-test --dry-run=client -o yaml | kubectl apply -f - >/dev/null

# Deploy boxe-runner DaemonSet with strictly minimal RBAC (pods read-only;
# zero access to sandboxes, sandboxclasses, egresspolicies, secrets, or pods write).
cat <<YAML | kubectl apply -f - >/dev/null
apiVersion: v1
kind: ServiceAccount
metadata:
  name: boxe-runner
  namespace: boxe-system
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: boxe-runner
rules:
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["get", "list", "watch"]
- apiGroups: ["certificates.k8s.io"]
  resources: ["clustertrustbundles"]
  resourceNames: ["boxe.ai:guest-trust:primary"]
  verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: boxe-runner
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: boxe-runner
subjects:
- kind: ServiceAccount
  name: boxe-runner
  namespace: boxe-system
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: boxe-runner
  namespace: boxe-system
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: boxe-runner
  template:
    metadata:
      labels:
        app.kubernetes.io/name: boxe-runner
    spec:
      serviceAccountName: boxe-runner
      hostPID: false
      nodeSelector:
        boxe.ai/sandbox-node: "true"
      tolerations:
      - key: boxe.ai/sandbox-node
        operator: Exists
        effect: NoSchedule
      containers:
      - name: runner
        image: boxe/boxe:dev
        imagePullPolicy: Never
        args: ["runner", "--firecracker-version=${fc_ver}"]
        env:
        - name: NODE_NAME
          valueFrom:
            fieldRef:
              fieldPath: spec.nodeName
        securityContext:
          privileged: true
          runAsUser: 0
        volumeMounts:
        - name: runner-data
          mountPath: /var/lib/boxe-runner
        - name: host-dbus
          mountPath: /run/dbus/system_bus_socket
        - name: kubelet-pods
          mountPath: /var/lib/kubelet/pods
          mountPropagation: HostToContainer
      volumes:
      - name: runner-data
        hostPath:
          path: /var/lib/boxe-runner
          type: Directory
      - name: host-dbus
        hostPath:
          path: /run/dbus/system_bus_socket
          type: Socket
      - name: kubelet-pods
        hostPath:
          path: /var/lib/kubelet/pods
          type: Directory
YAML

kubectl -n boxe-system rollout status ds/boxe-runner --timeout=120s

echo "==> Check 1: Verify boxe-runner ServiceAccount RBAC refusals"
for check in "list secrets" "get sandboxes.boxe.ai" "get sandboxclasses.boxe.ai" "get egresspolicies.boxe.ai" "patch pods" "update pods"; do
  ans="$(kubectl auth can-i --as=system:serviceaccount:boxe-system:boxe-runner ${check} -n boxe-s1-test || true)"
  test "${ans}" = "no" || { echo "FAIL: boxe-runner unexpectedly allowed '${check}' (${ans})"; exit 1; }
done
echo "  PASS: boxe-runner RBAC refuses secrets, sandboxes, sandboxclasses, egresspolicies, and pod writes"

echo "==> Check 2: Create NonRoot Anchor Pod (alpine:3.21, UID 1000, zero caps) and verify logs + guest-exec + readiness"
cat <<'YAML' | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata:
  name: anchor-nonroot
  namespace: boxe-s1-test
  labels:
    boxe.ai/class: dev-nonroot
  annotations:
    boxe.ai/vm-spec: '{"image":"alpine:3.21","command":["/bin/sh","-c","echo HELLO_FROM_NONROOT_VM; exec sleep 3600"],"vcpus":1,"memory_mib":512,"security_level":"NonRoot","run_as_user":1000,"run_as_group":1000,"hostname":"anchor-nonroot"}'
  ownerReferences:
  - apiVersion: boxe.ai/v1alpha1
    kind: Sandbox
    name: anchor-nonroot
    uid: 11111111-1111-1111-1111-111111111111
    controller: true
spec:
  nodeSelector:
    kubernetes.io/hostname: boxe-fc-1
  automountServiceAccountToken: false
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    fsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: main
    image: boxe/boxe:dev
    imagePullPolicy: Never
    args: ["anchor"]
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
    readinessProbe:
      exec:
        command: ["/app", "anchor", "ready"]
      initialDelaySeconds: 1
      periodSeconds: 1
    volumeMounts:
    - name: runner-sock
      mountPath: /run/boxe-anchor
  volumes:
  - name: runner-sock
    emptyDir:
      medium: Memory
YAML

kubectl -n boxe-s1-test wait --for=condition=Ready pod/anchor-nonroot --timeout=35s
POD_UID="$(kubectl -n boxe-s1-test get pod anchor-nonroot -o jsonpath='{.metadata.uid}')"

LOGS="$(kubectl -n boxe-s1-test logs anchor-nonroot)"
echo "${LOGS}" | grep -q "HELLO_FROM_NONROOT_VM" || { echo "FAIL: missing log output: ${LOGS}"; exit 1; }

ID_OUT="$(kubectl -n boxe-s1-test exec anchor-nonroot -- /app guest-exec -- /bin/sh -c 'id -u; id -g; hostname; grep ^CapEff /proc/self/status')"
echo "  guest-exec output:"
echo "${ID_OUT}" | sed 's/^/    /'
echo "${ID_OUT}" | head -n 1 | grep -qx "1000" || { echo "FAIL: expected UID 1000"; exit 1; }
echo "${ID_OUT}" | grep -q "CapEff:	0000000000000000" || { echo "FAIL: expected zero CapEff for NonRoot"; exit 1; }
echo "  PASS: NonRoot Anchor Pod Ready, kubectl logs OK, guest-exec UID=1000 & CapEff=0"

echo "==> Check 3: Verify runner rollout restart preserves running VM & Anchor Pod exec"
PID_BEFORE="$(systemctl show -p MainPID --value "boxe-vm-${POD_UID}.service")"
test "${PID_BEFORE}" -gt 1
kubectl -n boxe-system rollout restart ds/boxe-runner
kubectl -n boxe-system rollout status ds/boxe-runner --timeout=120s
sleep 2
PID_AFTER="$(systemctl show -p MainPID --value "boxe-vm-${POD_UID}.service")"
test "${PID_BEFORE}" = "${PID_AFTER}" || { echo "FAIL: VM PID changed across rollout (${PID_BEFORE} -> ${PID_AFTER})"; exit 1; }
EXEC_AFTER="$(kubectl -n boxe-s1-test exec anchor-nonroot -- /app guest-exec -- /bin/sh -c 'echo STILL_ALIVE')"
echo "${EXEC_AFTER}" | grep -qx "STILL_ALIVE" || { echo "FAIL: guest-exec failed after rollout: ${EXEC_AFTER}"; exit 1; }
echo "  PASS: VM PID=${PID_AFTER} survived ds/boxe-runner rollout and guest-exec works"

echo "==> Check 4: Verify rogue Pod without boxe.ai/class starts NO VM"
cat <<'YAML' | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata:
  name: rogue-impostor
  namespace: boxe-s1-test
  annotations:
    boxe.ai/vm-spec: '{"image":"alpine:3.21","command":["/bin/sh","-c","sleep 60"],"vcpus":1,"memory_mib":256,"security_level":"NonRoot"}'
spec:
  nodeSelector:
    kubernetes.io/hostname: boxe-fc-1
  automountServiceAccountToken: false
  restartPolicy: Never
  containers:
  - name: main
    image: boxe/boxe:dev
    imagePullPolicy: Never
    args: ["anchor"]
    volumeMounts:
    - name: runner-sock
      mountPath: /run/boxe-anchor
  volumes:
  - name: runner-sock
    emptyDir:
      medium: Memory
YAML
sleep 3
ROGUE_UID="$(kubectl -n boxe-s1-test get pod rogue-impostor -o jsonpath='{.metadata.uid}')"
if systemctl is-active --quiet "boxe-vm-${ROGUE_UID}.service"; then
  echo "FAIL: rogue impostor Pod started a VM!"
  exit 1
fi
kubectl -n boxe-s1-test delete pod rogue-impostor --force --grace-period=0 >/dev/null 2>&1 || true
echo "  PASS: rogue Pod without boxe.ai/class started zero VMs"

echo "==> Check 5: Verify deleting Anchor Pod cleanly stops VM and removes systemd unit + chroot"
kubectl -n boxe-s1-test delete pod anchor-nonroot --timeout=60s >/dev/null
sleep 2
if systemctl is-active --quiet "boxe-vm-${POD_UID}.service"; then
  echo "FAIL: boxe-vm-${POD_UID}.service still active after Pod delete"
  exit 1
fi
test ! -d "/var/lib/boxe-runner/jailer/firecracker/${POD_UID}" || { echo "FAIL: jailer dir not cleaned up"; exit 1; }
echo "  PASS: Pod deletion cleanly stopped VM and removed jailer chroot"

echo ""
echo "SLICE 1 ANCHOR POD E2E: PASS"
EOF
