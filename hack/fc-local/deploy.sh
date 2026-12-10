#!/usr/bin/env bash
# Build local-arch boxe image & Firecracker Guest artifacts, stage them into the
# local Lima VM (boxe-fc-local), publish public roots, and deploy the boxe chart.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
NAME="${BOXE_FC_LOCAL_VM:-boxe-fc-local}"
KUBECONFIG_OUT="${HOME}/.kube/${NAME}.config"
IMAGE="${BOXE_IMAGE:-boxe/boxe:dev}"

VM_UNAME="$(limactl shell "${NAME}" uname -m)"
case "${VM_UNAME}" in
  aarch64|arm64) ARCH="arm64"; FC_ARCH="aarch64"; KERNEL_URL="https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.12/aarch64/vmlinux-6.1.128" ;;
  x86_64|amd64)  ARCH="amd64"; FC_ARCH="x86_64";  KERNEL_URL="https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.12/x86_64/vmlinux-6.1.128" ;;
  *) echo "unsupported VM arch: ${VM_UNAME}" >&2; exit 1 ;;
esac

CACHE="${BOXE_FC_LOCAL_CACHE:-/tmp/fc-local-${FC_ARCH}-cache}"
mkdir -p "${CACHE}"

echo "==> [1/4] Building linux/${ARCH} boxe binary and image (${IMAGE})"
mkdir -p "${ROOT}/bin/linux_${ARCH}"
(cd "${ROOT}" && CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build -ldflags '-s -w' -o "bin/linux_${ARCH}/boxe" ./cmd/boxe)
docker build --quiet --platform "linux/${ARCH}" -t "${IMAGE}" -f "${ROOT}/Dockerfile" "${ROOT}/bin/linux_${ARCH}" >/dev/null
docker save "${IMAGE}" | limactl shell "${NAME}" sudo ctr -n k8s.io images import - >/dev/null

echo "==> [2/4] Building/caching ${FC_ARCH} Guest kernel, builder-rootfs, and guest-rootfs"
if [ ! -f "${CACHE}/vmlinux-${FC_ARCH}-6.1" ]; then
  curl -fsSL "${KERNEL_URL}" -o "${CACHE}/vmlinux-${FC_ARCH}-6.1.tmp"
  mv "${CACHE}/vmlinux-${FC_ARCH}-6.1.tmp" "${CACHE}/vmlinux-${FC_ARCH}-6.1"
fi
if [ ! -f "${CACHE}/builder-rootfs-${FC_ARCH}.tar.gz" ] || [ "${BOXE_REBUILD_GUEST:-0}" = "1" ]; then
  ARCH="${ARCH}" "${ROOT}/images/guest-base/build-builder.sh" "${CACHE}"
fi
ARCH="${ARCH}" "${ROOT}/images/guest-base/build-guest-rootfs.sh" "${CACHE}"

echo "==> [3/4] Staging Guest artifacts into ${NAME}:/var/lib/boxe-runner/guest/"
limactl shell "${NAME}" sudo mkdir -p /var/lib/boxe-runner/guest
limactl copy "${CACHE}/vmlinux-${FC_ARCH}-6.1" "${NAME}:/tmp/vmlinux.tmp"
limactl copy "${CACHE}/builder-rootfs-${FC_ARCH}.tar.gz" "${NAME}:/tmp/builder-rootfs.tar.gz"
limactl copy "${CACHE}/guest-rootfs-${FC_ARCH}.tar.gz" "${NAME}:/tmp/guest-rootfs.tar.gz"

limactl shell "${NAME}" sudo bash -s <<'REMOTE'
set -euo pipefail
mv /tmp/vmlinux.tmp /var/lib/boxe-runner/guest/vmlinux
chmod 0644 /var/lib/boxe-runner/guest/vmlinux

materialize() {
  local tarfile="$1" out="$2" size_mb="$3"
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' RETURN
  tar -xzf "${tarfile}" -C "${tmp_dir}"
  rm -f "${out}.tmp"
  truncate -s "${size_mb}M" "${out}.tmp"
  mkfs.ext4 -q -F -d "${tmp_dir}" "${out}.tmp"
  chmod 0644 "${out}.tmp"
  mv "${out}.tmp" "${out}"
  rm -f "${tarfile}"
}

materialize /tmp/builder-rootfs.tar.gz /var/lib/boxe-runner/guest/builder-rootfs.ext4 512
materialize /tmp/guest-rootfs.tar.gz /var/lib/boxe-runner/guest/guest-rootfs.ext4 1024
ls -lh /var/lib/boxe-runner/guest/
REMOTE

echo "==> [4/4] Publishing public roots and deploying boxe Helm chart to ${NAME}"
export KUBECONFIG="${KUBECONFIG_OUT}"
BOXE_CONTEXT="${NAME}" "${ROOT}/hack/public-roots.sh"
kubectl --context "${NAME}" apply --server-side -f "${ROOT}/deploy/charts/boxe/crds/"
kubectl --context "${NAME}" wait --for=condition=Established crd --all --timeout=60s

NODE="$(kubectl --context "${NAME}" get nodes -o jsonpath='{.items[0].metadata.name}')"
helm --kube-context "${NAME}" upgrade --install boxe "${ROOT}/deploy/charts/boxe" \
  --namespace boxe-system --create-namespace --server-side=true \
  --set image.registry=docker.io/boxe \
  --set image.tag=dev \
  --set image.pullPolicy=IfNotPresent \
  --set "platform.nodeSelector.kubernetes\\.io/hostname=${NODE}"

kubectl --context "${NAME}" -n boxe-system rollout restart deployment,daemonset >/dev/null 2>&1 || true
for r in deploy/boxe-ca-publish deploy/boxe-controller deploy/boxe-egress deploy/boxe-credprovider-k8s daemonset/boxe-runner; do
  kubectl --context "${NAME}" -n boxe-system rollout status "${r}" --timeout=300s
done
echo "==> boxe deployed and Ready on local Lima cluster ${NAME}!"
