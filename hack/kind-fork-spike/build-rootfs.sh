#!/usr/bin/env bash
# Build the Firecracker Guest rootfs (Ubuntu 24.04 + systemd + dockerd + kind +
# kubectl + boxe-spike-agent) and an empty block-backed /var/lib/docker disk.
set -euo pipefail

D="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$D/../.." && pwd)"
SPIKE_WORKDIR="${SPIKE_WORKDIR:-/var/lib/fc-spike}"
KIND_VERSION="${KIND_VERSION:-v0.33.0}"
KUBECTL_VERSION="${KUBECTL_VERSION:-v1.37.0}"
ROOTFS_SIZE_GIB="${ROOTFS_SIZE_GIB:-8}"
DOCKER_DISK_SIZE_GIB="${DOCKER_DISK_SIZE_GIB:-20}"
FORCE_REBUILD="${FORCE_REBUILD:-0}"
ARCH="${TARGET_ARCH:-$(uname -m)}"
ROOTFS_TAR_OUT="${ROOTFS_TAR_OUT:-}"

sha256_of() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

sha256_stdin() {
  if command -v sha256sum >/dev/null; then
    sha256sum | awk '{print $1}'
  else
    shasum -a 256 | awk '{print $1}'
  fi
}

case "$ARCH" in
  x86_64)  GOARCH=amd64 ;;
  aarch64) GOARCH=arm64 ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac

OUT_DIR="$SPIKE_WORKDIR/artifacts"
OUT_ROOTFS="$OUT_DIR/rootfs.ext4"
OUT_DOCKER="$OUT_DIR/docker.ext4"
OUT_HASH="$OUT_DIR/.rootfs-${ARCH}.sha256"
if [ -n "$ROOTFS_TAR_OUT" ]; then
  OUT_HASH="${ROOTFS_TAR_OUT}.sha256"
  mkdir -p "$(dirname "$ROOTFS_TAR_OUT")"
else
  mkdir -p "$OUT_DIR"
fi

BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR"' EXIT

echo "==> Building static Linux guest-agent ($GOARCH)"
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -o "$BUILD_DIR/boxe-spike-agent" ./hack/kind-fork-spike/guest-agent)

want_hash="$(printf '%s\n%s\n%s\n%s\n%s\n%s\n' \
  "$ARCH" "$KIND_VERSION" "$KUBECTL_VERSION" "$ROOTFS_SIZE_GIB" \
  "$(sha256_of "$0")" \
  "$(sha256_of "$BUILD_DIR/boxe-spike-agent")" \
  | sha256_stdin)"

if [ "$FORCE_REBUILD" != 1 ]; then
  if [ -n "$ROOTFS_TAR_OUT" ] && [ -f "$ROOTFS_TAR_OUT" ] && [ "$(cat "$OUT_HASH" 2>/dev/null || true)" = "$want_hash" ]; then
    echo "Rootfs tarball already up to date at $ROOTFS_TAR_OUT"
    exit 0
  elif [ -z "$ROOTFS_TAR_OUT" ] && [ -f "$OUT_ROOTFS" ] && [ -f "$OUT_DOCKER" ] && [ "$(cat "$OUT_HASH" 2>/dev/null || true)" = "$want_hash" ]; then
    echo "Rootfs and docker disk already up to date in $OUT_DIR"
    exit 0
  fi
fi

curl -fsSL "https://raw.githubusercontent.com/moby/moby/master/contrib/check-config.sh" -o "$BUILD_DIR/docker-check-config.sh"
chmod 0755 "$BUILD_DIR/docker-check-config.sh"

cat >"$BUILD_DIR/Dockerfile" <<EOF
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates conntrack curl dbus docker.io e2fsprogs \
    iproute2 iptables iputils-ping jq kmod nftables procps \
    socat systemd systemd-sysv udev util-linux \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL "https://github.com/kubernetes-sigs/kind/releases/download/${KIND_VERSION}/kind-linux-${GOARCH}" -o /usr/local/bin/kind \
    && chmod 0755 /usr/local/bin/kind \
    && curl -fsSL "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${GOARCH}/kubectl" -o /usr/local/bin/kubectl \
    && chmod 0755 /usr/local/bin/kubectl

COPY docker-check-config.sh /usr/local/bin/docker-check-config.sh
COPY boxe-spike-agent /usr/local/bin/boxe-spike-agent
RUN chmod 0755 /usr/local/bin/docker-check-config.sh /usr/local/bin/boxe-spike-agent

# Mount /dev/vdb for /var/lib/docker so Docker uses real ext4 + overlay2.
RUN mkdir -p /var/lib/docker /etc/docker /etc/sysctl.d /run/boxe-spike \
    && echo '/dev/vdb /var/lib/docker ext4 defaults,nofail 0 2' >> /etc/fstab

RUN printf '{\n  "storage-driver": "overlay2",\n  "exec-opts": ["native.cgroupdriver=systemd"]\n}\n' > /etc/docker/daemon.json

RUN printf 'net.ipv4.ip_forward = 1\nnet.bridge.bridge-nf-call-iptables = 1\nnet.bridge.bridge-nf-call-ip6tables = 1\nfs.inotify.max_user_instances = 512\nfs.inotify.max_user_watches = 524288\n' > /etc/sysctl.d/99-kind.conf

# Static Guest network matching host per-netns tap0 (172.16.0.1/30).
RUN cat <<'UNIT' > /etc/systemd/system/boxe-spike-net.service
[Unit]
Description=Configure static Guest eth0 for Firecracker spike
DefaultDependencies=no
After=systemd-udevd.service
Before=network-online.target docker.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'ip link set lo up; ip link set eth0 up; ip addr replace 172.16.0.2/30 dev eth0; ip route replace default via 172.16.0.1 dev eth0; printf "nameserver 1.1.1.1\nnameserver 8.8.8.8\n" > /etc/resolv.conf'

[Install]
WantedBy=multi-user.target
UNIT

# Bind-mount a writable boot_id before anything reads it so clones can rewrite it in place.
RUN cat <<'UNIT' > /etc/systemd/system/boxe-spike-bootid.service
[Unit]
Description=Bind-mount writable boot_id for clone fixups
DefaultDependencies=no
Before=docker.service containerd.service boxe-spike-agent.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'mkdir -p /run/boxe-spike; cp /proc/sys/kernel/random/boot_id /run/boxe-spike/boot_id; chmod 0644 /run/boxe-spike/boot_id; mount --bind /run/boxe-spike/boot_id /proc/sys/kernel/random/boot_id'

[Install]
WantedBy=multi-user.target
UNIT

RUN cat <<'UNIT' > /etc/systemd/system/boxe-spike-agent.service
[Unit]
Description=boxe Firecracker spike vsock agent
After=boxe-spike-bootid.service boxe-spike-net.service
Requires=boxe-spike-bootid.service

[Service]
Type=simple
ExecStart=/usr/local/bin/boxe-spike-agent
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
UNIT

# Ensure systemd mounts /var/lib/docker before containerd/docker start.
RUN mkdir -p /etc/systemd/system/containerd.service.d /etc/systemd/system/docker.service.d \
    && printf '[Unit]\nRequiresMountsFor=/var/lib/docker\nAfter=var-lib-docker.mount boxe-spike-net.service boxe-spike-bootid.service\n' > /etc/systemd/system/containerd.service.d/spike.conf \
    && printf '[Unit]\nRequiresMountsFor=/var/lib/docker\nAfter=var-lib-docker.mount boxe-spike-net.service boxe-spike-bootid.service\n' > /etc/systemd/system/docker.service.d/spike.conf

RUN systemctl enable boxe-spike-net.service boxe-spike-bootid.service boxe-spike-agent.service docker.service \
    && systemctl mask systemd-networkd-wait-online.service systemd-random-seed.service apt-daily.service apt-daily-upgrade.service || true

RUN echo 'root:boxe' | chpasswd && touch /etc/machine-id
EOF

echo "==> Building rootfs container image (linux/$GOARCH)"
IMAGE_TAG="boxe-fc-spike-rootfs:${GOARCH}"
docker build -q --platform "linux/${GOARCH}" -t "$IMAGE_TAG" "$BUILD_DIR" >/dev/null

if [ -n "$ROOTFS_TAR_OUT" ]; then
  echo "==> Exporting rootfs tarball to $ROOTFS_TAR_OUT"
  cid="$(docker create --platform "linux/${GOARCH}" "$IMAGE_TAG" /sbin/init)"
  tmp_tar="${ROOTFS_TAR_OUT}.tmp"
  rm -f "$tmp_tar"
  docker export "$cid" | gzip -1 > "$tmp_tar"
  docker rm -f "$cid" >/dev/null
  mv "$tmp_tar" "$ROOTFS_TAR_OUT"
  printf '%s\n' "$want_hash" >"$OUT_HASH"
  echo "Built rootfs tarball: $ROOTFS_TAR_OUT ($(du -h "$ROOTFS_TAR_OUT" | awk '{print $1}'))"
  exit 0
fi

echo "==> Exporting rootfs to $BUILD_DIR/rootfs-tree"
mkdir -p "$BUILD_DIR/rootfs-tree"
cid="$(docker create --platform "linux/${GOARCH}" "$IMAGE_TAG" /sbin/init)"
docker export "$cid" | tar -C "$BUILD_DIR/rootfs-tree" -xf -
docker rm -f "$cid" >/dev/null
rm -f "$BUILD_DIR/rootfs-tree/.dockerenv"

echo "==> Creating ${ROOTFS_SIZE_GIB} GiB ext4 rootfs image"
tmp_rootfs="$OUT_ROOTFS.tmp"
rm -f "$tmp_rootfs"
truncate -s "${ROOTFS_SIZE_GIB}G" "$tmp_rootfs"
mkfs.ext4 -q -F -d "$BUILD_DIR/rootfs-tree" "$tmp_rootfs"
mv "$tmp_rootfs" "$OUT_ROOTFS"

if [ ! -f "$OUT_DOCKER" ] || [ "$FORCE_REBUILD" = 1 ]; then
  echo "==> Creating ${DOCKER_DISK_SIZE_GIB} GiB empty ext4 docker disk"
  tmp_docker="$OUT_DOCKER.tmp"
  rm -f "$tmp_docker"
  truncate -s "${DOCKER_DISK_SIZE_GIB}G" "$tmp_docker"
  mkfs.ext4 -q -F "$tmp_docker"
  mv "$tmp_docker" "$OUT_DOCKER"
fi

printf '%s\n' "$want_hash" >"$OUT_HASH"
echo "Built rootfs ($OUT_ROOTFS) and docker disk ($OUT_DOCKER)"
