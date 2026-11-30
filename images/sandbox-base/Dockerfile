# boxe sandbox base image: a Guest image that trusts the boxe egress MITM root
# everywhere (system store, the usual variables, nested containers and
# BuildKit RUN steps) and runs dockerd on a block-backed /var/lib/docker.
# SandboxClasses use it as their default image; a hand-written template
# uses it as examples/sandbox-template/sandbox-template.yaml does.
#
# Multi-arch: nothing here is architecture-specific.
#   docker buildx build --platform linux/arm64,linux/amd64 -t <repo>/sandbox-base images/sandbox-base
# Locally: make sandbox-base-image (arm64, pushed to the kind VM's local
# registry as localhost:5001/boxe/sandbox-base:dev).
#
# docker:29.10.1-dind is Alpine 3.24; apk packages follow that branch.
FROM docker:29.10.1-dind@sha256:fbbc96e0af32cdc190aff92ba97a1281a115351a723afe21af78879cc55126b0

RUN apk add --no-cache ca-certificates curl e2fsprogs git jq nodejs py3-requests python3

# The runc shim: the real runc moves aside and every container dockerd or its
# BuildKit starts gets the trust bundle and variables (boxe-runc).
RUN mkdir -p /usr/local/libexec/boxe && mv /usr/local/bin/runc /usr/local/libexec/boxe/runc
COPY boxe-runc /usr/local/bin/runc
COPY boxe-guest-init boxe-guest-ready /usr/local/bin/

# docker:dind's DOCKER_TLS_CERTDIR is for its own entrypoint, not used here.
ENV DOCKER_TLS_CERTDIR=
ENTRYPOINT ["/usr/local/bin/docker-init", "-g", "--", "/usr/local/bin/boxe-guest-init"]
CMD ["sleep", "infinity"]
