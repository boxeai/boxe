# Package a Linux binary from bin/linux_<arch>:
#   docker build -t boxe/boxe:dev -f Dockerfile bin/linux_<arch>
# Pass --build-arg CMD=<name> for test helper binaries.
FROM gcr.io/distroless/static-debian13:nonroot
ARG CMD=boxe
COPY ${CMD} /app
ENTRYPOINT ["/app"]
