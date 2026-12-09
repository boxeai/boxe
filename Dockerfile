# One image per binary: docker build --build-arg CMD=boxe-forwarder -f Dockerfile bin/linux_<arch>
FROM gcr.io/distroless/static-debian13:nonroot
ARG CMD
COPY ${CMD} /app
ENTRYPOINT ["/app"]
