# One image per binary, from the binaries make build leaves in bin/linux_<arch>/:
#   docker build --platform linux/<arch> --build-arg CMD=boxe-node -f Dockerfile bin
# hack/release.sh builds each for linux/amd64 and linux/arm64 at once with
# docker buildx, from bin/ holding both.
FROM gcr.io/distroless/static-debian13:nonroot
ARG CMD
ARG TARGETARCH
COPY linux_${TARGETARCH}/${CMD} /app
ENTRYPOINT ["/app"]
