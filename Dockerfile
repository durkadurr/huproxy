# syntax=docker/dockerfile:1.7

# The build stage runs on the build host and cross-compiles, so the target
# platform needs no emulation. The runtime stage holds static binaries only.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build

ARG VERSION=dev
ARG RELEASE_COMMIT=

# Supplied by BuildKit from --platform.
ARG TARGETOS
ARG TARGETARCH

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
# /etc/huproxy is created here because the runtime image has no shell.
RUN mkdir -p /stage/etc/huproxy
COPY . .

RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} go build \
    -trimpath -buildvcs=false \
    -ldflags="-s -w -X github.com/ThomasHabets/huproxy/lib.releaseVersion=${VERSION} -X github.com/ThomasHabets/huproxy/lib.releaseCommit=${RELEASE_COMMIT}" \
    -o /out/ ./cmd/huproxy ./cmd/huproxyclient ./cmd/huproxy-keygen

FROM gcr.io/distroless/static-debian12:nonroot

ARG VERSION=dev
ARG RELEASE_COMMIT=
LABEL org.opencontainers.image.title="huproxy" \
      org.opencontainers.image.description="HTTP(S)-upgrade proxy that tunnels TCP over websockets" \
      org.opencontainers.image.source="https://github.com/ThomasHabets/huproxy" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${RELEASE_COMMIT}" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build --chown=nonroot:nonroot /stage/etc/ /etc/
COPY --from=build /out/ /

USER nonroot:nonroot
EXPOSE 8086
ENTRYPOINT ["/huproxy"]
CMD ["-listen", "0.0.0.0:8086"]
