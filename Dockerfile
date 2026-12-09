# Builds the Boveda server from a source checkout, so `docker build -t boveda .`
# keeps working. Released multi-architecture images are built by GoReleaser from
# Dockerfile.goreleaser, which copies the already cross-compiled binaries instead.

# Pinned to a patch release and digest so builds cannot silently fall back to a
# Go toolchain with known standard-library vulnerabilities.
FROM golang:1.26.12-alpine@sha256:e48d0fb2a2d1aa6959b08cc4424ac6ec0f166af3812b6beec13b56dfc401c674 AS builder
WORKDIR /src
COPY go.work ./
COPY sdk/go/go.mod sdk/go/go.sum ./sdk/go/
COPY server/go.mod server/go.sum ./server/
RUN (cd sdk/go && go mod download) && (cd server && go mod download)
COPY sdk/go ./sdk/go
COPY server ./server
RUN cd server && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/boveda ./cmd/boveda
# A data directory owned by the nonroot uid, so a fresh named volume mounted at
# /var/lib/boveda inherits writable ownership from the image.
RUN install -d -m 0755 -o 65532 -g 65532 /out/data

FROM gcr.io/distroless/static:nonroot

LABEL org.opencontainers.image.title="boveda" \
      org.opencontainers.image.description="Minimal self-hosted secret manager, token broker, CLI, and TUI backed by S3" \
      org.opencontainers.image.source="https://github.com/cafecito-games/boveda" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /out/boveda /usr/local/bin/boveda
COPY --from=builder --chown=65532:65532 /out/data /var/lib/boveda

USER nonroot:nonroot
WORKDIR /var/lib/boveda
VOLUME ["/var/lib/boveda"]
EXPOSE 8443 8444

ENTRYPOINT ["/usr/local/bin/boveda"]
CMD ["serve", "--config", "/etc/boveda/boveda.yaml"]
