# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.26-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
COPY pkg ./pkg

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
    -o /out/aegis ./cmd/aegis && mkdir -p /out/var/lib/aegis

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="Aegis" \
      org.opencontainers.image.description="Adaptive, modular Go HTTP edge bot-mitigation reverse proxy" \
      org.opencontainers.image.source="https://github.com/doppelops/aegis" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /out/aegis /usr/local/bin/aegis
COPY --from=builder --chown=nonroot:nonroot /out/var/lib/aegis /var/lib/aegis

# Plaintext admin_listen is loopback-only inside the container network namespace;
# non-loopback admin requires TLS 1.3 mTLS (server.admin.tls_cert_file, tls_key_file, mtls_client_ca_file).
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/aegis"]
