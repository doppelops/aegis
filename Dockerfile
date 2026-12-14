# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.26-alpine AS builder

RUN apk add --no-cache git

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
ARG RENDER_GIT_COMMIT=""

# The compile step keeps Go's build cache between builds on the same machine (the test server, a
# laptop), so a small change recompiles little. Modules stay in the layer above, which CI caches.
RUN --mount=type=bind,source=.,target=/ctx,ro \
    --mount=type=cache,target=/root/.cache/go-build \
    set -eu; \
    ver="${VERSION:-dev}"; \
    rev="${COMMIT:-none}"; \
    built="${DATE:-unknown}"; \
    git config --global --add safe.directory /ctx; \
    if git -C /ctx rev-parse --verify HEAD >/dev/null 2>&1; then \
        if [ "${ver}" = "dev" ]; then \
            ver="$(git -C /ctx describe --tags --always 2>/dev/null || git -C /ctx rev-parse --short=7 HEAD 2>/dev/null || echo dev)"; \
        fi; \
        if [ "${rev}" = "none" ]; then \
            rev="$(git -C /ctx rev-parse --short=7 HEAD 2>/dev/null || echo none)"; \
        fi; \
        if [ "${built}" = "unknown" ]; then \
            built="$(TZ=UTC0 git -C /ctx show -s --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ HEAD 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)"; \
        fi; \
    elif [ -n "${RENDER_GIT_COMMIT}" ]; then \
        short="$(printf '%.7s' "${RENDER_GIT_COMMIT}")"; \
        if [ "${ver}" = "dev" ]; then ver="dev-${short}"; fi; \
        if [ "${rev}" = "none" ]; then rev="${short}"; fi; \
        if [ "${built}" = "unknown" ]; then built="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; fi; \
    fi; \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} go build -trimpath \
        -ldflags "-s -w -X main.version=${ver} -X main.commit=${rev} -X main.date=${built}" \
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
