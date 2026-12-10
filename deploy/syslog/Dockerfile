# Standalone UDP syslog sidecar for Aegis (our own Go code, zero external dependencies).
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.26-alpine AS builder
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /aegis-syslog .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /aegis-syslog /aegis-syslog
ENTRYPOINT ["/aegis-syslog"]
