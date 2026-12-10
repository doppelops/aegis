# Test-only fake WordPress for the Aegis test server; not part of Aegis. See README.md.
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.26-alpine AS builder
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /honeypot .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /honeypot /honeypot
ENTRYPOINT ["/honeypot"]
