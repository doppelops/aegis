# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder
WORKDIR /web
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci
COPY index.html tsconfig.json vite.config.ts postcss.config.cjs ./
COPY src ./src
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS bff-builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/*.go ./
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/aegis-ui .

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=bff-builder /out/aegis-ui /usr/local/bin/aegis-ui
COPY --from=web-builder /web/dist /app/dist
ENV AEGIS_UI_STATIC_DIR=/app/dist
USER nonroot:nonroot
EXPOSE 9095
ENTRYPOINT ["/usr/local/bin/aegis-ui"]
