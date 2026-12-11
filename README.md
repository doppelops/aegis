<p align="center"><img src="docs/assets/aegis-mark.svg" width="96" height="96" alt=""></p>

# Aegis

[![CI](https://github.com/doppelops/aegis/actions/workflows/ci.yml/badge.svg)](https://github.com/doppelops/aegis/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/doppelops/aegis)](https://github.com/doppelops/aegis/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

Aegis is a pure-Go HTTP reverse proxy and forward-auth verifier that scores incoming requests and gates scrapers and floods with Proof-of-Work challenges, behavioral rate buckets, and IP/ASN bans. Ordinary browser requests pass straight to the origin without a challenge.

![Aegis Console: Edge Overview](docs/assets/console-overview.png)

<details>
<summary>More Web Console screenshots (Challenges and Scoring, Rules, Endpoints and UAs)</summary>

![Aegis Console: Challenges and Scoring](docs/assets/console-challenges.png)
![Aegis Console: Rules, Endpoints and UAs](docs/assets/console-rules.png)

</details>

---

## What it does

- **Risk-scored challenges:** Each request accumulates a numeric score from IP/CIDR feeds, behavioral buckets, origin latency, and YAML/CEL policy rules. Low-score traffic goes straight to the origin. Higher-score traffic escalates from `metarefresh` to a multi-threaded WebWorker SHA-256 Proof-of-Work challenge and then to a hard `403` deny.
- **Single static binary (`CGO_ENABLED=0`):** Runs inline as an HTTP/TLS reverse proxy or as a `forward-auth` verifier for Traefik, Nginx, and Caddy. Supports direct TLS 1.3 with native JA4 fingerprinting from Go stdlib `crypto/tls`, PROXY protocol v2, and optional MaxMind GeoIP MMDB lookups.
- **Stateful behavioral buckets:** Sharded, memory-capped leaky buckets track request bursts, 404/401 storms, challenge abandonment, invalid `/verify` submissions, and pass-cookie replay across distinct client bindings (`jti` tracking). Valid pass cookies still go through hard-ban checks and `bypass_pass` burst buckets.
- **Verified crawlers and Web Bot Auth:** Includes built-in auto-synced crawler feeds (`googlebot`, `bingbot`, `applebot`, `openai-searchbot`), local and remote HTTP CIDR/JSON feeds, and Ed25519 Web Bot Auth (RFC 9421 HTTP Message Signatures against synced JWK directories).
- **Storage and integrations:** Stores bans in memory, embedded `bbolt`, or a zero-dependency Redis/Valkey backend with a local hot-path mirror. Includes an optional read-only Cloudflare integration (Aegis never writes to your Cloudflare account) plus external threat-feed and policy-import connectors ([docs/CONFIG.md](docs/CONFIG.md)).
- **Control plane, CLI, and Web Console:** Exposes an OpenAPI 3.1 `/api/v1/*` API over a Unix domain socket, loopback TCP, or TLS 1.3 mTLS. Ships with `aegisctl` (CLI and live `top` terminal view), a separate Mantine Web Console (`ui/`, `ghcr.io/doppelops/aegis-ui`), atomic live config reloads, and Prometheus metrics with a Grafana dashboard.

---

## Quickstart

### 1. Full stack with Web Console (Docker Compose)

```bash
git clone https://github.com/doppelops/aegis.git
cd aegis
docker compose -f examples/docker-compose.yml up --build
# add --profile grafana before "up" to also start Grafana dashboards
```

| Service | URL | Notes |
| :--- | :--- | :--- |
| Aegis Edge Proxy | `http://127.0.0.1:8080` | Proxies to bundled `traefik/whoami` origin with starter policy presets active |
| Demo PoW Challenge | `http://127.0.0.1:8080/challenge-me` | Triggers the SHA-256 Proof-of-Work challenge out of the box (keys auto-generated on first start) |
| Aegis Web Console | `http://127.0.0.1:9095` | Live events, bans, explain debugger, and settings |
| Grafana Dashboard (optional) | `http://127.0.0.1:3000` | Only with `--profile grafana`: pre-provisioned *Aegis Edge Overview* dashboard |
| Prometheus | `http://127.0.0.1:9091` | Scrapes loopback `/metrics` |

### 2. Single container (`ghcr.io/doppelops/aegis`)

```bash
# Proxy to a service on host port 3000
docker run --rm --stop-timeout 20 -p 8080:8080 \
  --add-host=host.docker.internal:host-gateway \
  ghcr.io/doppelops/aegis:0.5 --upstream http://host.docker.internal:3000

# Or mount a custom aegis.yaml
docker run --rm --stop-timeout 20 -p 8080:8080 \
  -v "$PWD/aegis.yaml:/etc/aegis/aegis.yaml:ro" \
  ghcr.io/doppelops/aegis:0.5 --config /etc/aegis/aegis.yaml
```

The standalone Web Console container is published at `ghcr.io/doppelops/aegis-ui:0.5`. By default `aegis-ui` accepts only loopback `Host` headers (`localhost`, `127.0.0.1`, `::1`) to prevent DNS rebinding; when serving the console on a LAN IP, VPN address, or domain, set `AEGIS_UI_ALLOWED_HOSTS=<host1,host2>` (or `--allowed-hosts`) together with `AEGIS_UI_LISTEN=0.0.0.0:9095` and `AEGIS_UI_PASSWORD` / `AEGIS_UI_PASSWORD_FILE` (or `AEGIS_UI_ALLOW_ANONYMOUS=true` behind an authenticating proxy). When running behind a reverse proxy or tunnel, also set `AEGIS_UI_TRUSTED_PROXIES=<cidr1,cidr2>` (or `--trusted-proxies`) so per-IP login and passkey rate limiting isolates visitors via `X-Forwarded-For` instead of sharing the proxy's IP. To tell several consoles apart, set `AEGIS_UI_INSTANCE_NAME=<name>` and optionally `AEGIS_UI_INSTANCE_ENV=prod|staging|dev|test`; they appear on the login page, in the header and in the browser tab title.

### 3. Static binaries or build from source

Download signed tarballs from [GitHub Releases](https://github.com/doppelops/aegis/releases/latest) (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `freebsd/amd64`), or build with Go 1.26+:

```bash
CGO_ENABLED=0 go build -o bin/aegis ./cmd/aegis
CGO_ENABLED=0 go build -o bin/aegisctl ./cmd/aegisctl

# Generate 0600 signing keys, an admin bearer token, and an optional P-384 mTLS bundle
./bin/aegis keygen --out keys.json
./bin/aegis keygen --admin-token --out admin.tokens
./bin/aegis keygen --mtls --hosts aegis,localhost,127.0.0.1 --out-dir ./certs

# Run Aegis and inspect live state with aegisctl
./bin/aegis --config examples/basic.yaml
./bin/aegisctl top
./bin/aegisctl explain --ip 203.0.113.10 --path / --ua "Mozilla/5.0"
```

### Example configurations

- [examples/basic.yaml](examples/basic.yaml): minimal reverse proxy starter
- [examples/production.yaml](examples/production.yaml): full production stack (verified crawlers, policy presets, behavioral buckets, backpressure, external threat-feed, and read-only Cloudflare)
- [examples/verified-crawlers.yaml](examples/verified-crawlers.yaml): verified crawler presets and RFC 9421 Web Bot Auth
- [examples/presets.yaml](examples/presets.yaml): built-in AI-scraper, probe, and link-preview presets
- [examples/forward-auth.yaml](examples/forward-auth.yaml): Traefik, Nginx, and Caddy `forward-auth` with redirect challenges
- [examples/remote-mtls.yaml](examples/remote-mtls.yaml): separate-host or private-network deployment with TLS 1.3 mTLS Control API loaded from env vars
- [deploy/systemd/aegis.service](deploy/systemd/aegis.service): hardened `DynamicUser=yes` systemd unit (`LoadCredential=` ready)

> **Remote admin and PaaS deployments:** Plaintext `admin_listen` (`/healthz`, `/readyz`, `/metrics`, `/api/v1/*`) binds only to loopback (`127.0.0.1:9090`). When `aegis` and `aegis-ui` (or `aegisctl`) run on separate hosts, generate a P-384 mTLS bundle with `aegis keygen --mtls --hosts <aegis-host> --out-dir ./certs` and supply the PEMs via files (`*_file`) or env vars (`mtls_client_ca_env`, `tls_cert_env`, `tls_key_env` on `aegis`; `AEGIS_CA_CERT_PEM`, `AEGIS_CLIENT_CERT_PEM`, `AEGIS_CLIENT_KEY_PEM` on `aegis-ui` and `aegisctl`, accepting raw PEM or base64). Remote admin mTLS requires a direct TCP path to `admin_listen` — such as Render's private network on paid services, or platforms that pass raw TCP (Fly, Railway TCP proxy). It does **not** work through Render's public HTTPS edge (Render terminates TLS at its edge and exposes one public port per service, so client certificates never reach Aegis) and does **not** work on Render's free plan (free web services cannot receive private network traffic, per `render.com/docs/private-network`). See [examples/remote-mtls.yaml](examples/remote-mtls.yaml) and [ADR-0006](docs/adr/0006-crypto-agility-pq-readiness-and-admin-auth.md). For Kubernetes pods running `distroless/static:nonroot`, use a `tcpSocket` probe or a co-located sidecar in the same pod network namespace.

---

## Documentation

### Guides
- [Behind a Cloudflare Tunnel](deploy/tunnel/README.md): public deployment fronting several sites, no inbound ports, with the console (and optional Grafana) on your LAN
- [Putting a site behind Aegis](docs/ADDING_A_SITE.md): route, tunnel hostname, detaching Pages or Workers, watch-only start, and `aegisctl check`
- [Configuration and Policy Guide](docs/CONFIG.md): evaluation precedence, CEL variables, integrations, and live reload
- [Architecture](docs/ARCHITECTURE.md): package layout, request lifecycle, and concurrency invariants
- [Threat Model and Failure-Mode Matrix](docs/THREAT_MODEL.md): adversary mitigations and fail-open/fail-closed behavior

### Auto-generated references (`go generate ./...`)
- [Configuration Reference](docs/reference/config.md) and [JSON Schema](docs/reference/config.schema.json)
- [Control API v1 OpenAPI 3.1 Spec](docs/reference/openapi.yaml)
- [Prometheus Metrics Reference](docs/reference/metrics.md)
- [CLI Reference (`aegis` and `aegisctl`)](docs/reference/cli.md)

### Engineering and governance
- [Architecture Decision Records (ADRs)](docs/adr/)
- [Engineering and Testing Standards](docs/ENGINEERING.md)
- [Contributing](CONTRIBUTING.md), [Security Policy](SECURITY.md), and [Changelog](CHANGELOG.md)

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (see [NOTICE](NOTICE)).
