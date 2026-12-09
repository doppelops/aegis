# Aegis

[![CI](https://github.com/doppelops/aegis/actions/workflows/ci.yml/badge.svg)](https://github.com/doppelops/aegis/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/doppelops/aegis)](https://github.com/doppelops/aegis/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

**Adaptive, pure-Go HTTP edge gatekeeper.** Aegis combines risk-tiered Proof-of-Work challenges, stateful behavioral abuse detection, verified crawler & RFC 9421 Web Bot Auth support, threat feeds & edge exporters, and a real-time Web Console + OpenAPI 3.1 Control API — keeping clean browsers at **zero friction** while escalating scrapers and floods automatically.

![Aegis Console — Edge Overview](docs/assets/console-overview.png)

<details>
<summary>More Web Console screenshots (Challenges & Scoring · Rules, Endpoints & UAs)</summary>

![Aegis Console — Challenges & Scoring](docs/assets/console-challenges.png)
![Aegis Console — Rules, Endpoints & UAs](docs/assets/console-rules.png)

</details>

---

## Why Aegis?

- **Zero friction for clean traffic:** Instead of challenging every visitor, Aegis scores each request across feeds, behavioral buckets, origin latency, and policy rules — escalating suspicious traffic through `metarefresh`, multi-threaded WebWorker SHA-256 PoW, and hard bans.
- **Single static binary (`CGO_ENABLED=0`):** Runs inline as a reverse proxy or drop-in `forward-auth` verifier (Traefik, Nginx, Caddy) with direct TLS 1.3 + native stdlib JA4 fingerprinting, PROXY protocol v2, and optional MaxMind GeoIP MMDB enrichment.
- **Stateful behavioral defense:** Bounded sharded leaky buckets catch bursts, 404/401 storms, challenge abandonment, and multi-binding pass-cookie replay (`jti` tracking) — closing "solve-once, scrape-fast" and solve-farm attacks.
- **Verified crawlers & Web Bot Auth:** Built-in auto-synced presets (`googlebot`, `bingbot`, `applebot`, `openai-searchbot`), remote HTTP CIDR/JSON feeds, and pure-stdlib Ed25519 **Web Bot Auth** (RFC 9421 HTTP Message Signatures).
- **Extensible storage & edge integrations:** Embedded `bbolt` or zero-dep **Redis/Valkey** HA decision sync, optional **Cloudflare** edge push (Custom IP List, ASN WAF rule, hysteresis Under Attack; `dry_run: true` default), and optional external threat-feed / policy-import connectors ([docs/CONFIG.md](docs/CONFIG.md)).
- **Full operator control plane:** Frozen OpenAPI 3.1 `/api/v1/*` API (Unix socket, loopback TCP, or TLS 1.3 mTLS), zero-dep `aegisctl` CLI + `top` TUI, optional **Mantine Web Console** (`ui/`), atomic live reloads, and Prometheus + Grafana dashboards.

---

## Quickstart

### 1. Full Stack with Web Console & Grafana (Docker Compose)

```bash
git clone https://github.com/doppelops/aegis.git
cd aegis
docker compose -f examples/docker-compose.yml up --build
```

| Service | URL | Notes |
| :--- | :--- | :--- |
| **Aegis Edge Proxy** | `http://127.0.0.1:8080` | Proxies to bundled echo origin |
| **Aegis Web Console** | `http://127.0.0.1:9095` | Live events, bans, explain debugger & full settings |
| **Grafana Dashboard** | `http://127.0.0.1:3000` | Auto-provisioned *Aegis Edge Overview* |
| **Prometheus** | `http://127.0.0.1:9091` | Scrapes loopback `/metrics` |

### 2. Single Container (`ghcr.io/doppelops/aegis`)

```bash
# Proxy to a service on host port 3000
docker run --rm --stop-timeout 20 -p 8080:8080 \
  --add-host=host.docker.internal:host-gateway \
  ghcr.io/doppelops/aegis:0.3 --upstream http://host.docker.internal:3000

# Or mount a custom aegis.yaml
docker run --rm --stop-timeout 20 -p 8080:8080 \
  -v "$PWD/aegis.yaml:/etc/aegis/aegis.yaml:ro" \
  ghcr.io/doppelops/aegis:0.3 --config /etc/aegis/aegis.yaml
```

### 3. Static Binaries / Build from Source

Download signed tarballs from [GitHub Releases](https://github.com/doppelops/aegis/releases/latest), or build with Go 1.26+:

```bash
CGO_ENABLED=0 go build -o bin/aegis ./cmd/aegis
CGO_ENABLED=0 go build -o bin/aegisctl ./cmd/aegisctl

# Generate 0600 signing keys and admin bearer token
./bin/aegis keygen --out keys.json
./bin/aegis keygen --admin-token --out admin.tokens

# Run Aegis and inspect live state with aegisctl
./bin/aegis --config examples/basic.yaml
./bin/aegisctl top
./bin/aegisctl explain --ip 203.0.113.10 --path / --ua "Mozilla/5.0"
```

### Example Configurations

- [examples/basic.yaml](examples/basic.yaml) — Minimal reverse proxy starter
- [examples/production.yaml](examples/production.yaml) — Full production stack (verified crawlers, policy presets, behavioral buckets, backpressure, external threat-feed & Cloudflare `dry_run: true` integrations)
- [examples/verified-crawlers.yaml](examples/verified-crawlers.yaml) — Verified crawler presets + RFC 9421 Web Bot Auth
- [examples/presets.yaml](examples/presets.yaml) — Built-in AI-scraper / probe / link-preview presets
- [examples/forward-auth.yaml](examples/forward-auth.yaml) — Traefik / Nginx / Caddy `forward-auth` with redirect challenges
- [deploy/systemd/aegis.service](deploy/systemd/aegis.service) — Hardened `DynamicUser=yes` systemd unit (`LoadCredential=` ready)

> **Kubernetes & Admin Plane:** Plaintext `admin_listen` (`/healthz`, `/readyz`, `/metrics`, `/api/v1/*`) binds strictly to loopback (`127.0.0.1:9090`); non-loopback admin access requires TLS 1.3 mTLS ([ADR-0006](docs/adr/0006-crypto-agility-pq-readiness-and-admin-auth.md)). For Kubernetes pods using the `distroless/static:nonroot` image, use a `tcpSocket` probe or a co-located sidecar sharing the pod network namespace.

---

## Documentation

### Guides
- [Configuration & Policy Guide](docs/CONFIG.md) — Evaluation precedence, CEL variables, integrations & live reload
- [Architecture](docs/ARCHITECTURE.md) — Package layout, request lifecycle & concurrency invariants
- [Threat Model & Failure-Mode Matrix](docs/THREAT_MODEL.md) — Adversary mitigations & fail-open/fail-closed guarantees

### Auto-Generated References (Zero-Drift via `go generate ./...`)
- [Configuration Reference](docs/reference/config.md) & [JSON Schema](docs/reference/config.schema.json)
- [Control API v1 OpenAPI 3.1 Spec](docs/reference/openapi.yaml)
- [Prometheus Metrics Reference](docs/reference/metrics.md)
- [CLI Reference (`aegis` & `aegisctl`)](docs/reference/cli.md)

### Engineering & Governance
- [Architecture Decision Records (ADRs)](docs/adr/)
- [Engineering & Testing Standards](docs/ENGINEERING.md)
- [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [Changelog](CHANGELOG.md)

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (see [NOTICE](NOTICE)).
