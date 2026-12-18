<p align="center">
  <img src="docs/assets/aegis-mark.svg" width="88" height="88" alt="Aegis logo">
</p>

<h1 align="center">Aegis</h1>

<p align="center">
  <strong>Self-hosted, pure-Go HTTP reverse proxy and forward-auth bot defense.</strong><br>
  Stops scrapers, headless browsers, and web attacks while letting real visitors and verified crawlers pass straight to your origin.
</p>

<p align="center">
  <a href="https://github.com/doppelops/aegis/actions/workflows/ci.yml"><img src="https://github.com/doppelops/aegis/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/doppelops/aegis/releases/latest"><img src="https://img.shields.io/github/v/release/doppelops/aegis" alt="Latest Release"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="Apache 2.0 License"></a>
</p>

<p align="center">
  <a href="#what-aegis-does">Features</a> ·
  <a href="#web-console">Web Console</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#example-configurations">Examples</a> ·
  <a href="#documentation">Docs</a>
</p>

![Aegis Console: Overview](docs/assets/console-overview.png)

---

## Why Aegis?

IP blocklists alone miss cloud and residential scrapers, and plain JavaScript puzzles are easily solved by headless browsers. Aegis runs inline in a single static Go binary (`CGO_ENABLED=0`) with no required companion services: ordinary browser requests go straight to your origin, while suspicious traffic climbs a configurable ladder from **Argon2id Proof-of-Work** and **headless/faked-input checks** through **press-and-hold** and **visual/audio code step-up**, backed by an embedded **OWASP Coraza WAF**, **trap paths**, and **behavioral rate buckets**.

---

## What Aegis does

| Area | Capabilities |
| :--- | :--- |
| **Risk-scored challenge ladder** | Scores every request from IP feeds, rate buckets, origin latency backpressure, and policy rules. Escalates from `metarefresh` → **Argon2id (WebAssembly)** or SHA-256 Proof-of-Work → **headless browser & faked-input checks** → **press-and-hold & 6-digit visual/audio code step-up** → HTTP `403` block. |
| **Embedded WAF & Trap Paths** | Built-in **Coraza WAF** with **OWASP Core Rule Set v4** (Enforce or Watch only, per-route overrides) plus decoy **trap paths** (`/.env`, `/wp-login.php`, custom prefixes) that automatically ban scanners on contact. |
| **Verified crawlers, threat lists & Agent Auth** | **14 built-in auto-synced starter feeds** (Googlebot, Bingbot, Applebot, OpenAI SearchBot/GPTBot/ChatGPT-User, PerplexityBot/Perplexity-User, Spamhaus DROP v4/v6, Emerging Threats, CINS Army, and datacenter ranges), **RFC 9421 Ed25519 Web Bot Auth** & **Poppy 1.0 (Personal Agent Protocol)** cryptographic verification, and zero-signup auto-fetched **ASN & Country MMDB** presets (or your own MaxMind MMDB). |
| **AI Agent, MCP & A2A ready** | First-class `mcp`, `a2a`, and `agent` route types answer blocks and challenges with clean JSON / JSON-RPC errors (never HTML challenge pages), track JSON-RPC methods and tools without storing arguments, and support per-MCP-session rate buckets. |
| **Behavioral buckets & replay defense** | Sharded, memory-capped GCRA leaky buckets catch request bursts, 404/401 storms, challenge abandonment, invalid `/verify` attempts, and pass-cookie replay across client bindings (TLS **JA4**, IP prefix, ASN, User-Agent). |
| **Web Console & CLI** | Optional `aegis-ui` Console with dark/light themes, real-time **Events** stream (**Flat** & **By entity** grouping, server-side `?path=`/`?ip=`/`?entity=`/`?tag=` search, CSV export, right-click Allow/Challenge/Block/Ban with `1h`/`24h`/`7d`/permanent expiry across IP, Subnet, ASN, UA, Header FP, Country, or Path), Overview **Challenged & blocked paths** false-positive visibility, plain-English **visual rule builder**, interactive **Test request** simulator, persistent event history (`memory`, embedded `file`, SQLite, PostgreSQL, MySQL, ClickHouse), Passkeys (WebAuthn), OIDC SSO, read-only Control API tokens (`server.admin.read_tokens_*`), and `aegisctl` (CLI + `top` TUI). |
| **Single binary & modular** | Runs inline as an HTTP/TLS 1.3 reverse proxy (with native Go stdlib JA4 fingerprinting and PROXY protocol v2) or as a `forward-auth` verifier for Traefik, Nginx, and Caddy. Stores bans in memory, embedded `bbolt`, or zero-dep Redis/Valkey. Includes optional read-only Cloudflare integration + CSV/Terraform ban export, Prometheus + Grafana metrics, and public `pkg/plugin` / `pkg/engine` / `pkg/codestep` extension points. |

---

## Web Console

Inspect live traffic, pause the stream, export filtered rows to CSV, or **right-click any row** to allow, challenge, block, or ban by IP, ASN, User-Agent, or path — opening the visual rule builder on that route's actual policy profile.

![Aegis Console: Events stream and right-click actions](docs/assets/console-events.png)

<details>
<summary>More Web Console screenshots (IP lists &amp; crawlers, Scoring &amp; challenges, Profiles &amp; rules)</summary>

#### Protection — IP lists & crawlers
Manage threat blocklists, cloud/datacenter actions per profile, and verified search/AI crawler safelists in one place.

![Aegis Console: IP lists and crawlers](docs/assets/console-protection.png)

#### Protection — Scoring & challenges
Tune enforcement mode, score thresholds, Argon2id WebAssembly Proof-of-Work difficulty, pass cookie bindings, and step-up verification.

![Aegis Console: Scoring and challenges](docs/assets/console-challenges.png)

#### Profiles & rules
Toggle starter rule presets per profile and author custom rules in plain English (with full CEL support under Advanced).

![Aegis Console: Profiles and rules](docs/assets/console-rules.png)

</details>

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
| Demo PoW Challenge | `http://127.0.0.1:8080/challenge-me` | Triggers the Proof-of-Work challenge out of the box (keys auto-generated on first start) |
| Aegis Web Console | `http://127.0.0.1:9095` | Live events, bans, visual rule builder, request simulator, and live settings |
| Prometheus | `http://127.0.0.1:9091` | Scrapes loopback `/metrics` |
| Grafana (optional) | `http://127.0.0.1:3000` | Only with `--profile grafana`: pre-provisioned *Aegis Edge Overview* dashboard |

### 2. Prebuilt containers (`ghcr.io/doppelops/aegis`)

Multi-arch (`linux/amd64`, `linux/arm64`) Cosign-signed images are published to GitHub Container Registry:

```bash
# Proxy to a service on host port 3000
docker run --rm --stop-timeout 20 -p 8080:8080 \
  --add-host=host.docker.internal:host-gateway \
  ghcr.io/doppelops/aegis:latest --upstream http://host.docker.internal:3000

# Or mount a custom aegis.yaml
docker run --rm --stop-timeout 20 -p 8080:8080 \
  -v "$PWD/aegis.yaml:/etc/aegis/aegis.yaml:ro" \
  ghcr.io/doppelops/aegis:latest --config /etc/aegis/aegis.yaml
```

The standalone Web Console container is published at `ghcr.io/doppelops/aegis-ui:latest`. By default `aegis-ui` binds loopback and rejects off-loopback `Host` headers to prevent DNS rebinding. Key environment variables when exposing the Console on a LAN, VPN, or domain:

| Variable | Purpose |
| :--- | :--- |
| `AEGIS_UI_LISTEN` | Listen address (e.g. `0.0.0.0:9095`) |
| `AEGIS_UI_ALLOWED_HOSTS` | Comma-separated allowed `Host` headers (e.g. `10.0.0.50,console.example.com`) |
| `AEGIS_UI_PASSWORD` / `AEGIS_UI_PASSWORD_FILE` | Console login password (or `AEGIS_UI_ALLOW_ANONYMOUS=true` behind an authenticating proxy) |
| `AEGIS_UI_TRUSTED_PROXIES` | Proxy/tunnel CIDRs so login and passkey rate limits isolate real client IPs via `X-Forwarded-For` |
| `AEGIS_UI_INSTANCE_NAME` / `AEGIS_UI_INSTANCE_ENV` | Label and environment badge (`prod`, `staging`, `dev`, `test`) shown in the header, login page, and browser tab |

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

<details>
<summary>Remote admin API, mTLS, and PaaS deployment notes</summary>

Plaintext `admin_listen` (`/healthz`, `/readyz`, `/metrics`, `/api/v1/*`) binds only to loopback (`127.0.0.1:9090`). Use `server.admin.token_env` / `token_file` for full Control API access and optional `server.admin.read_tokens_env` / `read_tokens_file` for least-privilege read-only clients (dashboards, monitoring, or read-only MCP integrations — writes return HTTP `403`). When `aegis` and `aegis-ui` (or `aegisctl`) run on separate hosts, generate a P-384 mTLS bundle with `aegis keygen --mtls --hosts <aegis-host> --out-dir ./certs` and supply the PEMs via files (`*_file`) or environment variables (`mtls_client_ca_env`, `tls_cert_env`, `tls_key_env` on `aegis`; `AEGIS_CA_CERT_PEM`, `AEGIS_CLIENT_CERT_PEM`, `AEGIS_CLIENT_KEY_PEM` on `aegis-ui` and `aegisctl`, accepting raw PEM or base64).

Remote admin mTLS requires a direct TCP path to `admin_listen` (such as a private network or raw TCP proxy); it cannot pass through an HTTPS-terminating public edge that strips client certificates. See [examples/remote-mtls.yaml](examples/remote-mtls.yaml) and [ADR-0006](docs/adr/0006-crypto-agility-pq-readiness-and-admin-auth.md). For Kubernetes pods running `distroless/static:nonroot`, use a `tcpSocket` probe or a co-located sidecar in the same pod network namespace.

</details>

---

## Example configurations

- [examples/basic.yaml](examples/basic.yaml) — minimal reverse proxy starter
- [examples/production.yaml](examples/production.yaml) — production stack (verified crawlers, policy presets, behavioral buckets, backpressure, external threat feeds, and read-only Cloudflare)
- [examples/verified-crawlers.yaml](examples/verified-crawlers.yaml) — verified crawler presets and RFC 9421 Web Bot Auth
- [examples/presets.yaml](examples/presets.yaml) — built-in AI-scraper, AI-training, probe, agent-endpoint, and link-preview presets
- [examples/forward-auth.yaml](examples/forward-auth.yaml) — Traefik, Nginx, and Caddy `forward-auth` with redirect challenges
- [examples/remote-mtls.yaml](examples/remote-mtls.yaml) — separate-host deployment with TLS 1.3 mTLS Control API loaded from env vars
- [deploy/systemd/aegis.service](deploy/systemd/aegis.service) — hardened `DynamicUser=yes` systemd unit (`LoadCredential=` ready)

---

## Documentation

### Guides
- [Behind a Cloudflare Tunnel](deploy/tunnel/README.md) — public deployment fronting multiple sites with no inbound ports and the Console on your LAN
- [Putting a site behind Aegis](docs/ADDING_A_SITE.md) — adding a route, detaching Pages/Workers, watch-only start, and `aegisctl check`
- [Configuration and Policy Guide](docs/CONFIG.md) — evaluation precedence, CEL variables, integrations, and live reload
- [Architecture](docs/ARCHITECTURE.md) — package layout, request lifecycle, plugin seams, and concurrency invariants
- [Threat Model and Failure-Mode Matrix](docs/THREAT_MODEL.md) — adversary mitigations and fail-open/fail-closed behavior
- [Reputation Hub Wire & MMDB Contract](docs/reputation-hub-v1.md) — privacy-minimized IP/ASN sighting sharing (`reputation.share: false` to opt out; EU/EEA/UK/CH residential IPs excluded by default unless `reputation.share_eu_ips: true`; idle while `reputation.hub_url` is empty) and `.mmdb` reputation feed format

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
