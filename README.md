<p align="center">
  <img src="docs/assets/aegis-mark.svg" width="88" height="88" alt="Aegis logo">
</p>

<h1 align="center">Aegis</h1>

<p align="center">
  <strong>Self-hosted bot and AI-scraper shield for websites, APIs, and MCP servers.</strong><br>
  Stops scrapers, headless browsers, and web attacks without third-party CAPTCHAs — while real visitors and verified search engines pass straight through.
</p>

<p align="center">
  <a href="https://github.com/doppelops/aegis/actions/workflows/ci.yml"><img src="https://github.com/doppelops/aegis/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/doppelops/aegis/releases/latest"><img src="https://img.shields.io/github/v/release/doppelops/aegis" alt="Latest Release"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="Apache 2.0 License"></a>
</p>

<p align="center">
  <a href="#what-aegis-does">What it does</a> ·
  <a href="#how-it-fits-into-your-stack">How it fits</a> ·
  <a href="#web-console">Web Console</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#capabilities-at-a-glance">Capabilities</a> ·
  <a href="#documentation">Docs</a>
</p>

![Aegis Console: Overview](docs/assets/console-overview.png)

---

## What Aegis does

Aegis sits in front of your web app, API, or AI/MCP server and filters out abusive automation on your own infrastructure — no Cloudflare lock-in and no third-party CAPTCHA widgets.

- **Stops scrapers and headless browsers without punishing humans:** Ordinary visitors browse straight through. Only suspicious traffic is challenged — starting with a brief automatic browser check and escalating to press-and-hold or a self-hosted 6-digit visual/audio code when a bot tries to fake it.
- **Separates good crawlers from unwanted AI scrapers:** Built-in auto-synced allowlists let verified search engines and chosen AI assistants through (by published IP ranges or cryptographic signatures), while blocking or challenging bulk training scrapers and fake crawler User-Agents.
- **Protects API, MCP, and AI agent routes cleanly:** Routes marked `mcp`, `a2a`, or `agent` respond to challenges and blocks with structured JSON / JSON-RPC errors (never HTML challenge pages), inspect JSON-RPC method and tool names without storing arguments, and support per-session rate limits.
- **Catches scanners and web attacks automatically:** Includes an optional built-in OWASP firewall (Coraza + CRS v4), decoy trap URLs (`/.env`, `/wp-login.php`, custom paths) that auto-ban probes on contact, and burst/404 rate limiting.
- **Gives you live visibility and one-click control:** The optional Web Console shows live traffic, highlights paths where real users might be getting challenged, and lets you right-click any row to allow, challenge, block, or ban by IP, subnet, network (ASN), User-Agent, country, or path.

---

## How it fits into your stack

- **Drop-in reverse proxy:** Run Aegis as a single Go binary or Docker container in front of your origin server — standalone with TLS 1.3 or behind any CDN, load balancer, or tunnel.
- **Plug into your existing proxy:** Run in `forward-auth` mode alongside **Traefik, Nginx, or Caddy** without replacing your ingress layer.
- **Zero required companion services:** Starts with a single binary and an in-memory store. Add `bbolt` or Redis/Valkey for shared ban state, SQLite/PostgreSQL/MySQL/ClickHouse for long-term event history, or Prometheus/Grafana for metrics whenever you need them.

> [!NOTE]
> Every integration is optional. With no external database, cache, or CDN connected, Aegis still scores traffic, runs challenges, blocks attacks, and serves the Web Console out of the box.

---

## Web Console

Inspect live traffic, pause the stream, group requests by visitor or crawler, export filtered rows to CSV, or **right-click any row** to allow, challenge, block, or ban (for `1h`, `24h`, `7d`, or permanently) — opening the plain-English rule builder on that route's actual policy profile.

![Aegis Console: Events stream and right-click actions](docs/assets/console-events.png)

<details>
<summary>More Web Console screenshots (IP lists &amp; crawlers, Scoring &amp; challenges, Profiles &amp; rules)</summary>

#### Protection — IP lists & crawlers
Manage threat blocklists, cloud/datacenter actions per profile, and verified search/AI crawler safelists in one place.

![Aegis Console: IP lists and crawlers](docs/assets/console-protection.png)

#### Protection — Scoring & challenges
Tune enforcement mode, score thresholds, Proof-of-Work difficulty, pass cookie bindings, and step-up verification.

![Aegis Console: Scoring and challenges](docs/assets/console-challenges.png)

#### Profiles & rules
Toggle starter rule presets per profile and write custom rules in plain English (with full CEL expressions available under Advanced).

![Aegis Console: Profiles and rules](docs/assets/console-rules.png)

</details>

---

## Quickstart

### 1. Try the full stack with Web Console (Docker Compose)

```bash
git clone https://github.com/doppelops/aegis.git
cd aegis
docker compose -f examples/docker-compose.yml up --build
# add --profile grafana before "up" to also start Grafana dashboards
```

| Service | URL | Notes |
| :--- | :--- | :--- |
| Aegis Proxy | `http://127.0.0.1:8080` | Proxies to a bundled test origin with starter presets active |
| Demo Challenge | `http://127.0.0.1:8080/challenge-me` | Triggers the Proof-of-Work challenge immediately (keys auto-generated on first start) |
| Web Console | `http://127.0.0.1:9095` | Live events, bans, visual rule builder, request simulator, and live settings |
| Prometheus | `http://127.0.0.1:9091` | Scrapes loopback `/metrics` |
| Grafana (optional) | `http://127.0.0.1:3000` | Starts only with `--profile grafana` (pre-provisioned overview dashboard) |

### 2. Run prebuilt containers (`ghcr.io/doppelops/aegis`)

Multi-arch (`linux/amd64`, `linux/arm64`) Cosign-signed images are published on GitHub Container Registry:

```bash
# Put Aegis in front of an app listening on host port 3000
docker run --rm --stop-timeout 20 -p 8080:8080 \
  --add-host=host.docker.internal:host-gateway \
  ghcr.io/doppelops/aegis:latest --upstream http://host.docker.internal:3000

# Or mount your own aegis.yaml
docker run --rm --stop-timeout 20 -p 8080:8080 \
  -v "$PWD/aegis.yaml:/etc/aegis/aegis.yaml:ro" \
  ghcr.io/doppelops/aegis:latest --config /etc/aegis/aegis.yaml
```

The standalone Web Console image is `ghcr.io/doppelops/aegis-ui:latest`. By default it binds loopback only and rejects unexpected `Host` headers to prevent DNS rebinding:

| Variable | Purpose |
| :--- | :--- |
| `AEGIS_UI_LISTEN` | Listen address (e.g. `0.0.0.0:9095`) |
| `AEGIS_UI_ALLOWED_HOSTS` | Comma-separated allowed `Host` headers (e.g. `10.0.0.50,console.example.com`) |
| `AEGIS_UI_PASSWORD` / `AEGIS_UI_PASSWORD_FILE` | Console login password (or `AEGIS_UI_ALLOW_ANONYMOUS=true` behind an authenticating proxy) |
| `AEGIS_UI_TRUSTED_PROXIES` | Proxy/tunnel CIDRs so login rate limits track real client IPs via `X-Forwarded-For` |
| `AEGIS_UI_INSTANCE_NAME` / `AEGIS_UI_INSTANCE_ENV` | Name and environment badge (`prod`, `staging`, `dev`, `test`) shown in the Console |

### 3. Static binaries or build from source

Download signed archives from [GitHub Releases](https://github.com/doppelops/aegis/releases/latest) (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `freebsd/amd64`), or build with Go 1.26+:

```bash
CGO_ENABLED=0 go build -o bin/aegis ./cmd/aegis
CGO_ENABLED=0 go build -o bin/aegisctl ./cmd/aegisctl

# Generate 0600 signing keys, an admin bearer token, and an optional P-384 mTLS bundle
./bin/aegis keygen --out keys.json
./bin/aegis keygen --admin-token --out admin.tokens
./bin/aegis keygen --mtls --hosts aegis,localhost,127.0.0.1 --out-dir ./certs

# Start Aegis and inspect traffic from the terminal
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

## Capabilities at a glance

| Area | Details |
| :--- | :--- |
| **Risk-scored challenge ladder** | Scores requests from IP feeds, rate buckets, origin backpressure, and policy rules. Escalates from lightweight `metarefresh` → **Argon2id (WebAssembly)** or SHA-256 Proof-of-Work → **headless browser & faked-input checks** → **press-and-hold & 6-digit visual/audio code step-up** → HTTP `403` block. |
| **Verified crawlers & Agent Auth** | **14 built-in auto-synced feeds** (Googlebot, Bingbot, Applebot, OpenAI SearchBot/GPTBot/ChatGPT-User, PerplexityBot/Perplexity-User, Spamhaus DROP v4/v6, Emerging Threats, CINS Army, and datacenter ranges), **RFC 9421 Ed25519 Web Bot Auth** & **Poppy 1.0** signature verification, plus zero-signup **ASN & Country MMDB** presets (or your own MaxMind MMDB). |
| **AI Agent, MCP & A2A routes** | Native `mcp`, `a2a`, and `agent` route types return JSON / JSON-RPC errors (`429` / `403`), track JSON-RPC methods and tools without storing arguments, and support per-MCP-session rate limits. |
| **Embedded WAF & Trap Paths** | Optional **Coraza WAF** with **OWASP Core Rule Set v4** (Enforce or Watch only, per-route overrides) plus decoy **trap paths** that automatically ban scanners on contact. |
| **Rate buckets & replay defense** | Memory-capped GCRA leaky buckets detect request bursts, 404/401 storms, challenge abandonment, and pass-cookie replay across client bindings (TLS **JA4**, IP prefix, ASN, User-Agent). |
| **Console, CLI & Integrations** | Web Console (`aegis-ui`) with dark/light themes, Passkeys (WebAuthn), OIDC SSO, live **Events** (**Flat** & **By entity**), Overview **Challenged & blocked paths**, plain-English rule builder, interactive **Test request** simulator, `aegisctl` CLI + `top` TUI, Prometheus metrics, read-only Cloudflare status + CSV/Terraform ban export, and Go extension seams (`pkg/plugin`, `pkg/engine`, `pkg/codestep`). |

---

## Example configurations

- [examples/basic.yaml](examples/basic.yaml) — minimal reverse proxy starter
- [examples/production.yaml](examples/production.yaml) — production stack (verified crawlers, policy presets, rate buckets, backpressure, threat feeds, and read-only Cloudflare)
- [examples/verified-crawlers.yaml](examples/verified-crawlers.yaml) — verified crawler presets and RFC 9421 Web Bot Auth
- [examples/presets.yaml](examples/presets.yaml) — built-in AI-scraper, AI-training, probe, agent-endpoint, and link-preview presets
- [examples/forward-auth.yaml](examples/forward-auth.yaml) — Traefik, Nginx, and Caddy `forward-auth` with redirect challenges
- [examples/remote-mtls.yaml](examples/remote-mtls.yaml) — separate-host deployment with TLS 1.3 mTLS Control API via env vars
- [deploy/systemd/aegis.service](deploy/systemd/aegis.service) — hardened `DynamicUser=yes` systemd unit (`LoadCredential=` ready)

---

## Documentation

### Guides
- [Behind a Cloudflare Tunnel](deploy/tunnel/README.md) — fronting multiple sites with no inbound ports and the Console on your LAN
- [Putting a site behind Aegis](docs/ADDING_A_SITE.md) — adding a route, watch-only start, and `aegisctl check`
- [Configuration and Policy Guide](docs/CONFIG.md) — evaluation precedence, CEL variables, integrations, and live reload
- [Architecture](docs/ARCHITECTURE.md) — package layout, request lifecycle, plugin seams, and concurrency invariants
- [Threat Model and Failure-Mode Matrix](docs/THREAT_MODEL.md) — adversary mitigations and fail-open/fail-closed behavior
- [Reputation Hub Wire & MMDB Contract](docs/reputation-hub-v1.md) — optional privacy-minimized IP/ASN sighting sharing and `.mmdb` reputation feed format (idle unless `reputation.hub_url` is set)

### Auto-generated references (`go generate ./...`)
- [Configuration Reference](docs/reference/config.md) and [JSON Schema](docs/reference/config.schema.json)
- [Control API v1 OpenAPI 3.1 Spec](docs/reference/openapi.yaml)
- [Prometheus Metrics Reference](docs/reference/metrics.md)
- [CLI Reference (`aegis` and `aegisctl`)](docs/reference/cli.md)

### Engineering and governance
- [Architecture Decision Records (ADRs)](docs/adr/)
- [Engineering and Testing Standards](docs/ENGINEERING.md)
- [Contributing](CONTRIBUTING.md), [Security Policy](SECURITY.md), and [Changelog](CHANGELOG.md)
