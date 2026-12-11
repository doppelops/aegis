# Changelog

All notable changes to Aegis are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.5.2] - 2026-12-10

### Added
- **Domains in the menu:** shows how many domains you have, with a warning sign when a web address needs attention, so you do not have to open the page to find out.
- **A clearer Add site form:** it asks where your website is hosted, explains each box in plain words, refuses a website address that is mistyped or is your own domain (checked with validator.js), and lists what to do after saving.

### Fixed
- **Honeypot bans show as Auto:** the example honeypot now marks its bans as automatic, like the router-log reader, so they rank below safelists and never replace a ban you made.

### Changed (check these when upgrading)
- **Grafana is optional:** the compose files no longer start it. To keep it, set `COMPOSE_PROFILES=grafana` in `.env`, or add `--profile grafana` to the `docker compose` command.

## [0.5.1] - 2026-12-10

### Security
- Built with Go 1.26.12, which fixes five flaws in Go's standard library that Aegis could reach. No binaries or container images were published for 0.5.0; use 0.5.1.

## [0.5.0] - 2026-12-10

A security release. Everyone on 0.4.0 or earlier should upgrade.

### Changed (check these when upgrading)
- **Web Bot Auth** accepts a signature only when it was made for one of your hostnames: those on proxy routes, or the new `web_bot_auth.hosts`. Set it if your only route is `*` or you use forward-auth, or no bot is verified.
- **Protocol upgrades:** only WebSocket upgrades are passed to your site.
- **Visitor address:** the first header in `identity.client_ip_headers` that is present decides; later ones are not tried when it is unusable.
- **Passes remember how hard the challenge was:** a visitor who solved an easy one is challenged again when a request calls for a much harder one. A pass from the self-test address no longer works on your sites.
- **Limits on the public port:** at most 10000 connections at once (`server.max_connections`), and an upload that stalls for 30s or averages under 500 bytes a second is dropped (`server.request_body_timeout`). Set either to `0` to remove the limit.
- **Repeated headers:** in rule expressions, `headers["X-Name"]` is now every value of a repeated header joined with `, ` (before: only the first). In blocking rules use `.contains()` or `.matches()` rather than `==`.
- **Stricter addresses:** Aegis now refuses a `Host` with several `:` that is not an IPv6 address, a path with a double-encoded `/`, `\`, `;`, null byte or `..`, and (forward-auth) a `#` in the path. Extra `/` at the start of a path are removed before the request reaches your site.
- **Passkeys:** adding one asks for your password again, and changing a password removes that account's passkeys.
- **Example Grafana:** signing in is off until you set `GRAFANA_ADMIN_PASSWORD`; viewing dashboards works as before.
- **Syslog bridge:** only the router's firewall messages are counted, and IPv6 addresses are counted and banned by `/56` network (`SYSLOG_IPV6_PREFIX_BITS`).

### Security
- A rule in trial mode (`mode: shadow`) no longer stops later rules from applying.
- One visitor can no longer fill the used-challenge cache, make your site look overloaded, or grow the event history without limit with made-up hostnames.
- Live event streams end when their token, certificate, session or passkey is withdrawn; removing a passkey from `passkeys.json` takes effect without a restart; one console account can hold at most 6 live streams.
- The syslog bridge retries a ban that failed.
- The console offers a domain seen in traffic for setup only when it is a valid hostname, and the rule editor reports a network number it cannot read instead of dropping it.
- Host and path rules now apply to other spellings of the same address.
- A config can no longer use YAML aliases to take up very large amounts of memory.
- The example compose files let you set `AEGIS_UI_COOKIE_SECURE`.

## [0.4.0] - 2026-12-10

### Security
- **Reject opaque request targets (affects `v0.3.1`):** crafted requests like `GET x:http://host/admin` that parse as `URL.Opaque` with an empty path are now rejected with `400 Bad Request` instead of evaluating as `/` and forwarding verbatim.
- **Bound `Host` and request headers:** oversized (> 260-byte) or malformed `Host` headers are rejected with `400`, event hosts are truncated and cloned, HTTP `MaxHeaderBytes` is lowered to 64 KiB, and `req.host` matching normalizes case, port, and trailing dots.
- **Dial-time SSRF protection:** outbound HTTP clients for alert webhooks, remote feeds, GeoIP MMDB auto-fetch, `POST /api/v1/check`, and Web Bot Auth directories now enforce dial-time IP guards blocking loopback, unspecified, link-local/cloud-metadata, and multicast targets (with RFC1918/ULA/CGNAT also blocked on HTTPS Web Bot Auth directories, while LAN feeds/GeoIP/webhooks and split-DNS site checks continue to work).
- **Harden traps, WAF, feeds, and syslog bans:** IPv6 trap hits now ban the `/64` prefix; browser-initiated cross-site/subresource requests no longer trigger trap auto-bans or `/verify` failure bans; trial (`mode: shadow`) rules no longer disable WAF or traps; full WAF inspection runs under the concurrency cap; empty HTTP 200 feed replies keep the last-known-good snapshot; `POST /api/v1/decisions` supports `automated: true` (used by `deploy/syslog`) so sidecar bans stay below manual operator bans and verified crawlers; and the spoofable `link-previews` preset is removed from shipped examples.
- **Harden Console & Control API:** `PUT /api/v1/config` re-verifies server-only invariants atomically under the reload lock and binds webhook URLs per webhook name; Console login rate limiting uses per-IP/IPv6-`/64` buckets (with opt-in `AEGIS_UI_TRUSTED_PROXIES` / `--trusted-proxies` for reverse proxies) and never locks out clean IPs under a global flood; empty configured password files fail startup; deleting a passkey immediately invalidates sessions minted by that passkey; `/verify` enforces a 10s body read deadline; and challenge/API responses send `X-Content-Type-Options: nosniff`.

### Removed
- **CrowdSec integration (breaking):** Aegis no longer pulls decisions from or sends alerts to a CrowdSec Local API. A config that still has a `crowdsec:` block loads, ignores it and warns (in the log and in the console's validate result), so those bans stop applying after the upgrade. Also removed: `PUT /api/v1/integrations/crowdsec/connection`, `integrations.crowdsec` in `GET /api/v1/status`, `aegisctl integrations test crowdsec`, and the `aegis_crowdsec_*` metrics. A key or password saved from the console stays in the `secrets` directory until you delete it.
- **Aegis is read-only with Cloudflare (breaking, [ADR-0012](docs/adr/0012-cloudflare-read-only.md)):** Aegis no longer writes to a Cloudflare account. Removed the IP-list sync, the ASN WAF rule, automatic Under Attack, `aegis cloudflare setup` (including `--asn-header`), and the `aegis_cloudflare_actions_total` / `aegis_cloudflare_errors_total` metrics. The `cloudflare:` block keeps `enabled`, the token source, `account_id` and `zones`; a config that still sets a removed write setting loads with that setting ignored and a warning naming it. `GET /api/v1/status` now reports `cloudflare` as `{enabled, token_set, zones}`. To block Aegis bans at Cloudflare's edge, upload Aegis's Cloudflare CSV/JSON export to your IP list; the visitor-network header rule is now a documented dashboard step.

### Added
- **Argon2id WebAssembly Proof-of-Work ([ADR-0015](docs/adr/0015-argon2id-proof-of-work.md)):** memory-hard PoW (`pow-argon2id`) with a committed reproducible Rust WASM solver (`make wasm-check`), `wasm_fallback: reject` default, spend-before-verify, bounded concurrency, and per-IP `/verify` limits.
- **Automated-browser checks (`challenge.automation`):** optional `off | observe | enforce` detection of stock Playwright, Puppeteer, and Selenium browsers during challenge verification.
- **Built-in trap paths, public blocklist presets, and alert webhooks:** `traps:` denies or auto-bans scanners hitting decoy WordPress and dotfile paths; `feeds:` adds keyless community blocklist presets (`spamhaus-drop`, `spamhaus-dropv6`, `emergingthreats-compromised`, `cins-army`); `alerts:` dispatches JSON, Slack, and Discord spike webhooks.
- **Automated GeoIP/ASN MMDB lookup (`identity.geoip`):** optional keyless daily in-memory ASN and country MMDB auto-fetch (plus server-only custom HTTPS URLs) enriching both web and ingested router events.
- **Web Console authentication, RBAC, and Protection Monitor ([ADR-0016](docs/adr/0016-console-auth-and-rbac.md)):** multi-user Argon2id/bcrypt YAML accounts (`aegis-ui hash-password`), `admin` and `read-only` roles, OIDC (Auth Code + PKCE), WebAuthn passkeys, and a single-pane Protection Monitor dashboard with interactive Apache ECharts visualizations.
- **Native router/firewall log ingestion (`POST /api/v1/events`) and standalone syslog sidecar (`deploy/syslog/`):** ingests `firewall.drop` events with optional automated bans.
- **Connect Cloudflare and alert webhooks through the Control API:** no more creating secret files on the server by hand. New admin endpoints under `/api/v1/integrations/` save keys, tokens and webhook addresses into Aegis's own private `secrets` directory, never return them, and apply the change without a restart. Needs `server.admin.writable: true`.
- **Protection summary:** `GET /api/v1/events/summary` reports what was stopped over a time range, which protection stopped it, the top networks, countries and sites, router drops, and a timeline.
- **See which networks visitors come from, and challenge datacenters:** events now carry `asn_org` (the network owner's name, from your ASN database; also `req.asn_org` in rules) and `datacenter: true` for addresses on a datacenter feed, including router logs. Two new feed presets list hosting and cloud networks (`datacenters-ipv4`, `server-ips`), and the `datacenter-challenge` policy preset asks those visitors for a proof of work. All off until configured. SQL event history gains `asn_org` and `datacenter` columns on first start; an older Aegis will then refuse to write to those tables.
- **Control how long router and firewall logs are kept:** `events.history.ingested` gives them their own `keep` and `max_events`, or turns saving them off, without a restart. `POST /api/v1/events/prune` deletes stored events on demand (and can shrink the file), `GET /api/v1/events/stats` shows how much is stored, and `events.outputs[].scope` writes only router logs or everything but them. Nothing changes until you set it. The `file` backend moves already stored router logs into their own bucket on first start; an older Aegis reading that file will not show them.
- **Optional web application firewall ([ADR-0017](docs/adr/0017-optional-coraza-waf.md)):** `waf.enabled: true` checks requests with Coraza and the OWASP Core Rule Set on their way to the upstream. Starts in `mode: observe` (records, blocks nothing); `enforce` blocks; each route can override. Off by default, proxy mode only; build with `-tags aegis_no_waf` to leave it out.
- **Event history in a database ([ADR-0014](docs/adr/0014-database-event-history.md)):** `events.history.backend: sqlite`, `postgres`, `mysql` (also MariaDB) or `clickhouse` keeps history in two plain tables you can query with your own tools (Postgres: TimescaleDB hypertable compatible). Databases keep every visit by default; `keep: 0` on Postgres leaves retention to the database. The connection string comes from `dsn_env`/`dsn_file`, and a database that is down never stops Aegis from starting. `allowed_sample_percent` now defaults by backend when it is not set (1 for `file`, 100 for a database). Tables are created and upgraded by goose migrations. ClickHouse keeps every event and uses a table TTL for `keep`. Build tags `aegis_no_sqlite`, `aegis_no_postgres`, `aegis_no_mysql` and `aegis_no_clickhouse` leave a driver out of a smaller build.
- **Domains report:** `GET /api/v1/domains` lists every hostname from your sites, the traffic Aegis saw (event history, default the last 7 days) and your Cloudflare settings, grouped by registered domain (Public Suffix List), each with a status: protected, watch-only, no traffic, caught only by the catch-all site, reaching no site, or named in Cloudflare but not set up. Domains are a view, not a setting: sites still own their hostnames.
- **Export bans for Cloudflare, applied by you ([ADR-0013](docs/adr/0013-cloudflare-export.md)):** `GET /api/v1/export/cloudflare` and `aegisctl export cloudflare` prepare the active bans in Cloudflare's IP list CSV and list-items formats, with the custom rule expressions to paste (IP list and ASN), and list what was left out and why (private addresses, ranges broader than /24 or /48, trusted proxies and Cloudflare's own ranges, JA4 bans, past 10,000 items). Aegis sends nothing to Cloudflare.
- **Idempotent `aegis keygen --if-missing` and out-of-the-box Docker Compose PoW demo:** Added `--if-missing` to `aegis keygen` (skips cleanly when `--out` already exists as a regular file) and wired a hardened one-shot `aegis-init` service in `examples/docker-compose.yml` to generate `/var/lib/aegis/keys.json` on first start. `examples/compose/aegis.yaml` now enables the built-in policy presets (`public-discovery`, `common-probes`, `ai-scrapers`) and adds a `/challenge-me` demo rule so `docker compose up` demonstrates the SHA-256 PoW challenge immediately without weakening fail-closed key requirements in `aegis`.
- **Verified-crawler User-Agent impersonation scoring:** Built-in verified-crawler feed presets (`googlebot`, `bingbot`, `applebot`, `openai-searchbot`, `openai-chatgpt-user`, `openai-gptbot`) now add a `+50` risk score (reaching the default PoW threshold of `40`) with tag and reason `crawler_impersonation:<preset>` when a request claims that crawler's `User-Agent` from an IP outside its loaded feed. Fails open when a feed is not configured, failed to load, or is empty; configurable per feed via `feeds[].impersonation_check` (`score` or `off`) and `feeds[].impersonation_score` (`[1,100]`).
- **Per-route request header stripping:** `server.proxy.routes[].strip_request_headers` lists header names removed before proxying to that route's upstream (`Host` is rejected; use `rewrite_host`). Also in the Web Console Routes editor.
- **Access log:** `server.access_log: true` (proxy mode, off by default, restart-only) logs one line per request to stdout: client IP, country, ASN, method, host, path (without the query string), User-Agent (first 256 bytes), status, route, action, score, reason and duration. Platforms where the admin API is unreachable, such as Render, can now see each decision in their logs.

### Fixed
- **Web Console off-loopback `Host` rejection UX:** When `aegis-ui` rejects a non-loopback `Host` header (default DNS-rebinding protection), browser requests (`Accept: text/html`) now receive a minimal, self-contained HTML `403` page with a strict hash-pinned CSP naming the rejected host and showing how to allow it via `AEGIS_UI_ALLOWED_HOSTS=<host>` or `--allowed-hosts=<host>`, while API clients continue to receive JSON `{"error":"disallowed Host header"}`. Rejected hosts also emit a rate-limited one-line server-side `WARN` log.
- **`ai-scrapers` preset now matches `curl/`:** `preset:ai-scrapers:http-clients` now includes `curl/` alongside `python-requests`, `Go-http-client`, `Wget`, and other generic HTTP clients.
- **`rewrite_host` routes to Cloudflare-fronted upstreams (Render and others):** these routes now drop `CF-Connecting-IP`, `CF-Connecting-IPv6` and `True-Client-IP` before proxying. Cloudflare refused requests that arrived already carrying `CF-Connecting-IP` (error 1000, "DNS points to prohibited IP"), so every request from Aegis on Render to another Render service failed. The origin still receives the client address in `X-Forwarded-For` (see below).
- **Origins now see the client Aegis evaluated:** behind a trusted proxy, Aegis sent the proxy's own address (for example `::1` on Render) as `X-Forwarded-For`. It now sends the client it resolved from that proxy's headers in `X-Forwarded-For` and `X-Real-IP`, and `X-Forwarded-Proto: https` when the proxy reported HTTPS. `X-Real-IP` is always overwritten, so a client outside `identity.trusted_proxies` can no longer pass its own value to the origin; such clients are still forwarded as the connecting address.

## [0.3.1] - 2026-12-09

### Added
- **One-command P-384 mTLS bundle generator:** `aegis keygen --mtls --hosts <names/ips> --out-dir <dir>` creates a dedicated `0600` P-384 CA, server cert/key, and client cert/key using Go stdlib only.
- **Env-var mTLS PEM support for remote admin deployments:** Added `server.admin.mtls_client_ca_env`, `tls_cert_env`, and `tls_key_env` (redacted in `/api/v1/config`) on `aegis`, plus `AEGIS_CA_CERT_PEM`, `AEGIS_CLIENT_CERT_PEM`, and `AEGIS_CLIENT_KEY_PEM` on `aegis-ui` and `aegisctl` (accepting raw PEM, `\n`-escaped PEM, or base64 PEM), alongside [examples/remote-mtls.yaml](examples/remote-mtls.yaml). Remote admin mTLS requires a direct TCP path to `admin_listen` (Render's private network on paid services, or platforms that pass raw TCP such as Fly or Railway TCP proxy); it does not work through Render's public HTTPS edge (TLS terminates at Render's edge on a single public port, so client certificates never reach Aegis) or on Render's free plan (free web services cannot receive private network traffic, per `render.com/docs/private-network`).
- **Per-route outbound `Host` rewriting:** Added `server.proxy.routes[].rewrite_host` (default `false`) in config and the Web Console Routes editor so Aegis can proxy cleanly to Host-routed platforms (Render, Fly, Cloud Run) while preserving `X-Forwarded-Host`.

## [0.3.0] - 2026-12-08

### Added
- **Core edge proxy and forward-auth:** Pure-Go (`CGO_ENABLED=0`) inline reverse proxy and `forward-auth` verifier with signed redirect challenge flows, direct TLS 1.3 with native stdlib JA4 fingerprinting, PROXY protocol v2, and optional MaxMind GeoIP MMDB enrichment.
- **Risk-tiered challenges and policy engine:** Structured YAML and canonical CEL policy rules, starter policy presets (`public-discovery`, `link-previews`, `common-probes`, `ai-scrapers`), external policy import support, `enforce`/`shadow` modes, multi-threaded WebWorker SHA-256 Proof-of-Work with custom HTML templates, and `HS256` fingerprint-bound pass tokens.
- **Behavioral engine and origin backpressure:** Sharded, memory-capped GCRA leaky buckets (bursts, 4xx storms, challenge abandonment and failure escalation, multi-binding `jti` cookie-replay detection, persistent `ban_ttl` auto-bans) and origin-latency backpressure.
- **Threat feeds, verified crawlers, and Web Bot Auth:** Local and remote HTTP CIDR/JSON feed syncer with ETag caching and fail-open retention, built-in verified-crawler presets (`googlebot`, `bingbot`, `applebot`, `openai-searchbot`), and stdlib Ed25519 RFC 9421 Web Bot Auth verification against synced JWK directories.
- **Storage and high availability:** Bounded in-memory store, embedded `bbolt` persistence, and zero-dependency pure-Go Redis/Valkey HA `StateStore` with a local hot-path mirror, bounded `HSCAN` reconciliation, TLS 1.3 and ACL `AUTH`, and local fallback (`aegis_store_fallback_active`).
- **Edge exporters and external LAPI connectors:** Optional Cloudflare edge exporter (Custom IP List, one Aegis-managed ASN WAF Custom Rule, hysteresis-gated Under Attack trigger, `dry_run: true` default) and bidirectional external LAPI decision and alert sync.
- **Control plane, CLI/TUI, and Web Console:** Frozen OpenAPI 3.1 Control API (`/api/v1/*` over Unix socket, loopback TCP, or TLS 1.3 mTLS), `aegisctl` CLI and live `top` TUI, separate Mantine v7 Web Console (`ui/`) with live protection settings and server-side `[REDACTED]` secret preservation, `SIGHUP` and `server.watch_reload`, and Prometheus and Grafana observability.
- **Generated references:** Auto-generated configuration reference, JSON Schema, OpenAPI 3.1 spec, Prometheus metrics reference, and CLI reference via `go generate ./...`.
