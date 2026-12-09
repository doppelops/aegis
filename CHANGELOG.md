# Changelog

All notable changes to Aegis are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.3.0] - 2026-12-08

### Added
- **Core Edge Proxy & Forward-Auth:** Pure-Go (`CGO_ENABLED=0`) inline reverse proxy and `forward-auth` verifier (with signed redirect challenge flows), direct TLS 1.3 with native stdlib JA4 fingerprinting, PROXY protocol v2, and optional MaxMind GeoIP MMDB enrichment.
- **Risk-Tiered Challenges & Policy Engine:** Structured YAML + canonical CEL policy rules, starter policy presets (`public-discovery`, `link-previews`, `common-probes`, `ai-scrapers`), external policy import support, `enforce`/`shadow` modes, multi-threaded WebWorker SHA-256 Proof-of-Work with customizable HTML templates, and `HS256` fingerprint-bound pass tokens.
- **Behavioral Engine & Origin Backpressure:** Bounded sharded GCRA leaky buckets (bursts, 4xx storms, challenge abandonment/failure escalation, multi-binding `jti` cookie-replay detection, persistent `ban_ttl` auto-bans) and adaptive origin-latency backpressure.
- **Threat Feeds, Verified Crawlers & Web Bot Auth:** Local and remote HTTP CIDR/JSON feed syncer with ETag caching and fail-open retention, built-in verified-crawler presets (`googlebot`, `bingbot`, `applebot`, `openai-searchbot`), and pure-stdlib Ed25519 RFC 9421 Web Bot Auth verification against synced JWK directories.
- **Storage & High Availability:** Bounded in-memory store, embedded `bbolt` persistence, and zero-dependency pure-Go Redis/Valkey HA `StateStore` with local hot-path mirror, bounded `HSCAN` reconciliation, TLS 1.3 + ACL `AUTH`, and graceful local fallback (`aegis_store_fallback_active`).
- **Edge Exporters & External LAPI Connectors:** Optional Cloudflare edge exporter (Custom IP List, single Aegis-owned ASN WAF Custom Rule, hysteresis-gated Under Attack trigger, `dry_run: true` default) and bidirectional external LAPI decision/alert sync.
- **Operator Control Plane, CLI/TUI & Web Console:** Frozen OpenAPI 3.1 Control API (`/api/v1/*` over Unix socket, loopback TCP, or TLS 1.3 mTLS), `aegisctl` CLI + `top` live TUI, companion Mantine v7 Web Console (`ui/`) with full interactive protection settings and server-side `[REDACTED]` secret preservation, `SIGHUP` + `server.watch_reload`, and Prometheus + Grafana observability.
- **Self-Documenting References:** Auto-generated configuration reference, JSON Schema, OpenAPI 3.1 spec, Prometheus metrics reference, and CLI reference via `go generate ./...`.
