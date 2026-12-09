# Changelog

All notable changes to Aegis are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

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
