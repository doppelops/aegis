# Changelog

All notable changes to Aegis are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Verified-crawler User-Agent impersonation scoring:** Built-in verified-crawler feed presets (`googlebot`, `bingbot`, `applebot`, `openai-searchbot`, `openai-chatgpt-user`, `openai-gptbot`) now add a `+50` risk score (reaching the default PoW threshold of `40`) with tag and reason `crawler_impersonation:<preset>` when a request claims that crawler's `User-Agent` from an IP outside its loaded feed. Fails open when a feed is not configured, failed to load, or is empty; configurable per feed via `feeds[].impersonation_check` (`score` or `off`) and `feeds[].impersonation_score` (`[1,100]`).
- **Per-route request header stripping:** `server.proxy.routes[].strip_request_headers` lists header names removed before proxying to that route's upstream (`Host` is rejected; use `rewrite_host`). Also in the Web Console Routes editor.
- **Access log:** `server.access_log: true` (proxy mode, off by default, restart-only) logs one line per request to stdout: client IP, country, ASN, method, host, path (without the query string), User-Agent (first 256 bytes), status, route, action, score, reason and duration. Platforms where the admin API is unreachable, such as Render, can now see each decision in their logs.

### Fixed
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
