# Configuration and Policy Guide

> Authoritative schema and defaults are generated from Go structs:
> [Configuration Reference](reference/config.md), [JSON Schema](reference/config.schema.json), and [Runnable Examples](../examples/).

This guide explains how `aegis.yaml` works at runtime: evaluation precedence, structured and CEL policy rules, secret loading, Anubis policy imports, and live reload behavior.

---

## 1. Design principles

1. **Strict schema (`KnownFields(true)`):** Unknown YAML keys fail startup and reject reloads. Use [docs/reference/config.schema.json](reference/config.schema.json) for editor autocomplete and validation.
2. **No inline secrets:** Every secret uses `*_file` (path to a `0600` regular file, compatible with systemd `LoadCredential`, Render Secret Files, and Kubernetes Secrets) or `*_env` (environment variable name; admin mTLS `*_env` fields accept raw multiline PEM, `\n`-escaped PEM, or base64-encoded PEM). `GET /api/v1/config` redacts all secret references to `"[REDACTED]"`.
3. **Explicit `enforce` vs. `shadow` mode:** Set globally (`server.enforcement`), per route profile, or per terminal (`allow`/`deny`) rule. In `shadow` mode, Aegis runs the full pipeline, writes structured audit logs and `mode="shadow"` metrics, and forwards the request to the origin.

---

## 2. Trusted proxy and client identity

- Forwarding and metadata headers (`client_ip_headers`, `X-Forwarded-For`, `country_header`, `asn_header`, `ja4_header`) are ignored and stripped unless the TCP peer matches static `identity.trusted_proxies` (and `trusted_secret_header` matches in constant time when configured).
- `client_ip_headers` accepts single-IP headers only (for example `["CF-Connecting-IPv6", "CF-Connecting-IP"]`). When unset or absent, Aegis walks `X-Forwarded-For` right-to-left, skips trusted hops, and picks the first untrusted IP.
- Direct TLS termination computes native JA4 fingerprints from Go stdlib `tls.ClientHelloInfo` ([ADR-0007](adr/0007-ja4-via-stdlib-clienthelloinfo.md)). Native JA4 always overrides `ja4_header`.
- Request paths are canonicalized before routing and policy evaluation (`//` and `/./` collapse). Paths containing `..` traversal, `;` or `%3b`, NUL bytes, backslashes, or `%2f` return `400`.
- IPv6 prefix aggregation defaults to `/56` with a hard limit of `<= /64` (never `/128`) so `/64` address rotation cannot evade buckets or bans.

---

## 3. Evaluation precedence

Evaluation order is deterministic and returned in full by `POST /api/v1/explain`:

1. **Manual operator `deny` (`StateStore`):** Explicit bans from `/api/v1/decisions` short-circuit to `deny` ahead of safelists (respecting `server.enforcement`).
2. **Global safelist and Web Bot Auth:** Any matching `kind: safelist` feed (including verified crawler presets) or verified RFC 9421 Web Bot Auth directory with `action: allow` short-circuits to `allow`.
3. **Valid pass token (`aegis_pass`):**
   - A valid `HS256` MAC with a matching `binding_hash` skips challenge tiers, while still checking hard bans in `StateStore` and `bypass_pass: true` behavioral buckets.
   - A valid MAC with a mismatched binding clears the cookie, emits `token.binding_mismatch`, and re-evaluates the request without banning on a single shift. Seeing the same `jti` across `>= behavior.replay_threshold` distinct bindings within `behavior.replay_window` emits `token.replayed`.
4. **Signal pipeline:**
   - Feeds (`blocklist` short-circuits `deny` with `+90`, `challengelist` `+40`, `datacenter` `+15`, and verified-crawler preset impersonation `+50` by default when a loaded preset's `User-Agent` is claimed from an IP outside its feed, configurable via `feeds[].impersonation_check` / `impersonation_score`), then automated `StateStore` bans (`store:auto`), then behavioral leaky buckets, then origin latency backpressure, then policy rules (top-to-bottom; explicit rules run before `presets`).
5. **Action ladder:**
   - The accumulated score maps against `scoring.thresholds` (`1 <= metarefresh <= pow <= deny`): `< metarefresh` allows, `< pow` serves `metarefresh`, `< deny` serves `pow-sha256` (difficulty scaled linearly from `pow_difficulty.min` to `max`), and `>= deny` returns `403`.
   - Browsers (`Accept: text/html`) receive inline or redirect HTML challenges with `Cache-Control: no-store, private` and hash-pinned CSP. Non-browsers follow `challenge.non_browser_action` (`json_429`, `json_403`, or `allow`).

---

## 4. Policy rules and canonical CEL surface

Non-empty structured matchers (`paths`, `methods`, `tags`, `asn`, `cel`) are AND-ed together. Items inside `paths`, `methods`, and `asn` are OR-ed. Every entry in `tags` must match; prefix a tag with `!` to negate it (quote `"!feed:blocklist"` in YAML).

- `action: allow` or `deny`: terminal short-circuit (supports optional `mode: enforce | shadow`).
- `action: skip_challenge`: non-terminal; skips `metarefresh` and `pow` while keeping `deny` rules and behavioral bans active.
- `weight: <int>`: non-terminal; adds to the running `score`.

CEL expressions are type-checked and compiled at startup and reload. Runtime errors fail open for that rule only and increment `aegis_policy_errors_total`:

| Variable | Type | Description |
| :--- | :--- | :--- |
| `req.ip` | `string` | Normalized client IP |
| `req.prefix` | `string` | Aggregated IPv4/IPv6 CIDR prefix |
| `req.asn` | `uint` | Autonomous System Number (`0` if unknown; compare with `uint`, e.g. `req.asn == 13335u`) |
| `req.country` | `string` | ISO-3166 alpha-2 country code |
| `req.ja4` | `string` | TLS JA4 fingerprint (empty if unavailable) |
| `req.host` | `string` | Request host |
| `req.method` | `string` | HTTP method |
| `req.path` | `string` | Canonicalized URL path |
| `req.ua` | `string` | `User-Agent` header |
| `headers` | `map<string, string>` | Canonicalized request headers (guard lookups with `"X-Name" in headers`) |
| `tags` | `list<string>` | Signal tags from feeds, Web Bot Auth (`web_bot_auth:*`), CrowdSec, and behavior (`behavior:*`) |
| `score` | `int` | Running score accumulated before this rule |

Built-in CEL helpers (`(string, string) -> bool`): `in_cidr(ip, cidr)`, `path_match(path, glob)`, and `regex(str, pattern)` (linear-time Go RE2).

---

## 5. Anubis `botPolicies.yaml` compatibility

`policies.anubis_imports` loads local Anubis `botPolicies.yaml` files (capped at 1 MiB per file and 1,000 rules total) and appends translated rules (`anubis:<name>`) to the `default` profile:

| Anubis field | Aegis mapping |
| :--- | :--- |
| `path_regex`, `user_agent_regex`, `headers_regex` | Compiled Go RE2 matchers |
| `remote_addresses` | Normalized CIDR and IP matchers |
| `expression` (CEL string or `{all, any}`) | Isolated Anubis-compat CEL environment |
| `action: ALLOW` / `DENY` | Terminal `allow` / `deny` |
| `action: CHALLENGE` | `pow-sha256` (hex difficulty x 4 leading-zero bits, clamped to `[min, max]`) or `metarefresh` |
| `action: WEIGH` (`weight.adjust`) | Score `weight` delta |

---

## 6. Live reload semantics

- **Triggers:** `SIGHUP`, symlink-safe file watching (`server.watch_reload: true`), or `PUT /api/v1/config` (with dry-run `POST /api/v1/config/validate`). `PUT /api/v1/config` restores `"[REDACTED]"` secret placeholders from the active live config on the server and returns `400` if a placeholder targets an unset field.
- **Hot-reloadable:** Routes, forward-auth settings, TLS and admin mTLS certificates and CA bundles, `identity`, `scoring`, `policies`, `feeds`, `web_bot_auth`, `crowdsec`, `cloudflare`, `behavior` buckets (counters preserved when bucket name and window match), challenge templates and TTL, `keys.json`, and admin bearer tokens.
- **Restart required (warned on reload):** `server.listen`, `server.admin_listen`, `server.admin.unix_socket`, `server.admin.max_recent_events`, `server.tls.enabled`, `server.log_format`, `server.proxy.dial_timeout`, `server.proxy.response_header_timeout`, `store.backend`, `store.path`, and `store.redis`.
- **Rejected on reload (fail-closed):** Changing `server.mode`, toggling `identity.proxy_protocol`, or toggling `server.admin` mTLS on or off.
