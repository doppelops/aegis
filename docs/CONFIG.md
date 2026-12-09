# Configuration & Policy Guide

> Authoritative schema & defaults are auto-generated directly from Go structs:
> **[Configuration Reference](reference/config.md)** · **[JSON Schema](reference/config.schema.json)** · **[Runnable Examples](../examples/)**

This guide covers the conceptual behavior behind `aegis.yaml`: precedence rules, structured + CEL policy evaluation, secret hygiene, Anubis policy imports, and live reload semantics.

---

## 1. Design Principles

1. **Strict schema (`KnownFields(true)`):** Unknown YAML keys fail startup and reject reloads. Use [docs/reference/config.schema.json](reference/config.schema.json) for editor autocomplete and validation.
2. **Uniform secret convention:** Secrets are never placed inline in `aegis.yaml`. Every secret uses `*_file` (path to a `0600` regular file, preferred for systemd `LoadCredential` / Kubernetes Secrets) or `*_env` (environment variable name). All secret references are redacted to `"[REDACTED]"` by `GET /api/v1/config`.
3. **Explicit `enforce` vs. `shadow` mode:** Set globally (`server.enforcement`), per route profile, or per terminal (`allow`/`deny`) rule. In `shadow` mode, Aegis evaluates the entire pipeline, emits structured audit logs and `mode="shadow"` metrics, and proxies the request through.

---

## 2. Trusted Proxy & Client Identity

* Forwarding and metadata headers (`client_ip_headers`, `X-Forwarded-For`, `country_header`, `asn_header`, `ja4_header`) are **ignored and stripped** unless the TCP peer matches static `identity.trusted_proxies` (and `trusted_secret_header` matches in constant time when configured).
* `client_ip_headers` accepts single-IP headers only (e.g., `["CF-Connecting-IPv6", "CF-Connecting-IP"]`). If unset or absent, Aegis parses `X-Forwarded-For` right-to-left, stripping trusted hops and selecting the first untrusted IP.
* Direct TLS termination computes native JA4 fingerprints from Go stdlib `tls.ClientHelloInfo` ([ADR-0007](adr/0007-ja4-via-stdlib-clienthelloinfo.md)); native JA4 always takes precedence over `ja4_header`.
* Request paths are canonicalized before routing and policy (`//` and `/./` collapsed); `..` traversal, `;`/`%3b`, NUL, backslash, and encoded slash (`%2f`) return `400`.
* IPv6 prefix aggregation defaults to `/56` (hard maximum `/64`, never `/128`) so `/64` address spraying cannot evade buckets or bans.

---

## 3. Evaluation Precedence

Evaluation order is deterministic and returned in full by `POST /api/v1/explain`:

1. **Manual Operator `Deny` (`StateStore`):** Explicit bans from `/api/v1/decisions` short-circuit to `deny` ahead of safelists (respecting `server.enforcement`).
2. **Global Safelist & Web Bot Auth:** Any matching `kind: safelist` feed (including verified crawler presets) or verified RFC 9421 Web Bot Auth directory with `action: allow` short-circuits to `allow`.
3. **Valid Pass Token (`aegis_pass`):**
   * Valid `HS256` MAC + matching `binding_hash` skips challenge tiers, while still checking hard bans in `StateStore` and `bypass_pass: true` behavioral bursts.
   * Valid MAC + mismatched binding discards the cookie, emits `token.binding_mismatch`, and re-challenges (never banning on a single shift). Seeing the same `jti` across `>= behavior.replay_threshold` distinct bindings within `behavior.replay_window` emits `token.replayed`.
4. **Signal Pipeline:**
   * `Feeds` (`blocklist` `+90`/deny, `challengelist` `+40`, `datacenter` `+15`) → `Automated StateStore bans` (`store:auto`) → `Behavioral leaky buckets` → `Origin latency backpressure` → `Policy rules` (top-to-bottom; explicit rules run before `presets`).
5. **Action Ladder:**
   * Score maps against `scoring.thresholds` (`1 <= metarefresh <= pow <= deny`): `< metarefresh` → `allow`, `< pow` → `metarefresh`, `< deny` → `pow-sha256` (difficulty scaled linearly from `pow_difficulty.min` to `max`), `>= deny` → `deny`.
   * Browsers (`Accept: text/html`) receive inline or redirect HTML challenges with `Cache-Control: no-store, private` and hash-pinned CSP; non-browsers follow `challenge.non_browser_action` (`json_429`, `json_403`, or `allow`).

---

## 4. Policy Rules & Canonical CEL Surface

Every non-empty structured matcher (`paths`, `methods`, `tags`, `asn`, `cel`) is **AND**-ed; items within `paths`, `methods`, and `asn` are **OR**-ed. Within `tags`, every entry must match; prefix with `!` to negate (quote `"!feed:blocklist"` in YAML).

* `action: allow` / `deny`: terminal short-circuit (supports optional `mode: enforce | shadow`).
* `action: skip_challenge`: non-terminal; exempts from `metarefresh`/`pow` while keeping `deny` rules and behavioral bans active.
* `weight: <int>`: non-terminal; adds to the running `score`.

All CEL expressions are type-checked and compiled at startup/reload (runtime errors fail open for that rule only and increment `aegis_policy_errors_total`):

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
| `tags` | `list<string>` | Signal tags emitted by feeds, Web Bot Auth (`web_bot_auth:*`), CrowdSec, and behavior (`behavior:*`) |
| `score` | `int` | Running risk score accumulated prior to this rule |

Built-in CEL helpers (`(string, string) -> bool`): `in_cidr(ip, cidr)`, `path_match(path, glob)`, `regex(str, pattern)` (linear-time Go RE2).

---

## 5. Anubis `botPolicies.yaml` Compatibility

`policies.anubis_imports` loads local Anubis `botPolicies.yaml` files (capped at 1 MiB per file, 1,000 rules total) and appends translated rules (`anubis:<name>`) to the `default` profile:

| Anubis Field | Aegis Mapping |
| :--- | :--- |
| `path_regex`, `user_agent_regex`, `headers_regex` | Compiled Go RE2 matchers |
| `remote_addresses` | Normalized CIDR / IP matchers |
| `expression` (CEL string or `{all, any}`) | Isolated Anubis-compat CEL environment |
| `action: ALLOW` / `DENY` | Terminal `allow` / `deny` |
| `action: CHALLENGE` | `pow-sha256` (hex difficulty × 4 leading-zero bits, clamped to `[min, max]`) or `metarefresh` |
| `action: WEIGH` (`weight.adjust`) | Score `weight` delta |

---

## 6. Live Reload Semantics

* **Triggers:** `SIGHUP`, automatic symlink-safe file watching (`server.watch_reload: true`), or `PUT /api/v1/config` (with dry-run `POST /api/v1/config/validate`). `PUT /api/v1/config` automatically preserves `"[REDACTED]"` secret placeholders from the live config server-side and fails closed (`400`) if a placeholder targets an unset secret.
* **Hot-reloadable:** Routes, forward-auth settings, TLS & admin mTLS certificates/CA bundles, `identity`, `scoring`, `policies`, `feeds`, `web_bot_auth`, `crowdsec`, `cloudflare`, `behavior` buckets (counters preserved by bucket name + window), challenge templates/TTL, `keys.json`, and admin bearer tokens.
* **Restart required (warned on reload):** `server.listen`, `server.admin_listen`, `server.tls.enabled`, `server.log_format`, proxy timeouts, `server.admin.unix_socket`, `server.admin.max_recent_events`, `store.backend`, `store.path`, and `store.redis`.
* **Rejected on reload (fail-closed):** Changing `server.mode`, toggling `identity.proxy_protocol`, or toggling `server.admin` mTLS on/off.
