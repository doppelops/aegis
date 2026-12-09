# ADR-0009: Cloudflare Edge Exporter (`internal/exporters/cloudflare`)

- **Status:** Accepted
- **Related:** [THREAT_MODEL.md](../THREAT_MODEL.md), [ADR-0001](0001-event-bus-backpressure-and-inline-counters.md), [ADR-0002](0002-pow-abandon-flood-cgnat-mitigation.md)

## Context

When Aegis protects an origin behind Cloudflare (e.g., via `cloudflared` or authenticated origin pulls), pushing confirmed, high-confidence attackers to Cloudflare's edge stops volumetric floods before they ever reach the origin's bandwidth or CPU. However, automated CDN-edge blocking has a high blast radius ([THREAT_MODEL.md](../THREAT_MODEL.md)): false positives lock out legitimate visitors globally, Cloudflare Custom IP Lists have strict plan-dependent item caps, multi-node HA deployments can thrash shared Cloudflare API state, and an edge host holding an overly broad Cloudflare API token expands compromise impact.

[ENGINEERING.md](../ENGINEERING.md) requires an ADR before implementing the optional Cloudflare edge exporter.

## Decision

Implement an optional, off-by-default Cloudflare edge exporter under `internal/exporters/cloudflare` implementing `engine.EventSink`, using only the Go standard library `net/http` client (zero new `go.mod` dependencies; pure Go `CGO_ENABLED=0`).

### 1. Narrow High-Confidence Push Filter
To minimize global false-positive blast radius:
- **IP / Prefix pushes** export **only**:
  1. Multi-binding `jti` `token.replayed` (`engine.EventTokenReplayed`, strictly in `ModeEnforce`), and
  2. Explicit manual operator bans (`StateStore` `ActionDeny` with `Automated == false` and `Scope` in `{ip, prefix}`).
- **Never exported:** single `token.binding_mismatch`, `challenge.abandoned` / `pow_abandon_flood` ([ADR-0002](0002-pow-abandon-flood-cgnat-mitigation.md)), `ModeShadow` events, or server-side 5xx errors.
- **IPv6 spraying & broad-prefix guards:** IPv4 exports as `/32`; IPv6 exports as its aggregated prefix (`/56` default, `/64` fallback — never `/128`). Broad prefixes (`< /8` IPv4 or `< /16` IPv6) and zoned IPv6 addresses are always rejected.

### 2. Custom IP List Push & Local TTL Reconciliation
- Targets one operator-configured Cloudflare Account Custom IP List (`account_id`, `list_id`).
- Maintains a bounded local ledger capped at `max_items` (default `1000` for Free/Pro plans; configurable in `[1, 10000]` for Business/Enterprise). When full, new automated entries are dropped (fail-open; local Aegis enforcement continues) rather than evicting manual bans.
- A background reconciliation worker periodically pushes pending additions and removes expired entries (`item_ttl`, default `1h`, range `[1m, 24h]`) using Cloudflare API v4 bulk replace (`PUT /accounts/{account_id}/rules/lists/{list_id}/items`) or incremental add/delete endpoints, coalescing bursts to stay well within Cloudflare API rate limits.

### 3. Single-Writer HA Ownership
- In multi-node HA deployments, only one node may mutate the shared Cloudflare Custom IP List, ASN WAF rule, or zone security level to prevent split-brain overwrites and 429 storms.
- Controlled via `cloudflare.writer_enabled` (default `true` on single-node; set `false` on standby nodes so they keep tracking/enforcing locally without calling Cloudflare's write APIs). When a distributed `StateStore` is enabled, operators designate a single writer replica (or external leader election toggles `writer_enabled` via atomic reload).

### 4. `dry_run` Mode by Default
- `cloudflare.dry_run` defaults to `true` (omitted YAML field = dry run; operators must explicitly set `dry_run: false` to perform live Cloudflare API writes).
- In `dry_run: true`, the exporter runs the full filter, ledger, TTL expiration, ASN expression builder, and hysteresis state machine, emitting structured audit logs and `aegis_cloudflare_actions_total{action,mode="dry_run"}` without sending mutating HTTP calls.

### 5. Optional Single Aegis-Owned ASN WAF Custom Rule
- Optional `cloudflare.asn_rule` (`zone_id`, `ruleset_id`, `rule_id`, `max_asns` default `50`, range `[1, 200]`) manages **exactly one** pre-created, operator-designated Custom WAF rule via `PATCH /zones/{zone_id}/rulesets/{ruleset_id}/rules/{rule_id}`.
- Updates the rule expression deterministically from active manual `scope: asn` bans (`(ip.src.asnum in {64512 64513})`), or sets `enabled: false` when no ASN bans are active. Aegis never creates, lists, or modifies unrelated rulesets or rules.

### 6. Hysteresis-Gated Under Attack Trigger
- Optional `cloudflare.under_attack` (`zone_id`, `enable_threshold`, `disable_threshold`, `window`, `min_hold`, `baseline_security_level`) monitors high-confidence abuse events (`token.replayed` and `challenge.failed` in `ModeEnforce`) within a sliding `window`.
- Activates `PATCH /zones/{zone_id}/settings/security_level` with `{"value":"under_attack"}` when count reaches `enable_threshold`, and restores `baseline_security_level` (default `"high"`) **only** after `min_hold` (default `15m`) has elapsed **and** the window count drops to or below `disable_threshold` (`< enable_threshold`), preventing rapid flapping.

### 7. Credential Hygiene, Isolation & Fail-Open Defaults
- Bearer token loaded exclusively via `api_token_env` or `api_token_file` (never inline YAML; redacted in `GET /api/v1/config`; `api_token_file` watched by `server.watch_reload`). Operators should scope the token minimally (Account Lists Edit, plus Zone Firewall Services / Zone Settings Edit only if those optional sub-features are enabled).
- HTTP client refuses all redirects (never forwards `Authorization: Bearer` across redirects), unwraps `*url.Error`, validates `api_base_url` (`https://api.cloudflare.com/client/v4` default; plaintext `http://` forbidden unless `allow_insecure_http: true` for tests), bounds/fuzzes API JSON responses, and cancels in-flight requests on `Stop()`.
- **Fail-open:** API timeouts, 429/5xx responses, or queue saturation increment `aegis_cloudflare_errors_total`, apply exponential backoff, never block HTTP workers or `EventBus`, and keep Aegis enforcing locally.

## Consequences

- **Easier / Safer:** Zero third-party SDK dependencies, pure Go `CGO_ENABLED=0`, safe-by-default `dry_run: true`, bounded memory, strict blast-radius containment, and full local `httptest` testability without live Cloudflare credentials.
- **Harder / Trade-offs:** Operators must pre-create the target Custom IP List (and optional ASN Custom Rule) in Cloudflare and pass its IDs in `aegis.yaml` so Aegis never requires broad account/zone creation permissions.
