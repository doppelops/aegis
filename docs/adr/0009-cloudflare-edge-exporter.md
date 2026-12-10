# ADR-0009: Cloudflare edge exporter (`internal/exporters/cloudflare`)

- **Status:** Superseded by [ADR-0012](0012-cloudflare-read-only.md) (2026-12-09): Aegis no longer writes to Cloudflare. The code is kept on the `archive/cloudflare-writes` branch.
- **Related:** [THREAT_MODEL.md](../THREAT_MODEL.md), [ADR-0001](0001-event-bus-backpressure-and-inline-counters.md), [ADR-0002](0002-pow-abandon-flood-cgnat-mitigation.md)

## Context

When Aegis sits behind Cloudflare (for example via `cloudflared` or authenticated origin pulls), pushing confirmed attackers to Cloudflare's edge drops volumetric floods before they reach origin bandwidth or CPU. Automated CDN-edge blocking has a wide blast radius ([THREAT_MODEL.md](../THREAT_MODEL.md)): false positives block visitors globally, Cloudflare Custom IP Lists have strict plan-dependent item limits, multi-node HA replicas can race on shared API state, and overly broad API tokens expand compromise impact.

[ENGINEERING.md](../ENGINEERING.md) requires an ADR before adding an external exporter architecture.

## Decision

Implement an optional, off-by-default Cloudflare exporter in `internal/exporters/cloudflare` implementing `engine.EventSink`, using only Go stdlib `net/http` (zero new `go.mod` dependencies; `CGO_ENABLED=0`).

### 1. High-confidence push filter
- **IP / prefix pushes export only:**
  1. Multi-binding `jti` `token.replayed` (`engine.EventTokenReplayed`, strictly in `ModeEnforce`), and
  2. Manual operator bans (`StateStore` `ActionDeny` with `Automated == false` and `Scope` in `{ip, prefix}`).
- **Never exported:** single `token.binding_mismatch`, `challenge.abandoned` / `pow_abandon_flood` ([ADR-0002](0002-pow-abandon-flood-cgnat-mitigation.md)), `ModeShadow` events, or server-side 5xx errors.
- **IPv6 and broad-prefix guards:** IPv4 exports as `/32`; IPv6 exports as its aggregated prefix (`/56` default, `/64` fallback, never `/128`). Broad prefixes (`< /8` IPv4 or `< /16` IPv6) and zoned IPv6 addresses are rejected.

### 2. Custom IP List sync and local TTL reconciliation
- Targets one operator-configured Cloudflare Account Custom IP List (`account_id`, `list_id`).
- Tracks entries in a bounded local ledger capped at `max_items` (default `1000` for Free/Pro plans; configurable in `[1, 10000]` for Business/Enterprise). When full, new automated entries are dropped (fail-open; local enforcement continues) rather than evicting manual bans.
- A background worker periodically reconciles active and expired entries (`item_ttl`, default `1h`, range `[1m, 24h]`) via Cloudflare API v4 bulk replace (`PUT /accounts/{account_id}/rules/lists/{list_id}/items`), coalescing bursts to stay within API rate limits.

### 3. Single-writer HA ownership
- In multi-node HA deployments, only one node should write to the shared Custom IP List, ASN WAF rule, or zone security level to avoid split-brain overwrites and 429 storms.
- Controlled via `cloudflare.writer_enabled` (default `true`; set `false` on standby replicas so they keep enforcing locally without calling Cloudflare write endpoints).

### 4. `dry_run` enabled by default
- `cloudflare.dry_run` defaults to `true`. Operators must explicitly set `dry_run: false` to perform live Cloudflare API writes.
- In `dry_run: true`, the exporter runs the full filter, ledger, TTL expiration, ASN expression builder, and hysteresis state machine, writing audit logs and `aegis_cloudflare_actions_total{action,mode="dry_run"}` without sending mutating HTTP calls.

### 5. Optional managed ASN WAF custom rule
- Optional `cloudflare.asn_rule` (`zone_id`, `ruleset_id`, `rule_id`, `max_asns` default `50`, range `[1, 200]`) updates one pre-created Custom WAF rule via `PATCH /zones/{zone_id}/rulesets/{ruleset_id}/rules/{rule_id}`.
- Rebuilds the expression deterministically from active manual `scope: asn` bans (`(ip.src.asnum in {64512 64513})`), or sets `enabled: false` when no ASN bans are active. Aegis never creates, lists, or modifies unrelated rulesets or rules.

### 6. Hysteresis-gated Under Attack trigger
- Optional `cloudflare.under_attack` (`zone_id`, `enable_threshold`, `disable_threshold`, `window`, `min_hold`, `baseline_security_level`) counts `token.replayed` and `challenge.failed` events in `ModeEnforce` across a sliding `window`.
- Calls `PATCH /zones/{zone_id}/settings/security_level` with `{"value":"under_attack"}` when the count reaches `enable_threshold`, and restores `baseline_security_level` (default `"high"`) only after `min_hold` (default `15m`) has elapsed and the window count drops to or below `disable_threshold` (`< enable_threshold`).

### 7. Credential hygiene and fail-open behavior
- Bearer token loads only from `api_token_env` or `api_token_file` (never inline YAML; redacted in `GET /api/v1/config`; `api_token_file` watched by `server.watch_reload`). Scope tokens to Account Lists Edit plus Zone Firewall Services / Zone Settings Edit only when those sub-features are enabled.
- HTTP client refuses redirects (never forwarding `Authorization: Bearer` across redirects), unwraps `*url.Error`, validates `api_base_url` (`https://api.cloudflare.com/client/v4` default; plaintext `http://` forbidden unless `allow_insecure_http: true` for tests), bounds and fuzzes API JSON responses (`64 KiB` for IP lists, `2 MiB` for ruleset responses), and cancels in-flight requests on `Stop()`.
- Fail-open: API timeouts, 429/5xx responses, or queue saturation increment `aegis_cloudflare_errors_total`, apply independent per-endpoint exponential backoff (`5s` to `5m`), never block HTTP workers or `EventBus`, and leave local Aegis enforcement active.

## Consequences

- **Easier / safer:** Zero third-party SDK dependencies, `CGO_ENABLED=0`, `dry_run: true` default, bounded memory, narrow blast radius, and full `httptest` testability without live credentials.
- **Harder / trade-offs:** Operators must pre-create the target Custom IP List (and optional ASN Custom Rule) in Cloudflare and pass their IDs in `aegis.yaml` so Aegis does not need account or zone creation permissions.

## Amendment (2026-12-09): several zones, export sources and guided setup

- **Several zones.** `cloudflare.zones[]` lists the zones Aegis manages. Each has an optional ASN rule
  (`ruleset_id`, `rule_id`) and an optional `under_attack: true`. Under Attack keeps one counter per
  zone and counts only abuse on that zone's `hosts` (default: the domain and its subdomains), so an
  attack on one site no longer puts every zone into Under Attack. The thresholds stay in
  `cloudflare.under_attack`. The single-zone `asn_rule.zone_id` and `under_attack.zone_id` settings
  still work and count abuse on every host; a zone may be set in only one place.
- **Export sources.** The Custom IP List still holds manual bans and cookie replays first.
  `cloudflare.export.automated_bans` adds behavior auto-bans, and
  `cloudflare.export.crowdsec_origins` adds CrowdSec IP and range bans from the named origins (for
  example `crowdsec`, `cscli`), in that priority order within `max_items`. Both are off by default:
  community lists can hold tens of thousands of entries, and Free and Pro plans allow 1,000 list items.
- **Guided setup.** `aegis cloudflare setup --zone <domain>` creates the account IP list and, in each
  zone, two custom WAF rules: one that applies the list (`block` or `managed_challenge`) and a
  disabled ASN rule that the exporter then owns. It marks them with the refs `aegis-blocklist` and
  `aegis-asn`, so reruns find them and change nothing; `--dry-run` only reads. It prints the
  `cloudflare:` block with `dry_run: true`. This replaces the trade-off above for operators who
  run it: the setup token needs list, zone-read and WAF-edit permissions once, and the runtime token
  keeps the narrow scope in section 7.
- **Status.** `GET /api/v1/status` reports each list and zone sync (last success, last error, entry
  counts by source), and `POST /api/v1/integrations/test` checks the token, list, rules and zone
  settings without writing.
