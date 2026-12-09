# ADR-0002: Non-Punitive Escalation for `pow_abandon_flood` (CGNAT & Link-Preview Safety)

- **Status:** Accepted
- **Related:** [CONFIG.md](../CONFIG.md), [THREAT_MODEL.md](../THREAT_MODEL.md)

## Context

The initial draft configuration banned an IP for `1h` (`action: deny`) after 10 `challenge.abandoned` events in 5 minutes. In production traffic, challenge abandonment frequently occurs without malice:
- Multiple users sharing a carrier-grade NAT (CGNAT) or corporate egress IP navigating away or closing tabs.
- Legitimate link-preview bots (Slack, Discord, iMessage, Mastodon) and prefetchers that fetch a challenge HTML page and never execute JavaScript.

Hard-denying an entire IP for an hour on abandonment alone risks severe false-positive collateral damage.

## Decision

1. **Do not hard-deny on `challenge.abandoned` alone by default.** The default `pow_abandon_flood` bucket adds a **score weight** (`score_delta: 30`), escalating subsequent requests to higher PoW difficulty rather than issuing a `1h` hard ban.
2. **Reserve automatic hard bans for high-signal abuse:** `token.replayed` (same pass-token `jti` presented under multiple distinct `binding_hash` values within a short window—a single binding mismatch simply discards the cookie and re-challenges so mobile ASN shifts or browser updates never cause false bans), invalid PoW nonce floods, or explicit operator policy rules.
3. **Prefer finer composite keys where available:** When JA4 or User-Agent is present, support scoping challenge-abandon tracking more narrowly than raw IP alone so one link-preview bot behind a shared NAT does not penalize interactive browsers on the same IP.

## Consequences

- **Easier / Safer:** Eliminates CGNAT and link-preview lockout risk while still increasing computational cost on scrapers that repeatedly trigger and abandon PoW.
- **Harder / Trade-offs:** Pure abandonment floods remain challenged rather than immediately dropped at L7 unless combined with other risk signals (e.g., datacenter ASN, burst rate, or operator override).
