# ADR-0002: Non-punitive escalation for `pow_abandon_flood` (CGNAT and link-preview safety)

- **Status:** Accepted
- **Related:** [CONFIG.md](../CONFIG.md), [THREAT_MODEL.md](../THREAT_MODEL.md)

## Context

Banning an IP for 1 hour after repeated `challenge.abandoned` events causes false positives in production traffic:

- Multiple users sharing carrier-grade NAT (CGNAT) or a corporate egress IP close tabs or navigate away.
- Link-preview fetchers (Slack, Discord, iMessage, Mastodon) and prefetchers request a challenge HTML page and never run JavaScript.

Hard-denying an entire IP on abandonment alone risks locking out unrelated browsers behind shared NAT.

## Decision

1. **Do not hard-deny on `challenge.abandoned` alone.** `ban_ttl` is forbidden on `challenge.abandoned` buckets; they add a score weight (`score_delta`) to raise PoW difficulty instead.
2. **Reserve automatic hard bans for high-signal abuse:** `token.replayed` (same pass-token `jti` presented under multiple distinct `binding_hash` values within a window, whereas a single binding mismatch clears the cookie and re-evaluates), repeated `challenge.failed` `/verify` floods, or explicit operator policy rules.
3. **Support narrower composite scopes:** Operators can scope challenge-abandon buckets to `ip+ja4` when JA4 is available so one fetcher behind shared NAT does not penalize interactive browsers on the same IP.

## Consequences

- **Easier / safer:** Avoids CGNAT and link-preview lockouts while raising computational cost on scrapers that repeatedly trigger and abandon PoW.
- **Harder / trade-offs:** Pure abandonment floods stay challenged rather than immediately dropped unless combined with other signals (datacenter ASN, burst rate, or explicit policy rules).
