# ADR-0012: Aegis is read-only with Cloudflare

## Status

Accepted (2026-12-09). Supersedes [ADR-0009](0009-cloudflare-edge-exporter.md).

## Context

ADR-0009 had Aegis write to the operator's Cloudflare account: it replaced the contents of a Custom
IP List, edited a WAF rule with banned networks, switched zones in and out of Under Attack mode, and
`aegis cloudflare setup` created lists and rules. That needs a token that can change the account's
security settings, stored on the server Aegis runs on.

A Cloudflare account is the operator's live production edge. A write that goes wrong (a bug, a false
positive, a leaked token, two Aegis nodes racing) can block real visitors to every site in the
account, and the operator cannot tell whether Aegis or Cloudflare is at fault. Comparable tools keep
detection and edge enforcement apart: Anubis and Coraza make no Cloudflare writes, and CrowdSec runs
edge enforcement in a separate, separately permissioned Cloudflare Worker bouncer. Cloudflare's own
token guidance is least privilege, IP filtering and expiry.

## Decision

Aegis never writes to a Cloudflare account (or any provider account). It may read.

- The `cloudflare:` block keeps only `enabled`, the token source (`api_token_env` or
  `api_token_file`), optional `account_id`, `api_base_url`/`allow_insecure_http` (tests), and `zones`
  (`name`, `zone_id`, `hosts`). The client (`internal/integrations/cloudflare`) sends only GET
  requests, never follows redirects (so the token is never forwarded), and a missing or bad token
  never blocks startup.
- The write settings are removed. A config that still sets one (for example one the console saved
  whole) loads with the setting ignored and a warning naming it. Refusing to start would take every
  site behind Aegis down on upgrade; any other unknown key still fails as before.
- `aegis cloudflare setup`, the IP-list sync, the ASN rule, Under Attack and their metrics are removed.
  The code is kept on the `archive/cloudflare-writes` branch.
- Operators who want Aegis bans enforced at Cloudflare's edge run CrowdSec's Cloudflare Worker bouncer
  with `crowdsec.push_alerts` on. Changes such as the visitor-network (ASN) header rule are
  documented as steps the operator takes in the dashboard.
- A token with only Zone: Read is enough.

## Consequences

- No Aegis bug or leaked Aegis token can change a Cloudflare account.
- Cloudflare's edge no longer blocks Aegis bans by itself; operators who want that run CrowdSec's
  bouncer, which they install and permission themselves.
- Edge writes may return later only as a separate, owner-approved design: an explicit opt-in, its own
  narrowly scoped token, hard limits and a kill switch. A human-in-the-loop export (Aegis prepares a
  change, the operator reviews and applies it) is the intended bridge.
