# ADR-0013: Export bans for the operator to apply to Cloudflare

## Status

Accepted (2026-12-09). Builds on [ADR-0012](0012-cloudflare-read-only.md).

## Context

ADR-0012 made Aegis read-only with Cloudflare. Operators still want Aegis bans enforced at
Cloudflare's edge without giving Aegis write access to their account. Automatic edge writes are
deferred until they can be made safe; in the meantime a human stays in the loop.

## Decision

Aegis prepares the change; the operator reviews and applies it. Aegis sends nothing to Cloudflare.

- `GET /api/v1/export/cloudflare` (read scope), `aegisctl export cloudflare` and the console build an
  export from the active `deny` bans, in Cloudflare's own formats rather than ours: the IP list CSV
  upload format (`<ip>,<comment>` per line) and the list items API body (`[{"ip", "comment"}]`),
  plus the custom rule expressions to paste (`ip.src in $<list>`, and `ip.src.asnum in {...}` for
  ASN bans, because ASN lists are Enterprise-only). The suggested action is Managed Challenge, so a
  mistake challenges a visitor at the edge instead of blocking them.
- Guard rails even with a human in the loop: no private or special addresses, no range broader than
  IPv4 /24 or IPv6 /48 (Cloudflare itself allows /8 and /12), nothing overlapping the trusted
  proxies or Cloudflare's own ranges, at most 10,000 items (the Free plan limit, operator bans
  first). Everything left out is listed with a reason. Each item's comment says who set the ban,
  why, and until when, so the dashboard shows it.
- Items are sorted so two exports compare cleanly. The console keeps the previous export in the
  browser and shows what was added and removed, because Upload CSV only adds and Cloudflare does not
  expire items.

## Consequences

- Edge blocking is available without Aegis holding a Cloudflare write token.
- The operator must re-export to remove ended bans; the diff view and the PUT-with-your-own-token
  recipe cover this.
- If automatic edge writes return later, they reuse the same builder and guard rails.
