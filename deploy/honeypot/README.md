# Fake WordPress honeypot (test only)

**Not part of Aegis.** A test tool for the Aegis test server: it gives decoy domains something to
attract bots, and turns their probes into bans you can watch flow through Aegis (and into
`aegisctl export cloudflare`).

- Serves static pages that look like a WordPress blog: home page, `/wp-login.php`, `/xmlrpc.php`,
  `/wp-admin` (redirects to the login), `robots.txt`, and a WordPress 404 for everything else. No PHP,
  no database, nothing a visitor sends is run or stored; a login always "fails".
- A request for a trap path (`/wp-login.php`, `/xmlrpc.php`, `/wp-admin`, `/wp-config.php`, `/.env`,
  `/.git/`) bans the visitor's IP through Aegis's admin API (`POST /api/v1/decisions`, the same call
  as `aegisctl decisions add`), with reason `honeypot: <method> <path>` and `HONEYPOT_BAN_TTL`
  (default `24h`). One ban per IP per TTL; private addresses are never banned.
- The home page does not link to the login, so browsing the decoy does not ban you. Testing a trap
  yourself does: put your own IPs or CIDRs in `HONEYPOT_NEVER_BAN` (comma-separated). If you ban
  yourself anyway, delete the ban on the console's Bans page; it bans you on every site behind Aegis.

## Setup

1. Add `deploy/tunnel/compose.honeypot.yml` to the compose files (see its header).
2. Point the decoy routes' `upstream` at `http://127.0.0.1:8082`.
3. Let trap paths through on the decoy hosts only, ahead of the `common-probes` preset (which would
   answer them with 403 before the honeypot sees them). Bans and blocklists are checked before rules,
   so a banned visitor stays blocked:

   ```yaml
   policies:
     profiles:
       default:
         rules:
           - id: honeypot-traps
             paths: ["/wp-login.php", "/xmlrpc.php", "/wp-admin", "/wp-admin/*", "/wp-config.php", "/.env", "/.git/*"]
             cel: 'req.host in ["decoy.example", "www.decoy.example"]'
             action: allow
   ```

Each trap hit is one JSON line on the container's output (`trap`, then `banned`).
