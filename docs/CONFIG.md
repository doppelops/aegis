# Configuration and Policy Guide

> Authoritative schema and defaults are generated from Go structs:
> [Configuration Reference](reference/config.md), [JSON Schema](reference/config.schema.json), and [Runnable Examples](../examples/).

This guide explains how `aegis.yaml` works at runtime: evaluation precedence, structured and CEL policy rules, secret loading, Anubis policy imports, and live reload behavior.

---

## 1. Design principles

1. **Strict schema (`KnownFields(true)`):** Unknown YAML keys fail startup and reject reloads. Use [docs/reference/config.schema.json](reference/config.schema.json) for editor autocomplete and validation.
2. **No inline secrets:** Every secret uses `*_file` (path to a `0600` regular file, compatible with systemd `LoadCredential`, Render Secret Files, and Kubernetes Secrets) or `*_env` (environment variable name; admin mTLS `*_env` fields accept raw multiline PEM, `\n`-escaped PEM, or base64-encoded PEM). `GET /api/v1/config` redacts all secret references to `"[REDACTED]"`.
3. **Explicit `enforce` vs. `shadow` mode:** Set globally (`server.enforcement`), per route (`server.proxy.routes[].enforcement`), per route profile, or per terminal (`allow`/`deny`) rule. In `shadow` mode, Aegis runs the full pipeline, writes structured audit logs and `mode="shadow"` metrics, and forwards the request to the origin. See §7 for which setting wins.

---

## 2. Trusted proxy and client identity

- Forwarding and metadata headers (`client_ip_headers`, `X-Forwarded-For`, `country_header`, `asn_header`, `ja4_header`) are ignored and stripped unless the TCP peer matches static `identity.trusted_proxies` (and `trusted_secret_header` matches in constant time when configured).
- `client_ip_headers` accepts single-IP headers only (for example `["CF-Connecting-IPv6", "CF-Connecting-IP"]`). When unset or absent, Aegis walks `X-Forwarded-For` right-to-left, skips trusted hops, and picks the first untrusted IP.
- Direct TLS termination computes native JA4 fingerprints from Go stdlib `tls.ClientHelloInfo` ([ADR-0007](adr/0007-ja4-via-stdlib-clienthelloinfo.md)). Native JA4 always overrides `ja4_header`.
- Request paths are canonicalized before routing and policy evaluation (`//` and `/./` collapse). Paths containing `..` traversal, `;` or `%3b`, NUL bytes, backslashes, or `%2f` return `400`.
- IPv6 prefix aggregation defaults to `/56` with a hard limit of `<= /64` (never `/128`) so `/64` address rotation cannot evade buckets or bans.
- **Visitor network (ASN).** Aegis uses each visitor's network number in scoring, bans, behavior
  buckets, events and history. It comes from one of two standard sources (both optional):
  - **Behind Cloudflare:** have Cloudflare send it in a header. In the Cloudflare dashboard, for each
    domain: Rules → Overview → Create rule → Request Header Transform Rule; apply to all incoming
    requests; Set dynamic, header `X-Aegis-ASN`, value `to_string(ip.src.asnum)`; deploy. Then set
    `identity.asn_header: X-Aegis-ASN`. Aegis trusts the header only from `identity.trusted_proxies`
    (for example cloudflared). Aegis does not make this change for you: it never writes to Cloudflare.
  - **Anywhere:** `identity.geoip_asn_mmdb` reads an ASN database in the MaxMind MMDB format: MaxMind
    GeoLite2-ASN (free account; keep it current with MaxMind's `geoipupdate`), or the free DB-IP
    "IP to ASN Lite" or IPinfo Lite MMDB files. Country works the same way with `country_header` (for
    example `CF-IPCountry`) or `geoip_country_mmdb`.

---

## 3. Evaluation precedence

Evaluation order is deterministic and returned in full by `POST /api/v1/explain`:

1. **Manual operator decisions (`StateStore`):** Decisions from `/api/v1/decisions` (the Console's Bans & blocks page, or `aegisctl decisions add`) run ahead of safelists (respecting `server.enforcement`). Each one matches an `ip`, `prefix`, `asn`, `ja4`, `header_fp` (exact), `country` (two-letter code) or `ua` (the User-Agent contains the key, 3 to 64 printable ASCII characters, any case; at most 256 such decisions, and only the first 1024 bytes of a User-Agent are read), lasts for its `ttl` or until removed, and has an action:
   - `deny` short-circuits to `deny`.
   - `pow` keeps the pipeline running but the request needs at least a proof-of-work pass, even if a safelist allows it; a deny still wins, and a policy `allow` rule (webhooks, health checks, beacons that cannot solve a challenge) or a valid proof-of-work pass lets the request through.
   - `allow` short-circuits to `allow`. Only `ip`, `prefix`, `asn` and `header_fp` decisions can allow: anyone can send a User-Agent or appear to come from a country, and a JA4 is shared by every copy of a browser.
   - When several match, `deny` beats `pow` beats `allow`. Automated bans (`store:auto`, below) only ever deny an `ip` or `prefix`. Only `ip` and `prefix` denies are exported to Cloudflare.
2. **Global safelist and Web Bot Auth:** Any matching `kind: safelist` feed (including verified crawler presets) or verified RFC 9421 Web Bot Auth directory with `action: allow` short-circuits to `allow`. A signature counts only when it was made for one of your hostnames (`web_bot_auth.hosts`, by default the hostnames listed on proxy routes; set it if you only have a `*` route or use forward-auth). A request that carries a Web Bot Auth signature (`tag="web-bot-auth"`) is labelled whatever the outcome, with a tag your rules can match and no score or action of its own: `web_bot_auth:verified` (plus `web_bot_auth:<directory>`), `web_bot_auth:invalid` (it names a trusted directory, or another host of yours, but is malformed or does not verify; checked before the clock, so a forged stale signature is `invalid`), `web_bot_auth:expired` (a genuine signature outside its validity window, or made with a key past its `nbf`/`exp`) and `web_bot_auth:unknown` (well formed, but no trusted directory matches its `Signature-Agent` or `keyid`). Signatures with another tag, such as API or webhook signatures, are left alone. With `web_bot_auth.skip_datacenter_challenge: true`, verified agents also get `web_bot_auth:skip_datacenter`, which the `datacenter-challenge` preset excludes, so a verified signed agent in a datacenter is not sent to the proof of work (default off). Bots may reuse a signature until it expires, so keep `max_signature_age` short.
3. **Valid pass token (`aegis_pass`):**
   - A valid `HS256` MAC with a matching `binding_hash` skips challenge tiers, while still checking hard bans in `StateStore` and `bypass_pass: true` behavioral buckets.
   - A pass remembers the proof-of-work difficulty that was solved. A request that calls for more than two bits above it is challenged again. An Argon2id solve counts for any difficulty.
   - A valid MAC with a mismatched binding clears the cookie, emits `token.binding_mismatch`, and re-evaluates the request without banning on a single shift. Seeing the same `jti` across `>= behavior.replay_threshold` distinct bindings within `behavior.replay_window` emits `token.replayed`.
4. **Signal pipeline:**
   - Feeds (`blocklist` short-circuits `deny` with `+90`, `challengelist` `+40`, `datacenter` `+15`, and verified-crawler preset impersonation `+50` by default when a loaded preset's `User-Agent` is claimed from an IP outside its feed, configurable via `feeds[].impersonation_check` / `impersonation_score`), then automated `StateStore` bans (`store:auto`), then behavioral leaky buckets, then origin latency backpressure (each client network counts as at most one slow response per window, so one visitor cannot make the origin look overloaded), then policy rules (top-to-bottom; explicit rules run before `presets`).
   - Personal agents (Poppy), right after the automated bans: with `poppy.enabled`, a request carrying a Personal Agent Protocol 1.0 `Poppy-Session` header is checked: the delegation by a key in the agent's JWKS (ES256 or PS384), the Session JWT by the delegated key, then `aud` (`poppy.audience`, default `https://<host>`), method, address, `iat` within `poppy.max_age` and `ath`. Only agents listed in `poppy.allowed_clients` (their `client_id` URLs) are checked; their metadata and keys are read in the background from public https addresses, without redirects. A valid session is tagged `poppy:verified` and `poppy:client:<host>`, counts as a verified `ai-assistant` named `agent:<host>`, and with `poppy.allow_verified` skips challenges (bans still apply). A forged or broken one is tagged `poppy:invalid` and adds `poppy.invalid_score` (45; 0 only tags). A session from another agent is only tagged `poppy:unchecked`. Requests without the header are never touched.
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
| `req.asn_org` | `string` | Name of the organization running that network (empty unless the ASN database carries names) |
| `req.country` | `string` | ISO-3166 alpha-2 country code |
| `req.ja4` | `string` | TLS JA4 fingerprint (empty if unavailable) |
| `req.header_fp` | `string` | Optional HTTP header-shape fingerprint populated by a registered enricher (empty if none) |
| `req.host` | `string` | Request host |
| `req.method` | `string` | HTTP method |
| `req.path` | `string` | Canonicalized URL path |
| `req.ua` | `string` | `User-Agent` header |
| `req.protocol` | `string` | The site's endpoint type: `web` (also when unset), `mcp`, `a2a` or `agent` |
| `req.mcp_method` | `string` | JSON-RPC method (for example `tools/call`) on an `mcp`, `a2a` or `agent` site, read from `Mcp-Method` or the start of a JSON body; empty otherwise |
| `req.mcp_tool` | `string` | Tool or prompt name of a `tools/call` or `prompts/get` request; empty otherwise |
| `headers` | `map<string, string>` | Canonicalized request headers (guard lookups with `"X-Name" in headers`). A header sent more than once reads as all its values joined with `, `, so a blocking rule should use `.contains()` or `.matches()` rather than `==` |
| `tags` | `list<string>` | Signal tags from feeds, Web Bot Auth (`web_bot_auth:*`), and behavior (`behavior:*`) |
| `score` | `int` | Running score accumulated before this rule |

Built-in CEL helpers (`(string, string) -> bool`): `in_cidr(ip, cidr)`, `path_match(path, glob)`, and `regex(str, pattern)` (linear-time Go RE2). CEL's standard string functions also work, for example `req.ua.lowerAscii().contains("bot")` for a case-insensitive match (`lowerAscii`, `upperAscii`, `trim`, `split`, `replace`).

### Traffic labels

Every request that reaches a site gets a label for the kind of client it looks like: `browser`, `search-crawler`, `ai-assistant`, `ai-training`, `signed-bot`, `agent`, `link-preview`, `script`, `automation`, `bot` or `unknown`. The label is on each event (`traffic`), in the Console's Events and **Traffic & agents** pages, in `GET /api/v1/agents/summary`, and in `aegis_traffic_requests_total{class,verified}`. It is only a label: nothing allows or blocks by it. It comes from the `User-Agent`, which anyone can claim, unless the request is *verified*: a valid Web Bot Auth signature (`signed-bot`), a valid Poppy session (`ai-assistant`), or an address on a built-in crawler feed (`googlebot`, `bingbot`, `applebot`, `openai-searchbot`, `perplexitybot`, `openai-chatgpt-user`, `perplexity-user`, `openai-gptbot`), which sets the class from that feed. Requests to a site with `protocol: mcp`, `a2a` or `agent` are `agent`.

### AI agents and MCP servers

For a site marked `protocol: mcp`, `a2a` or `agent`, a policy rule can read `req.protocol`, `req.mcp_method` and `req.mcp_tool`, and a behavior bucket can count one kind of call:

```yaml
behavior:
  enabled: true
  buckets:
    - name: deals_search_burst
      scope: mcp_session              # the Mcp-Session-Id header, hashed; a client without one counts by IP
      match_mcp_methods: [tools/call]
      match_mcp_tools: [search_deals]
      window: 1m
      limit: 30
      score_delta: 40
policies:
  profiles:
    agents:
      presets: [agent-endpoints, ai-training]
```

- `scope: mcp_session` never sets a ban (`ban_ttl` is refused with it), so a forged session id cannot get an address banned. A tripped bucket scores and, on an agent site, answers `429` as JSON.
- Aegis never stores `Mcp-Session-Id`: it is hashed with a random per-process salt, and the hash stays in memory.
- The method and tool come from the `Mcp-Method` and `Mcp-Name` headers; without them Aegis reads up to 16 KiB of a JSON POST body (for at most two seconds, and not at all for a client that is already banned) and passes every byte on.
- `agent-endpoints` lets `/mcp`, `/a2a`, `/.well-known/*`, `/llms.txt`, `/openapi.json` and `/agent-skills/*` skip the challenge while hard bans and behavior limits still apply (unlike `action: allow`). `ai-training` asks bulk AI training crawlers (GPTBot, ClaudeBot, CCBot, Bytespider, Amazonbot, Meta-ExternalAgent) for a proof of work, and leaves search crawlers and assistants that fetch a page for a person (ChatGPT-User, Claude-User, Perplexity-User) alone. `ai-scrapers` is unchanged.
- Feed presets `perplexitybot` (default `safelist`) and `perplexity-user` (set `kind` yourself) load Perplexity's published address lists.

### Visitors from datacenters

People rarely browse from a hosting provider; scrapers often do. Load a list of datacenter networks and add the `datacenter-challenge` preset to ask those visitors for a proof of work:

```yaml
feeds:
  - preset: datacenters-ipv4   # from github.com/X4BNet/lists_vpn
  - preset: server-ips         # from github.com/jhassine/server-ip-addresses
policies:
  profiles:
    default:
      presets: [datacenter-challenge]
```

The feeds alone add `+15`, tag requests `feed:datacenter`, and mark their events `datacenter: true`. The preset adds `+25`, which reaches the default `pow` threshold. Safelisted addresses (verified crawlers) are left alone. Both lists are maintained by third parties, cover IPv4 only, and are fetched from GitHub every 12 hours. They also include some VPN and office networks, so expect a few real people to see the challenge; it does not block them.

With an ASN database (`identity.geoip`), events also carry `asn_org`, and a behavior bucket with `scope: asn` counts a scraper that changes address within one network.


### What the challenge page checks

When a visitor solves a proof-of-work challenge, two optional checks look at the answer. Both are `off`
by default; `observe` lets every visitor through and only counts and marks what it saw (Console:
**Protection → Scoring & challenges**; Events show `auto (observed)` or `input (observed)`).

```yaml
challenge:
  automation:  { mode: observe }   # stock automation tools that say so (navigator.webdriver, HeadlessChrome, driver variables)
  interaction: { mode: observe }   # input that a script faked while the page worked
```

`challenge.interaction` only counts positive evidence of faked input: events sent by a script
(`untrusted_events`, 100), six mouse moves in a row with the same step (`robotic_path`, 40), key presses
or taps at machine-exact intervals (`metronome_timing`, 40), input in the first 50 ms (`instant_input`,
20), a report copied from another challenge (`nonce_mismatch`, 80). The page solves itself in a few seconds, so most real visitors touch nothing; that, keyboard-only
and screen-reader use, touch screens and background tabs all score 0. A careful bot that sends no input
passes too: this raises the cost of lazy automation, it does not prove anything.

What the page sends: the first 8 characters of the challenge nonce, a count of scripted events, and up
to three yes/no flags. It never sends where the pointer was, which keys were pressed, timings, text, or
anything about the person, and Aegis stores nothing beyond the tags on the event. The report travels with
the single-use answer, so it cannot be reused for another challenge.

### The challenge ladder: press and hold

Instead of letting a flagged visitor through (`observe`) or refusing them (`enforce`, automation only),
a check can send them one step up: `mode: step_up` (Console: **Hold**). They get no pass yet, but a page
with one button, "Press and hold", which they hold for `challenge.step_up.hold_ms` (default 2 s). Holding
Space or Enter on it works too, and a screen reader's click counts the time down by itself. During the
hold the page does a second, small proof of work (`hold_bits`, default 16).

```yaml
challenge:
  automation:  { mode: step_up }
  interaction: { mode: step_up }   # never refuses on its own: client-side evidence is not proof
  step_up:     { hold_ms: 2000, hold_bits: 16 }
```

Aegis checks the hold on its own clock (no answer before `hold_ms` has passed since the step was issued),
and that the press came from real input: a scripted press, a report from another challenge or no press
at all fails with `hold:not_held` (403, the visitor can reload and start again). On the hold step the
checks run again but only note what they see (`navigator.webdriver` stays true for a driven browser); a
check in `enforce` still refuses. Events show `auto (hold asked)` or `input (hold asked)` when a visitor
is sent to the step, and `passed hold` when they pass it. The step always uses Aegis's built-in page,
also when you set custom challenge templates, so the button is always there.

A browser driven by a careful bot can hold the button too: the step costs bots time and work, and
gives real people a way through instead of a 403.

### After a failed hold: the code step

A hold that was faked or not held long enough leads to a code step (`challenge.step_up.code`, default
`digits`; `off` refuses with 403 instead). The visitor sees six digits in a distorted picture that Aegis
draws itself, and a recording of the same digits for anyone who cannot see it, and types them in. The
page needs no JavaScript. A wrong code shows a new one, up to `code_attempts` (default 3), then 403.
Reloading the page shows a new code. Events show `wrong code` and `passed code`.

```yaml
challenge:
  step_up: { code: digits, code_attempts: 3 }
```

Aegis keeps only a keyed hash of the answer in the signed challenge, so the page and its token never
reveal the digits. Text and speech readers can solve a code like this: it costs bots more and gives
people a last way through before a 403, it proves nothing. A program built on Aegis can add its own code
step (see ARCHITECTURE.md, "Building Aegis with plugins"). To try it, open `<path_prefix>/test?kind=code`.

**Straight to the code.** The hold stops careless bots, but a careful script can wait and report a held
press. With `challenge.step_up.first: code` a visitor a check sends on skips the hold and gets the code at
once (it needs `code` not `off`). Events then show `code asked` instead of `hold asked`. In the Console:
Protection, Scoring & challenges, Extra step, First step.

```yaml
challenge:
  step_up: { first: code, code: digits }
```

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
- **Hot-reloadable:** Routes, forward-auth settings, TLS and admin mTLS certificates and CA bundles, `identity`, `scoring`, `policies`, `feeds`, `web_bot_auth`, `poppy`, `cloudflare`, `behavior` buckets (counters preserved when bucket name and window match), challenge templates and TTL, `keys.json`, and admin bearer tokens.
- **Restart required (warned on reload):** `server.listen`, `server.admin_listen`, `server.admin.unix_socket`, `server.admin.max_recent_events`, `server.tls.enabled`, `server.log_format`, `server.max_connections`, `server.request_body_timeout`, `server.proxy.dial_timeout`, `server.proxy.response_header_timeout`, `store.backend`, `store.path`, and `store.redis`.
- **Rejected on reload (fail-closed):** Changing `server.mode`, toggling `identity.proxy_protocol`, or toggling `server.admin` mTLS on or off.
- **Never through the Control API or console:** settings that say where a secret is read from or sent, which TLS material is trusted, and which local files Aegis reads or writes: every `*_env` and `*_file` secret setting, `cloudflare.api_base_url`, `store.redis.addr` and their plaintext/TLS switches, TLS certificate and CA files, `store.path`, `events.history.path`, `events.history.table_prefix`, `events.outputs[].path`, `policies.anubis_imports`, `challenge.templates_dir`, `challenge.branding.logo_file`, `identity.geoip_*_mmdb`, `feeds[].path` and `web_bot_auth.directories[].path`. `PUT /api/v1/config` returns `400` if one differs from the live config, and dry-run validate warns, so a console login cannot make Aegis read a file and send it elsewhere or write to an arbitrary file. Change them in `aegis.yaml` on the server (file watch or `SIGHUP` still apply them). The full list is `internal/ingress/admin/serveronly.go`. The only exception is [connecting an integration](#connecting-integrations-without-editing-files).

### Connecting integrations without editing files

With `server.admin.writable: true`, admins can set up Cloudflare and alert webhooks through the Control API instead of creating secret files by hand:

| Endpoint | Sets |
| --- | --- |
| `PUT /api/v1/integrations/cloudflare/connection` | `enabled`, `account_id`, `api_token` (never `api_base_url`) |
| `PUT /api/v1/integrations/alerts/webhook` | one webhook by `name`; adding one turns `alerts.enabled` on |
| `DELETE /api/v1/integrations/alerts/webhook/{name}` | removes it |

- Tokens and webhook addresses are saved to files (mode `0600`) in a `secrets` directory next to `store.path`, or `.secrets` next to the config file when there is no `store.path`. They are never returned. Include that directory in your backups.
- Leave a secret field empty to keep the saved one; `clear_api_token` removes it. Files you created elsewhere are never deleted.
- Saving rewrites `aegis.yaml`, so comments in it are lost (as when saving from the console's settings pages).

---

## Limits on the public port

- `server.max_connections` (default 10000): the most connections held at once, WebSockets included. Further ones wait. `0` sets no limit.
- `server.request_body_timeout` (default `30s`): an upload is dropped if it pauses this long, or averages under 500 bytes a second after this long. Large uploads that keep moving are not affected. Raise it, or set `0` for no limit, if a client streams a request body with long quiet spells (some gRPC streams do).

## 7. Routes

`server.proxy.routes` is an ordered list. The first route whose `hosts` and `paths` both match takes the request. Put specific sites first and a `*` catch-all last. Aegis warns when an earlier route makes a later one unreachable. A request that matches no route gets `404`, and its host is listed under `unmatched` in `aegisctl status` and on the console Overview.

| Field | Meaning |
|---|---|
| `name` | Unique; used in logs, events, `aegisctl status` and the check result. |
| `hosts` | Exact hostnames, or `*`. Empty matches every host. |
| `paths` | Exact paths or `/prefix/*`. Empty matches every path. |
| `upstream` | The origin URL. For hosted platforms, use the platform's own address (`https://name.pages.dev`). |
| `rewrite_host` | Send the upstream's hostname instead of the visitor's. Required for platforms that pick the site by `Host` (Cloudflare Pages/Workers, Render, Fly, Cloud Run, Vercel, Netlify); Aegis warns when it is missing. Also drops Cloudflare client headers that such upstreams reject (error 1000). |
| `profile` | Policy profile for this route (`default` when empty). |
| `enforcement` | `shadow` makes the site watch-only; `enforce` makes it enforce even when the global or profile mode is shadow. Empty inherits. |
| `strip_request_headers` | Request headers removed before proxying. |
| `display_name` | Name shown on this site's challenge page instead of the hostname. |

**Protocol upgrades.** Only WebSocket upgrades are forwarded. Other `Upgrade` requests (such as `h2c`) are forwarded as ordinary HTTP, because Aegis cannot inspect what would travel through the tunnel.

**Mode precedence.**
- A route set to `shadow` is watch-only for everything: rules, behavior buckets and bans. A newly added site never blocks a visitor.
- Otherwise a terminal rule's own `mode: enforce` wins, then the route's `enforcement`, then the profile's `enforcement`, then `server.enforcement`.
- A terminal rule with `mode: shadow` is on trial: Aegis records what it would do and carries on with the later rules and the score. Its `weight` does not apply. It is reported as the (shadow) outcome only when the request would be allowed anyway.

**Checking a route.** `aegisctl check <host>` (or the console's check button) fetches `https://<host><challenge.path_prefix>/check` from outside. It reports whether the request reached this Aegis, which route it matched, and whether the sender was in `identity.trusted_proxies`. See [Putting a site behind Aegis](ADDING_A_SITE.md).

**Test address.** With `challenge.self_test: true`, `https://<any host><challenge.path_prefix>/test` always challenges (PoW, or metarefresh with `?kind=metarefresh`), even on a watch-only route. It uses the real token, verify and pass flow; once passed, Aegis serves its own page instead of the site. This works in proxy mode only. The pass earned there works only on the test address, and tests are not counted by abandoned-challenge buckets, whether solved or not.

**Challenge and block page branding.** `challenge.branding` controls what challenge pages (PoW, press-and-hold, code, meta-refresh) and browser block pages show:
- `name`: shown instead of the hostname, for every site (a route's `display_name` wins);
- `logo_file`: a PNG, JPEG, GIF, WebP or SVG image of at most 64 KiB, shown above the name. It is inlined into the page as a `data:` URI and reloaded when the file changes. A missing or non-image file fails the load, like a bad template;
- `attribution`: `badge` (default, prominent badge + tagline), `footer` (subtle line), or `none` (hidden / white-label);
- `hide_footer: true`: backwards-compatible alias for `attribution: none`;
- `block_page`: serve a styled HTML page for browser (`Accept: text/html`) 403/429 denials while non-browsers keep plain text or JSON (default `true`);
- `response_header`: include the version-free `X-Protected-By` header on challenge and block responses (default `true`).

Custom templates (`challenge.templates_dir`) receive `{{.Name}}`, `{{.Logo}}`, `{{.Footer}}`, `{{.ShowBadge}}`, `{{.ProductName}}`, `{{.ProductTagline}}`, `{{.ProductURL}}`, `{{.AccentColor}}`, `{{.NoticeText}}`, `{{.NoticeURL}}`, and `{{.Host}}`. A proof-of-work template runs plugin check scripts (`engine.VerifyCheckScript`) only if it places `{{.CheckScripts}}` once in the page body, outside any `{{if}}`, before its own script, and its own script sends the `data-aegis-check` inputs those scripts add to the form (copy `submit` and `addCheckAnswers` from the built-in `pow.html`); otherwise the checks see no answer and skip. Product defaults can also be overridden at build time via `-ldflags` (`pkg/engine.DefaultBrand*`) or at runtime via `plugin.RegisterBrandingResolver`.

**Load-time warnings.** Startup, every reload, and config validate/apply report settings that load but are probably wrong:
- a hosted-platform upstream without `rewrite_host`;
- `client_ip_headers` with only loopback `trusted_proxies`;
- an unreachable route;
- global shadow with several routes.

At runtime, a sender outside `trusted_proxies` that supplies a `client_ip_headers` header is counted in `aegis_untrusted_client_ip_header_total` and logged once per network per hour.

## 8. Event history and outputs

Every visit produces an event (allowed, challenged, blocked, banned...). By default the console keeps the
last `server.admin.max_recent_events` in memory, and a restart or deploy empties that list. The `events`
section keeps history and sends copies elsewhere. Everything here is optional ([ADR-0011](adr/0011-event-history.md)).

```yaml
events:
  history:
    backend: file                      # memory (default), file, sqlite, postgres, mysql or clickhouse
    path: /var/lib/aegis/events.db     # its own file; must differ from store.path
    keep: 168h                         # delete events older than this [1h, 8760h]
    max_events: 100000                 # and keep at most this many; the oldest go first
    record:
      kinds: [request.denied, challenge.issued, challenge.solved, challenge.failed,
              token.binding_mismatch, token.replayed, verify.probe]   # the default: all but request.allowed
      allowed_sample_percent: 1        # sample % of routine allowed visits [0, 100]; agent/MCP, scored, watch-mode & tagged events are always kept; default: 1 for file, 100 for DB
  outputs:                             # optional copies of every event, one JSON object per line; none by default
    - type: stdout
    - type: file
      path: /var/log/aegis/events.jsonl
      max_size_mb: 100                 # start a new file at this size; the old one is renamed events-<time>-size.jsonl
      max_files: 5                     # old files to keep; the default; at least 1
      max_age_days: 0                  # also delete old files older than this; 0 (the default): no age limit
      compression: none                # compress old files: none (the default), gzip or zstd
      scope: all                       # all (the default), web (no router logs) or ingested (router logs only)
```

- **What `file` keeps:** every event kind listed in `record.kinds`, every notable allowed visit (agent
  protocols like MCP/A2A, scored requests, watch/shadow evaluations, and requests carrying notable
  signal tags), a sampled share of routine allowed visits, and per-minute counts of every event by kind
  and domain, so totals stay exact even though routine allowed visits are sampled. The hostnames listed in your configuration are always counted by name. Because visitors
  can make up `Host` values, at most 200 other domains are counted separately in one minute (imported
  events have their own 200); the rest are counted without a domain. 100,000 events take up to about 85 MB (measured with every field filled); the file stops growing once `keep` or
  `max_events` is reached because freed space is reused.
- **In a database (`sqlite`, `postgres`, `mysql`, `clickhouse`; [ADR-0014](adr/0014-database-event-history.md)):** the same
  model in two tables, `aegis_events` (one row per kept event: typed columns plus the full event as
  JSON) and `aegis_event_counts` (per-minute counts), so you can query history with your own tools.
  Databases keep every visit unless `record` says otherwise.

  ```yaml
  events:
    history:
      backend: postgres
      dsn_env: AEGIS_HISTORY_DSN       # or dsn_file; e.g. postgres://aegis:…@db:5432/aegis?sslmode=verify-full
      table_prefix: aegis_             # the default; lets several installs share one database
      keep: 720h                       # 0 = Aegis deletes nothing (use the database's own retention)
  ```

  - `mysql` (MySQL 8.0+ or MariaDB 10.6+) works like `postgres`, with the driver's DSN form, e.g.
    `aegis:…@tcp(db:3306)/aegis?tls=true`; `keep` must be set. Hosts longer than 255 characters
    (only junk Host headers) are stored cut to 255; the full host stays in the event's JSON.
  - `clickhouse` keeps every event in one `MergeTree` table (`aegis_events`) and computes per-minute
    counts when asked, so `record` cannot be narrowed. DSN e.g.
    `clickhouse://aegis:…@db:9000/aegis?secure=true`. `keep` becomes the table's `TTL` (deleted in
    the background by ClickHouse); `keep: 0` leaves any TTL you set yourself.
  - Each database driver can be left out of a smaller build with a Go build tag: `aegis_no_sqlite`,
    `aegis_no_postgres`, `aegis_no_mysql`, `aegis_no_clickhouse` (all four: about 15 MB smaller).
  - `sqlite` uses `path` (default `/var/lib/aegis/events.sqlite`) and `max_events`, like `file`.
  - `postgres` reads the connection string from `dsn_env` or `dsn_file` (it holds a password), with
    the driver's standard options for TLS and timeouts. `keep` also prunes counts; `max_events` does
    not apply. The events table can be turned into a TimescaleDB hypertable as is:
    `SELECT create_hypertable('aegis_events', by_range('ts'), migrate_data => true);`
  - Aegis creates and upgrades its tables with [goose](https://github.com/pressly/goose) migrations on
    the first successful connection (applied versions in `aegis_goose_db_version`; one instance at a
    time), refuses tables a newer Aegis upgraded further, and never changes tables it did not
    create. A database that is down does not stop Aegis: it starts without the refilled event list,
    history reads answer `503`, and writes retry with backoff (events in the meantime are dropped and
    counted).
  - `dsn_env`, `dsn_file` and `table_prefix` can only be changed in `aegis.yaml` on the server.
- **Router and firewall logs (`events.history.ingested`)** arrive in large numbers through
  `POST /api/v1/events`. Left alone they share `keep` and `max_events` with your web events and can push
  them out. Give them their own limits, or stop saving them. These three settings apply without a restart.

  ```yaml
  events:
    history:
      backend: file
      ingested:
        enabled: true        # false: do not save them (live view, charts, alerts and bans still work)
        keep: 24h            # not set: same as history.keep
        max_events: 50000    # not set: shares history.max_events (file and sqlite only)
  ```

  `clickhouse` supports only `enabled`; its table TTL covers every event.
- **Delete now:** `POST /api/v1/events/prune` (needs `server.admin.writable`) deletes stored events at
  once. It cannot be undone.

  ```json
  {"scope": "ingested", "older_than": "24h", "include_counts": false, "compact": true}
  ```

  `scope` is `ingested` or `all` and must be given. Without `older_than` everything in scope goes.
  `include_counts` also deletes the numbers behind the charts. `compact` gives the space back to the disk
  (`file` and `sqlite`); it needs free space for a second copy while it runs, and if it fails the
  response says so in `compact_error`, with the events still deleted. `clickhouse` answers `409`: set a TTL
  there. `GET /api/v1/events/stats` shows how much is stored.
- **Outputs are not sampled:** use them (with Vector, Fluent Bit, Grafana Alloy or a cloud agent) to keep
  every visit in your own log system. A stdout output shares stdout with the JSON logs; event lines have a
  `kind` field, log lines have `msg` and `level`.
- **Files are off by default.** Aegis writes no event files unless `outputs` lists a `file`. File
  rotation uses [Timberjack](https://github.com/DeRuina/timberjack), a maintained fork of the
  common Go library lumberjack. `max_age_days` is checked when Aegis starts and each time a new file
  is started. In containers, `stdout` with the container runtime's own log rotation is often simpler.
- **Visitors are never slowed down:** history and outputs write in the background about once a second. If
  one falls behind, events are dropped and counted in `aegis_event_sink_dropped_total{sink}`; failed
  writes count in `aegis_event_sink_errors_total{sink}`.
- **Querying:** `GET /api/v1/events?since=…&until=…&kind=…&host=…&limit=…` reads a time range (RFC 3339
  times; `until` is exclusive); `GET /api/v1/events/counts?since=…&until=…&kind=…&host=…` returns the
  per-minute counts (default: the last hour, including the current minute so far). With `backend: file` the console's recent list is refilled from history at
  startup.
- Changing anything under `events` takes effect after a restart.

### Summary report

`GET /api/v1/events/summary?since=&until=&host=&route=` answers "what was stopped, how, and from where" (default: the last 24 hours, at most 31 days): visit totals, router drops, what each protection blocked (`observed` counts watch-only hits), the top 10 networks, countries and sites, and a timeline. `host` and `route` filter web traffic only.

Totals, sites and the timeline come from the per-minute counts and are exact. Protections, networks and countries come from stored events, at most 50,000 of each (web and router); past that `truncated` is `true` and those parts cover the newest. When history keeps only a sample of allowed visits (`allowed_sample_percent`), their share in the breakdowns is estimated, as are all figures filtered by `route`.

## Cloudflare (read-only)

Aegis only reads from Cloudflare; it never changes anything in your Cloudflare account
([ADR-0012](adr/0012-cloudflare-read-only.md)). The `cloudflare:` block names a token and the zones
(domains) Aegis may read; `aegisctl integrations test cloudflare` (or the console's test button)
checks them with read-only requests.

- **Token:** create one under My Profile → API Tokens with only **Zone: Read** for the zones you list.
  Restrict it to the server's IP address (Client IP Address Filtering) and give it an expiry date.
  Store it in a file readable only by Aegis (`api_token_file`) or an environment variable
  (`api_token_env`).
- **Zone ID:** shown on each domain's Overview page in the dashboard.
- **Exporting bans for Cloudflare (you apply them):** Aegis can prepare its active bans in
  Cloudflare's own formats; you review them and apply them yourself
  ([ADR-0013](adr/0013-cloudflare-export.md)). `aegisctl export cloudflare` prints the CSV for the
  dashboard's Upload CSV (`--format json` adds the suggested rules and the bans left out, with
  reasons); the console's Integrations page has the same export, and `GET /api/v1/export/cloudflare`
  serves it. Once: create an account IP list (Configurations → Lists, type IP, for example
  `aegis_blocklist`; the Free plan allows one list of up to 10,000 items) and, in each zone, a custom
  rule with the expression `ip.src in $aegis_blocklist` and the action Managed Challenge. Then, each
  time: Upload CSV adds the new bans. Upload only adds, and Cloudflare does not expire list items, so
  delete ended bans in the dashboard (the console shows what changed since your last export), or
  replace the whole list with your own token:
  `aegisctl --json export cloudflare | jq .items > items.json`, then
  `curl -X PUT https://api.cloudflare.com/client/v4/accounts/<account_id>/rules/lists/<list_id>/items -H "Authorization: Bearer <your token>" -H "Content-Type: application/json" --data @items.json`.
  That token needs Account Filter Lists: Edit; keep it separate from Aegis's read-only token, and
  never give it to Aegis.
  Left out on purpose: private and special addresses, ranges broader than IPv4 /24 or IPv6 /48, anything that
  overlaps `identity.trusted_proxies` or Cloudflare's own addresses or network (AS13335), JA4 bans, and bans past 10,000
  (operator bans are kept first). ASN bans come as a rule expression
  (`ip.src.asnum in {...}`), since ASN lists are Enterprise-only.
- **Removed settings:** `dry_run`, `writer_enabled`, `list_id`, `max_items`, `item_ttl`,
  `reconcile_interval`, `asn_rule`, `under_attack`, `export`, `zones[].asn_rule` and
  `zones[].under_attack` belonged to the old write integration. A config that still sets one
  still loads: Aegis ignores the setting and warns about it (in the log and in the console's
  validate result). Delete it; saving the settings from the console does this for you.
  `aegis cloudflare setup` was removed too.
