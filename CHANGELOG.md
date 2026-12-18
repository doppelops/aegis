# Changelog

All notable changes to Aegis are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.16.0] - 2026-12-18

### Added

- **Read-only Control API bearer tokens:** Added `server.admin.read_tokens_env` and `server.admin.read_tokens_file` for least-privilege read-only Control API access (reads, dry-run `POST /api/v1/explain` and `POST /api/v1/config/validate`, and SSE event streams). Mutations return HTTP `403`, `/api/v1/capabilities` reports `writable: false`, both fields are server-only and redacted in `GET /api/v1/config`, and tokens hot-reload on SIGHUP / `server.watch_reload` (disconnecting revoked SSE streams).

### Fixed

- **Router syslog sidecar (`deploy/syslog`):** Never auto-ban late TCP/UDP return packets, ephemeral destination ports, ICMP/ICMPv6, or well-known public DNS resolvers.

## [0.15.0] - 2026-12-17

### Added

- **Plugin response hook:** `plugin.RegisterResponseObserver` (`engine.ResponseObserver`, optionally `engine.TrailerObserver`) lets a plugin see an origin's status, headers and end-of-stream trailers in the inline proxy before the client does, and remove fields meant only for Aegis, without buffering the body. Not available in forward-auth mode. With no such plugin the proxy behaves exactly as before.

### Fixed

- **Plugin decision observer wiring:** Any plugin registered via `pkg/plugin` whose built value implements `engine.DecisionObserver` (for example a signal provider that also observes final outcomes) is now wired automatically alongside plugins registered exclusively with `RegisterDecisionObserver`.

## [0.14.0] - 2026-12-17

### Added

- **Reputation findings & optional hub sharing:** Aegis notes, in memory, the addresses (IPv4, or the IPv6 /56) and networks (ASNs) that prove themselves bad (trap hits, `:proven` challenge refusals, WAF and fake-crawler blocks, automated bans, and router drops) with zero URLs, headers, user agents, cookies, or site domains stored, and exposes them to plugins via `plugin.Env.Reputation`. Added the Schema-1 hub sighting sender (`reputation.share` default `true`, `reputation.hub_url` empty by default so nothing leaves the server until configured, `reputation.share_eu_ips` default `false` so EU/EEA/UK/CH and unknown-country residential IPs are withheld unless the operator explicitly opts in with controller acknowledgment, live-reloadable via **Proxy & identity → Community threat sharing**). See [docs/reputation-hub-v1.md](docs/reputation-hub-v1.md).
- **Plugin check scripts on the challenge page:** a plugin `VerifyCheck` can now run its own script on the proof-of-work page (`engine.VerifyCheckScript`). Aegis pins each script by SHA-256 in the page's CSP (cached per script epoch, never `'unsafe-inline'`), gives it the check's sealed page data, and sends back up to 4 answers of up to 1 KiB that the script adds to the form. Plain Aegis serves no script and its page is unchanged. Custom `pow.html` templates opt in with `{{.CheckScripts}}`; without it the checks skip. The `/verify` body limit rises from 4 KiB to 8 KiB.
- **Challenge check tags on events:** what a challenge check reports for an answer (built-in `automation` and `interaction`, and plugin checks) is now on the answer's `challenge.solved`, `challenge.failed` or step-up `challenge.issued` event as `<check>:<tag>` tags (for example `automation:webdriver`), so `GET /api/v1/events?tag=` and an add-on's **View events** link find it.

## [0.13.0] - 2026-12-16

### Added

- **Personal agents (Poppy 1.0):** Aegis can verify signed `Poppy-Session` + `poppy_dlg` JWT headers from Personal Agent Protocol 1.0 agents alongside RFC 9421 Web Bot Auth. List trusted agents by `client_id` in `poppy.allowed_clients` (or on **Protection → Bot signatures**); Aegis reads their metadata and JWKS in the background (public HTTPS only, no redirects). Valid sessions resolve as verified AI assistants (`agent:<host>`) and skip challenges when `poppy.allow_verified` is on (bans still apply); forged or invalid sessions are tagged `poppy:invalid` and scored (`poppy.invalid_score`, 45). Off by default (`poppy.enabled`); requests without the header are untouched. Metrics: `aegis_poppy_sessions_total`, `aegis_poppy_key_read_errors_total`.
- **Events entity identity & `?entity=` filter:** Every request event now carries `entity_id`, `entity_kind` (`crawler | agent | cluster | visitor`), and `entity_label`. Verified crawlers resolve as `crawler:<name>`, unverified UA claims as `crawler:<name>:unverified`, AI assistants as `agent:<name>`, and visitors as `visitor:<IPv4>` or `visitor:<IPv6 /56>` so IPv6 privacy rotation stays one visitor. Added `GET /api/v1/events?entity=` across all history backends and `plugin.RegisterEntityResolver` for plugin-named clusters (`cluster:<id>`).
- **Expiring decision scopes & actions (`header_fp`, `ua`, `country` + `pow` / `allow`):** `/api/v1/decisions`, `aegisctl decisions add --action`, and **Bans & blocks** now support `action: deny | pow | allow` and scopes `header_fp` (exact), `ua` (case-insensitive substring, cap 256), and `country` with `1h`, `24h`, `7d`, or permanent durations and live countdowns. `pow` challenges even safelisted traffic while respecting explicit policy `allow` rules and denies; `allow` is refused on spoofable `ua`, `country`, and `ja4`. Precedence: Block > Challenge > Allow. Cloudflare exports continue to include only `ip` and `prefix` blocks.
- **Server-side `?path=` Events search & Overview challenged/blocked paths:** Added `GET /api/v1/events?path=` across memory, bbolt, and SQL history backends, wired into the Events search bar (partial prefixes like `/sign` search history; clicked path badges stay segment-exact). `GET /api/v1/events/summary` now returns zero-config `top_paths` with adaptive 2-level path rollup and site-agnostic `human_risk_hits`, rendered on **Overview** as **Challenged & blocked paths** with 1-click drilldown to Events.
- **Inline Add-ons Watch → Enforce blast-radius check:** Switching an add-on with `events_tag` from **Watch** to **Enforce** on its glance card or Configure drawer first checks the last 24 hours of matching events and shows how many requests and top pages would have been affected, with **Review events**, **Confirm Enforce**, and **Cancel**.
- **Static `datacenter-deny` preset & Block (403) option:** Added the `datacenter-deny` starter preset and upgraded **Protection → IP lists → Cloud & datacenter IPs** to 3-way `Tag & Score (+15) | Challenge (PoW) | Block (403)` with a warning when `Block (403)` is enabled without verified crawler safelists.
- **Parameterized challenge & block page branding:** Added `engine.ProductIdentity` (build-time `-ldflags` overridable), `plugin.RegisterBrandingResolver`, `challenge.branding.{attribution,block_page,response_header}`, styled browser HTML `403`/`429` block pages (plain text/JSON for non-browsers), and the version-free `X-Protected-By` header on challenge and block responses.

### Changed

- **Personal agent classification & discovery:** `Muse-PersonalAgent` is classified as an AI assistant (`agent:muse-personalagent:unverified`) and `HatchFeed` as a link previewer (`crawler:hatchfeed:unverified`). The `public-discovery` preset now lets `/.well-known/poppy.json` skip challenges alongside `mcp.json`.
- **Events `Flat | By entity` nesting & `Hide allow-rule traffic`:** Added a **Who** column, **Flat | By entity** expandable nesting (request count, unique IPs, worst outcome, right-clickable parent rows), and a remembered **Hide allow-rule traffic** toggle to quiet routine `policy: allow` requests (such as analytics beacons). Newly added grid columns now appear beside their neighbors rather than at the far right.
- **Entity-first Events & Agents right-click menu:** Leads with the entity and exposes IP, subnet, network (ASN), editable User-Agent, header fingerprint, country, and editable path under one remembered duration bar (`1h | 24h | 7d | Permanent`), plus filters by entity, ASN (`asn:<number>`), and header fingerprint.
- **Allowed crawlers clarity & route-profile resolution:** **Protection → IP lists** explains that turning a crawler off only removes its always-allow pass, and adds **Block...** (and **Throttle...** when a throttling add-on is loaded) targeting the profile used by website routes rather than hardcoding `default`.

### Fixed

- **Explicit `policy: allow` routes no longer poison burst buckets:** Built-in signal providers implementing `engine.DecisionObserver` are wired in `aegiscmd`, and `behavior.Engine` refunds score-only request-rate steps when an explicit `policy: allow` rule admits a request (while preserving `ban_ttl` buckets, saturated buckets, and dry runs at `0 allocs/op`), preventing analytics/beacon endpoints from triggering burst challenges on real visitor pages.
- **OpenAPI & Add-ons UI polish:** Synced OpenAPI decision scopes/actions and `?path=`/`?entity=` query parameters; fixed Add-on card multi-mode chip labels to name each setting.

## [0.12.0] - 2026-12-15

### Added

- **Policy rule signal tagging (`emit_tag`):** Policy rules now accept an optional `emit_tag` (`namespace:name`, up to 64 bytes; allowed with `weight: 0` and no terminal action) to stamp requests in memory without storing raw headers. Emitted tags flow into downstream structured/CEL rules, `Event.Tags`, `AlwaysRecordAllowed`, Events `?tag=` / **Watched** filters, `/api/v1/explain`, and post-policy providers. Added a **Tag only (Watch)** outcome and **Stamp tag** field to the Console rule builder.
- **Events server-side filtering (`?ip=`, `?tag=`, `?outcome=watched`, `?header_fp=`):** `GET /api/v1/events` now supports server-side filtering by client IP or CIDR prefix (`?ip=`, e.g. `/56`, `/64`, `/24`), signal tag prefix (`?tag=`), watched/shadow outcomes (`?outcome=watched`), and optional HTTP header-shape fingerprint prefix (`?header_fp=`) across memory, bbolt, and SQL history backends.
- **1-click subnet ban & Events drilldowns:** Added **Ban subnet** (`1h`, `24h`, `7d` in the Events row/right-click menu, plus `24h` in the Event detail drawer using `scope: "prefix"`), debounced IP/CIDR search across full history windows, clickable Signal / IP / Subnet / Header FP badges in the Event drawer, and dismissible active-filter pills.
- **Generic plugin seams (`pkg/engine`, `pkg/plugin`):** Added `engine.RequestEnricher` (`plugin.RegisterRequestEnricher`), `engine.DecisionObserver` (`plugin.RegisterDecisionObserver`), `req.header_fp` in CEL, `PanelState.EventsTag` / `PanelMetric.EventsTag` / `PanelMetric.Secondary`, and read-only `KindTable` + drawer Refresh support on the Console **Add-ons** page.

### Changed

- **Redesigned Console Add-ons layout:** Replaced full-width plugin cards with balanced glance cards (inline `Off | Watch | Enforce` toggle and **View events** links) opening a slide-out **Configure** drawer separating **Details & status** from **Settings**.

### Fixed

- For programs built on Aegis: a plugin detector implementing `engine.PostPolicyProvider` runs after policy rules (seeing rule scores and `emit_tag` tags) before the score picks the action, only when no detector or rule allowed or denied the request; a detector implementing both `PostAllowProvider` and `PostPolicyProvider` runs once (after an allow short-circuit, or after policy when undecided) and never after a deny.

## [0.11.0] - 2026-12-14

### Added

- **Console right-click & Rule actions:** Right-clicking any row in **Events** or **Traffic & agents** (or clicking the row **Rule** button / Event Details **Actions...**) opens a compact, viewport-clamped menu offering **Ban IP now (1h / 24h)**, one-click **Allow / Challenge / Block** rules for **IP / CIDR**, **Network (ASN)**, **User-Agent**, and **Path**, plus **Inspect details**, **Test in request simulator**, and **Filter by host**.
- **Visual rule builder IP / CIDR matcher:** Added `IP or CIDR` condition (`req.ip == "..."` and `in_cidr(req.ip, "...")`) with full round-trip parsing back into the guided builder.
- **Functional table toolbars across the Console:** Unified the **Events** filter bar and table into one card with **Pause / Resume**, **Clear** (or **Refresh** in history), **Outcome filter**, **Datacenter only**, **CSV export**, and live row count right next to the `Columns` picker; moved search, filters, and counts into the toolbar slot on **Bans & blocks**, **Routes**, and **Traffic & agents** as well.
- **Build version visibility:** `/api/v1/status` now exposes `version` and `commit`, displayed in the Console sidebar footer.
- **Generic plugin Console panels (`pkg/plugin`):** Added `Panel`, `PanelWriter`, `PanelAction`, and `KindTable` (`PanelColumn`) field types backed by `/api/v1/plugins` and `/api/v1/plugins/{id}/actions/{action}`, rendered on the Console **Add-ons** page (hidden when no plugins are registered), plus a plugin code-step picker in **Scoring & challenges**.

### Changed

- **Site-wide Console template & copy polish:** Unified cards, typography, tables, and plain-English labels across every Console page; reorganized **Protection → IP lists** by intent (Threat blocklists, Cloud & datacenter IPs with per-profile actions, and Allowed crawlers & safelists).
- **Fluid wide layout:** Data and monitoring pages (**Overview**, **Events**, **Bans & blocks**, **Traffic & agents**, **Domains**, **Routes**) expand smoothly on wide monitors while form/settings pages remain capped at a readable width (`1360px`); widened `Time`, `Outcome`, `Ban`, and `Rule` columns so headers never clip.
- **Documentation:** Refreshed `README.md` with updated quickstart instructions and 5 high-DPI screenshots of the redesigned Web Console.

### Fixed

- **Table layout persistence (`DataTable`):** Switched AG Grid `ColDef` defaults to `initialHide`/`initialWidth`/`initialFlex`/`initialPinned`/`initialSort` with `maintainColumnOrder` so saved columns and dragged column order never reset while rows load.
- **Notable allowed events:** Requests carrying notable tags (such as verified crawlers, MCP/A2A agent traffic, or observed checks) are always recorded in event history instead of being dropped by routine allowed-visit sampling.

## [0.10.0] - 2026-12-13

### Added

- Code steps from plugins may give a GIF picture as well as PNG, up to 640x320 pixels and 512 KiB; the code page shows it at its own size. Anything else is refused (`code-step-error`) rather than served.
- For programs built on Aegis: a plugin detector can ask for a harder proof of work (`SignalResult.ExtraBits`, never easier, at most 8 bits, within `scoring.pow_difficulty` max for SHA-256 and the Argon2id maximum); a challenge check that steps a visitor up can send them straight to the code step (`VerifyCheckResult.StepTo`; with the code step off they get the hold); and plugins get Aegis's decision store (`plugin.Env.Store`) to write bans that show and lift like any other.
- For programs built on Aegis: `plugin.RegisterEventWriters` sends every event (requests, challenges, firewall drops) to a plugin's own destinations, each in batches behind a bounded queue of its own, with drops and errors in the event sink metrics (`plugin-<name>`); a writer that builds bigger pieces over time can hold events (`plugin.EventHolder`). `pkg/netguard` is the outbound client Aegis's own outputs and feeds use, now public: it refuses link-local, metadata, loopback and private addresses as configured, at dial time, and never follows redirects.
- For programs built on Aegis: a code step that implements `engine.SeededStep` makes its code from a secret seed, so its page links the recording instead of carrying it; Aegis makes the recording only when the visitor presses play (`<path_prefix>/verify?audio=`), for the same visitor while the code is unanswered, within the verify rate limit, and only if it belongs to the page's code. The built-in `digits` step is unchanged.
- For programs built on Aegis: a plugin detector's block can ask the client to come back later (`SignalResult.RetryAfter`, at most an hour): the request is answered `429 Too Many Requests` with `Retry-After` in seconds, rounded up, instead of `403` (proxy, mcp/a2a/agent routes and forward-auth alike; a watch-only site still lets it through). A detector that implements `engine.PostAllowProvider` also runs after a safelist or a verified bot allowed the request (`EvalSnapshot.Allowed`), and may tag it or block it; nothing runs after a block.
- For programs built on Aegis: `pkg/codestep` also gives the spoken digit clips (`DigitClips`, copies) and the WAV wrapper (`EncodeWAV`), so a code step can make a recording of its own from them.

### Changed

- Plugin detectors now score after the built-in load check instead of before it, so they see `load:backpressure`.

## [0.9.0] - 2026-12-13

### Added
- Challenge ladder: `challenge.step_up.first: code` sends a visitor a check flags straight to the code step, skipping the press-and-hold (which a careful script can fake). Console: Protection, Scoring & challenges, Extra step, First step. Events show "code asked"; the Overview shields say "Asks for a code".
- For programs built on Aegis: `pkg/codestep`, the building blocks of the built-in `digits` code step (random codes, the distorted picture, `DrawLayer` to paint an additional layer of digits, the spoken recording), so a code step of your own can reuse them.
- Challenge ladder, code step: a failed or faked hold now leads to a code step (`challenge.step_up.code`, default `digits`; `off` keeps the 403). Six digits in a picture Aegis draws itself, with a spoken version, typed in on a page that needs no JavaScript; a wrong code shows a new one up to `code_attempts` (default 3). Console: "After a failed hold" under Hold mode. Try it at `<path_prefix>/test?kind=code`.
- For programs built on Aegis: `engine.ChallengeStep` and `engine.RegisterChallengeStep` add a code step of their own; Aegis seals and checks the answer, and an answer matching one of the step's decoys is reported as proof of automation (`<step>:proven`).
- Challenge ladder, step one: a check in the new `step_up` mode (`challenge.automation`, `challenge.interaction`; Console: **Hold**) no longer lets a flagged visitor through or refuses them, but asks them to press and hold a button for `challenge.step_up.hold_ms` (default 2 s). Holding Space or Enter works, and a screen reader's click counts down by itself. Aegis checks the time on its own clock and that the press was real input; the page does a second small proof of work meanwhile. Events show `auto (hold asked)`, `input (hold asked)`, `passed hold` and `hold failed`. To try the step yourself, open `<path_prefix>/test?kind=hold` on any site (needs `challenge.self_test`).
- `challenge.interaction` (off by default): the challenge page notices input a script faked (scripted events, a robotic straight-line path, machine-exact timing) and marks those visits `input (observed)` in Events, counted in `aegis_interaction_detected_total` and on the Overview. Doing nothing, keyboard and screen-reader use, and phones are never flagged. The page sends only a count and yes/no flags, never pointer positions, keys or anything about the person (docs/CONFIG.md, "What the challenge page checks"). Console: **Protection → Scoring & challenges → Faked-input detection**.
- For programs built on Aegis: the whole `aegis` command now lives in the importable package `cmd/aegis/aegiscmd`, and `pkg/plugin` registers extra detectors (`SignalProvider`, optionally also an `OutcomeRecorder`), outcome recorders and challenge checks, so a separate program can run Aegis with its own plugins without a copy of the code (docs/ARCHITECTURE.md §4). The `aegis` binary, its flags and release builds are unchanged.
- For programs built on Aegis: `engine.VerifyCheck`, a check run on every accepted challenge answer (the built-in `challenge.automation` check is now the first one, with the same settings, metrics and reasons). A check can send the challenge page a value that comes back sealed at `/verify`, and `engine.RegisterChallengeKind` adds a name `challenge.default_kind` accepts. Proof-of-work algorithms are looked up in a table instead of a fixed list. No change for operators.
- Events: one complete set of the safe fields the proxy already knows, so history and the Console never need them added one release at a time. Always kept: `profile`, `protocol` (web, mcp, a2a, agent), `verified` and `verified_caller`, `tags` (the distinct signal tags that fired, at most 16: `feed:datacenter`, `crawler_verified:applebot`, `web_bot_auth:invalid`, ...) and `pass_tier`. Kept only when `events.record_requests` is on, like `method` and `path`: `http_proto`, `mcp_method`, `mcp_tool`, `accept_language` (the first language tag only, never the whole list), `sec_fetch_site`, `sec_fetch_mode`, `request_bytes` and `tls_sni`. Cookies, credentials, query strings and bodies are still never stored. Stored history needs no migration (events are kept as JSON), and the Events details drawer shows what is there.

### Changed

- Console: the Events, Routes, Bans & blocks and Traffic & agents tables now use AG Grid Community (MIT) in place of TanStack Table. Drag a header to move a column, drag its edge to resize it (double-click to auto-fit), click to sort (Shift-click for several columns) and filter from the header. Ban, Rule, Remove and route actions stay pinned on the right, however many columns are on. The Events table scrolls inside its own height.
- Console: the Columns button shows how many columns are on, and opens a wide picker that lists every column at once, grouped as Network & Client, Request, Response and Decision & Signals, with Show all, Defaults and Reset layout. Events now shows the IP by default, and offers every stored field, including Tags, Profile, Verified caller, Protocol, MCP method and tool, Language, HTTP version, Fetch site and mode, Req size, TLS SNI and Pass cookie.
- Console: a long value in a table cell (for example a route with several hostnames) is cut short with an ellipsis and a tooltip, not given a scrollbar of its own.
- Console: the Request details switch now says everything it records, and the hint on an empty Path cell points to the right page (Integrations, Event history).
- Console: a column turned on in the Columns picker now shows at once: the other columns make room for it (down to a minimum width, then the table scrolls sideways), and it is scrolled into view and flashed. Before, it was added off-screen to the right, so picking a column seemed to do nothing.
- Console: when a table is wider than the page, a second sideways scrollbar sits above the header, moving together with the one at the bottom (the two bars no longer pull each other back while scrolling, which made the columns flicker).
- Console: saved table layouts from the earlier table are not carried over; each table starts from its defaults once.

### Fixed
- Overview: a visitor sent on to the press-and-hold or code step is no longer counted as a new challenge (one visitor could count two or three times, and the challenge wall was credited with refusals made by the steps). The steps have their own row, "Press and Hold / Code": visitors sent to hold, and refusals at the steps.
- Overview: the Headless and Faked-input shields show "Asks to hold" in Hold mode instead of "Observing".
- Events: "(hold asked)" and "(observed)" badges for any check, including a plugin's, under its own name.
- Code step: opening an already answered code page no longer makes a new picture and recording; code pages count against `challenge.pow.verify_rate_limit` (429), and codes are made in the `challenge.pow.argon2_max_concurrent` slots (503 when all are busy).
- Self-test: `?kind=code` shows the built-in code even when `challenge.step_up.code` is `off`, and a refused self-test answer is no longer counted against the operator's address.
- Console: with both checks set to Hold, the press-and-hold settings show once, in their own card; a plugin's code step stays chosen after switching to Refuse and back.
- Traffic labels: Meta's `meta-webindexer` (Meta AI's search index; it sends a Windows Chrome User-Agent) now shows as a search crawler and `FacebookBot` as AI training, instead of "Other bot". Labels only: no preset or rule changes.
- Web Bot Auth: a request whose signature was invalid, expired or from an unknown directory (the labels added in 0.8.0) was counted as a verified signed bot and listed as a verified caller named after the label. Only a verified signature does that now; the others are classified by User-Agent like any request.

## [0.8.0] - 2026-12-12

### Added

- Web Bot Auth: a signed request that does not verify is now labelled instead of ignored. `web_bot_auth:invalid` (it names a trusted directory or another host of yours, but is malformed or the signature does not check out), `web_bot_auth:expired` (a genuine signature outside its window, or from a key past its `nbf`/`exp`) and `web_bot_auth:unknown` (well formed, but no trusted directory matches its `Signature-Agent` or `keyid`) join `web_bot_auth:verified`, so rules can act on spoofing attempts and operators can see new bots they have not trusted yet. The labels add no score and block nothing by themselves; signatures with another `tag` (API and webhook signatures) are left alone. `aegis_web_bot_auth_total` gains the `expired` and `unknown` results.
- Web Bot Auth: `web_bot_auth.skip_datacenter_challenge` (default off) lets verified signed agents, such as ChatGPT Agent running in a cloud, skip the `datacenter-challenge` preset. Forged, expired and unknown signatures are still challenged. The preset now excludes `web_bot_auth:skip_datacenter`, which verified agents carry only when the option is on.
- Console: Protection, Bot signatures has a "Let verified signed agents skip datacenter challenges" switch and explains the four results; the Datacenter action names the signed bots it still lets through; the rule builder has a "Bot signature" condition (Verified signed bot, Invalid signature, Expired signature, Unknown signing directory).

## [0.7.0] - 2026-12-11

### Added

- Events can show the client, the page that sent it and what was sent back: with `events.record_requests` on (Console: Protection, Event history, Request details), each event also keeps the request's `user_agent` and `referer` (scheme, host and path only: never credentials, a query string or a fragment), next to the method and path. Both are cleaned of control characters and cut at 256 bytes. Each event also keeps the answer's `status_code`, `latency_ms` (time to the first byte, upstream wait included), `response_bytes` (0 for streams and upgraded connections) and `content_type` (the base type only, no charset). With request details on, `request.allowed` is published when the upstream has finished answering, so it can say what the answer was (a stream or WebSocket is published when it starts); with them off it is published before proxying, as before. Off by default. Nothing to migrate: event history already stores each whole event, so no database change is needed. The Console's Events page shows them in the event's details and finds them with its search box.
- `GET /api/v1/events` takes `datacenter=true` (only events from addresses a datacenter list holds) and `outcome=` (`stopped`, `challenged`, `blocked`, `dropped` or `allowed`), in memory and in every history backend. They count the way the Overview page does, so a number there and the list behind it agree: `stopped` is enforced blocks plus challenges issued, and a deny that was only watched (Watch only mode) is not counted as blocked.
- Console: rules are built in plain words. Profiles & rules, Add rule asks "When" (Datacenter traffic, Network ASN, Country, Path, HTTP method, User-Agent contains, MCP method or tool; several conditions all have to match) and "Then" (Challenge, Block, Allow, Skip challenge), with a sentence that says what the rule will do and a "Keep verified search & AI crawlers allowed" box (on for Challenge and Block). A Challenge adds exactly enough score to reach the proof-of-work threshold. The rule ID is made for you; Advanced shows it and the raw score, tag and expression fields. Rules written in the YAML that the builder would not write itself (a custom score, your own tags, a hand-written expression) open in Advanced unchanged.
- Console: a "Rule..." menu next to traffic (each Events row and its details, and Callers on Traffic & agents) offers Challenge or Block this network, Challenge or Block this User-Agent, Block or Allow this path. It opens the rule builder, filled in, on the policy profile that the traffic's route really uses (never assumed to be `default`).
- Console: Protection, IP lists & crawlers has an "AI assistants & crawlers" card with switches for `openai-gptbot`, `openai-chatgpt-user` and `perplexity-user`; turning one on safelists that crawler's published addresses.
- Console: where a number is zero because a setting is off, the page now says so: Overview's Challenge wall card and Protection's automated-browser detection explain that headless checks have not run because no challenge has fired, and the Datacenter & cloud card says datacenter traffic is only tagged until Datacenter action is switched to Challenge.
- Console: an Overview card opens Events on the same time window it shows (1h, 6h, 24h or 7d) when event history can answer, and on the live buffer otherwise.

### Changed

- Console: the Events, Routes, Bans & blocks and Traffic & agents tables are one table that shows every field as a column. A Columns button lists them all (Events: Time, Outcome, Host, Path, Network, Client and Reason by default, plus Method, Status, Latency, Size, Content-Type, Browser, Platform, User-Agent, Referer, IP, Prefix, ASN, Country, Datacenter, Route, JA4, Score, Action, Mode, Token ID and Event kind). Drag a header to move a column, drag its right edge to resize it, click it to sort, and Reset columns to start over; your choices are kept per table in the browser. The default columns share the width of the page, so there is no sideways scroll at 1280 pixels. Built on TanStack Table; the browser and platform columns are read from the User-Agent with Bowser (both MIT).
- Console: Events has an outcome filter (All, Stopped, Challenged, Blocked, Dropped, Allowed) and a Datacenter only switch. For saved history they are sent to the server (`outcome`, `datacenter`); for the live buffer the page applies the same rules. The Overview cards open Events with them on: Web threats stopped opens Stopped, Challenge wall opens Challenged, Datacenter & cloud opens Datacenter only (each has a small link to its Protection settings).
- Console: "Sites" is now "Routes" in the menu, page headers, Overview and tooltips (the YAML key was always `routes:`). The menu group is called Domains & routes. Outcomes read Allow, Challenge, Block, Drop (with a Watch badge for a block that was only watched).

### Fixed

- Console: the page you are on is now in the address bar (`#overview`, `#events`, `#bans`, `#rules`, `#routes`, `#protection/feeds`, ...). Back and Forward move between Console pages instead of leaving the Console, and reloading keeps you on the same page and tab. Switching tabs inside one page (for example Protection) does not add a Back step.
- Console server: `index.html` is sent with `Cache-Control: no-cache`, so a browser re-checks it after an upgrade instead of showing the old page; hashed files under `/assets/` are cached for a year.
- Site check (`POST /api/v1/check`, the Console's Check button): a route for `/mcp/*` listed before the site's catch-all route on the same host no longer reports "an earlier route catches this host". The check now compares against the route that serves its own address.
- Traffic & agents: a built-in crawler (Googlebot, Bingbot, Applebot, OpenAI and Perplexity bots) is now counted as verified when its User-Agent arrives from an address it publishes. Before, the count stayed at 0, because feed tags name only the kind of list. Events from such a request carry a `crawler_verified:<name>` tag in their audit trail. This works even when the impersonation check is off.
- Console: the Datacenter action (Protection, IP lists & crawlers) only changed the `default` profile, so it did nothing for a site on any other profile, and it only showed for the two built-in datacenter lists. It now shows whenever a datacenter list is on (built-in or your own), sets the action for each profile your sites use, and says which sites each profile covers and which safelists stay allowed.

## [0.6.0] - 2026-12-11

### Added
- **Every request is labeled by kind of client.** Browser, search crawler, AI assistant (ChatGPT-User, Claude-User, Perplexity-User), AI training crawler, signed bot, agent (a site marked mcp, a2a or agent), link preview, script, automation or other bot. The label shows on Events (and is searchable), in `GET /api/v1/agents/summary` (`traffic`, with how many were backed by a signature or a crawler's published addresses), and in the new `aegis_traffic_requests_total{class,verified}` metric. It is only a label: nothing blocks or allows by it. The Console page is now **Traffic & agents**.
- **Guide for adding Aegis to an existing Docker Compose stack** (`deploy/tunnel/README.md`): seeding a writable config with `aegis init-config`, checking it with `aegis validate`, keeping `trusted_proxies` exact with a fixed-subnet network and alias, and not letting a missing console password stop your app. The tunnel compose file now passes `AEGIS_UI_INSTANCE_NAME` and `AEGIS_UI_INSTANCE_ENV` through to the console.
- **Agent-aware protection (MCP, A2A, agent sites):** policy rules can read `req.protocol`, `req.mcp_method` and `req.mcp_tool`; behavior buckets can count one kind of call with `match_mcp_methods` and `match_mcp_tools`, or count per MCP session with `scope: mcp_session` (the `Mcp-Session-Id` header is hashed, never stored, and a session scope cannot ban an address). Aegis reads a call's method before the policy runs, never for a client that is already banned and for at most two seconds otherwise.
- **Policy presets `agent-endpoints` and `ai-training`:** the first lets MCP, A2A, `/.well-known`, `llms.txt`, `openapi.json` and agent-skills addresses skip the challenge while bans and rate limits still apply; the second asks bulk AI training crawlers (GPTBot, ClaudeBot, CCBot, Bytespider, Amazonbot, Meta-ExternalAgent) for a proof of work and leaves search crawlers and assistants that fetch a page for a person alone. `ai-scrapers` is unchanged. New verified-crawler feed presets `perplexitybot` and `perplexity-user`. The Console shows them and the new bucket fields.
- **Console: Traffic & agents page and Endpoint type.** A new page under Monitor shows MCP, A2A, agent and discovery traffic (methods and tools, callers, refusals) and the `Signature-Agent` addresses bots have sent, with a one-click **Trust directory** that adds that bot's key directory to your draft (nothing changes until you Save & Apply). On Sites, each site now has an **Endpoint type** (standard website, MCP server, A2A agent, generic agent / API) and agent sites show a badge.
- **Routes for AI agents (`protocol: mcp | a2a | agent`):** set it on a route that serves MCP, A2A or another machine-to-machine API. Aegis then answers a challenge with `429` and `Retry-After`, and a block with `403`, as JSON (a JSON-RPC error for MCP and A2A), never an HTML page; the web firewall is off on that route unless you set `waf` there; and Aegis reads the JSON-RPC method and tool name (never the arguments, and the request body still reaches your server whole) so you can see them. Without `protocol`, nothing changes.
- **`GET /api/v1/agents/summary` and `aegis_agent_requests_total`:** MCP, A2A and agent traffic since start (methods and tools, who calls, errors and blocks), requests for agent discovery files (`/.well-known/agent-card.json`, `/llms.txt`, and so on) on any route, and the `Signature-Agent` addresses seen, with whether you already trust each one. Everything is kept in memory with fixed limits, and nothing is fetched from those addresses.
- **Which Aegis is this?** The Console header, login page and browser tab now say which server you are on: an optional name (`AEGIS_UI_INSTANCE_NAME`) and a coloured environment badge (`AEGIS_UI_INSTANCE_ENV`: prod, staging, dev or test). Without them it shows the domains this Aegis protects, hover for the full list. The login page shows only the name, never the domains.
- **Bot signatures:** a plain-words explanation of where a bot's key directory lives, a link to Cloudflare Radar's verified bots directory, and a one-click starter for OpenAI ChatGPT Agent.
- **`aegis validate --config <file>`:** checks a config file (typos, bad routes, rule expressions, and the usual warnings) without starting Aegis or opening any port. Add `--strict` to fail on warnings too, or `--json` for scripts. It does not need the key or token files to exist yet.
- **`aegis init-config --from <starter> --out <file> [--if-missing]`:** copies a starter config into a writable folder (such as a Docker volume) as Aegis's own user, so you no longer need a separate `busybox` container to seed it. With `--if-missing`, edits you made in the Console survive a redeploy.
- **Case-insensitive rule matching:** rule expressions can now use CEL's standard string functions, for example `req.ua.lowerAscii().contains("bot")`.
- **Request method and path on events (off by default):** set `events.record_requests: true` (applies on reload, or switch it on in the Console's event history settings) and each event records the HTTP method and the path (never the query string, so tokens passed as query parameters are not stored; cut at 256 bytes). The Events page shows it under the domain, in the details panel, and in search. It is off by default because paths can hold identifiers.

### Changed
- The console's name badge no longer says "No domains set up yet." on the login page, where the domains are not known.
- The Console uses the Aegis rotating-rings mark (header, login, browser tab icon) instead of a generic shield.
- **Events page:** a firewall (WAF) rule list is no longer cut off at the right edge, and a "watch only" request that was let through is labelled as such, so it no longer looks like it was both denied and allowed.

## [0.5.2] - 2026-12-10

### Added
- **Domains in the menu:** shows how many domains you have, with a warning sign when a web address needs attention, so you do not have to open the page to find out.
- **A clearer Add site form:** it asks where your website is hosted, explains each box in plain words, refuses a website address that is mistyped or is your own domain (checked with validator.js), and lists what to do after saving.

### Changed (check these when upgrading)
- **Grafana is optional:** the compose files no longer start it. To keep it, set `COMPOSE_PROFILES=grafana` in `.env`, or add `--profile grafana` to the `docker compose` command.

## [0.5.1] - 2026-12-10

### Security
- Built with Go 1.26.12, which fixes five flaws in Go's standard library that Aegis could reach. No binaries or container images were published for 0.5.0; use 0.5.1.

## [0.5.0] - 2026-12-10

A security release. Everyone on 0.4.0 or earlier should upgrade.

### Changed (check these when upgrading)
- **Web Bot Auth** accepts a signature only when it was made for one of your hostnames: those on proxy routes, or the new `web_bot_auth.hosts`. Set it if your only route is `*` or you use forward-auth, or no bot is verified.
- **Protocol upgrades:** only WebSocket upgrades are passed to your site.
- **Visitor address:** the first header in `identity.client_ip_headers` that is present decides; later ones are not tried when it is unusable.
- **Passes remember how hard the challenge was:** a visitor who solved an easy one is challenged again when a request calls for a much harder one. A pass from the self-test address no longer works on your sites.
- **Limits on the public port:** at most 10000 connections at once (`server.max_connections`), and an upload that stalls for 30s or averages under 500 bytes a second is dropped (`server.request_body_timeout`). Set either to `0` to remove the limit.
- **Repeated headers:** in rule expressions, `headers["X-Name"]` is now every value of a repeated header joined with `, ` (before: only the first). In blocking rules use `.contains()` or `.matches()` rather than `==`.
- **Stricter addresses:** Aegis now refuses a `Host` with several `:` that is not an IPv6 address, a path with a double-encoded `/`, `\`, `;`, null byte or `..`, and (forward-auth) a `#` in the path. Extra `/` at the start of a path are removed before the request reaches your site.
- **Passkeys:** adding one asks for your password again, and changing a password removes that account's passkeys.
- **Example Grafana:** signing in is off until you set `GRAFANA_ADMIN_PASSWORD`; viewing dashboards works as before.
- **Syslog bridge:** only the router's firewall messages are counted, and IPv6 addresses are counted and banned by `/56` network (`SYSLOG_IPV6_PREFIX_BITS`).

### Security
- A rule in trial mode (`mode: shadow`) no longer stops later rules from applying.
- One visitor can no longer fill the used-challenge cache, make your site look overloaded, or grow the event history without limit with made-up hostnames.
- Live event streams end when their token, certificate, session or passkey is withdrawn; removing a passkey from `passkeys.json` takes effect without a restart; one console account can hold at most 6 live streams.
- The syslog bridge retries a ban that failed.
- The console offers a domain seen in traffic for setup only when it is a valid hostname, and the rule editor reports a network number it cannot read instead of dropping it.
- Host and path rules now apply to other spellings of the same address.
- A config can no longer use YAML aliases to take up very large amounts of memory.
- The example compose files let you set `AEGIS_UI_COOKIE_SECURE`.

## [0.4.0] - 2026-12-10

### Security
- **Reject opaque request targets (affects `v0.3.1`):** crafted requests like `GET x:http://host/admin` that parse as `URL.Opaque` with an empty path are now rejected with `400 Bad Request` instead of evaluating as `/` and forwarding verbatim.
- **Bound `Host` and request headers:** oversized (> 260-byte) or malformed `Host` headers are rejected with `400`, event hosts are truncated and cloned, HTTP `MaxHeaderBytes` is lowered to 64 KiB, and `req.host` matching normalizes case, port, and trailing dots.
- **Dial-time SSRF protection:** outbound HTTP clients for alert webhooks, remote feeds, GeoIP MMDB auto-fetch, `POST /api/v1/check`, and Web Bot Auth directories now enforce dial-time IP guards blocking loopback, unspecified, link-local/cloud-metadata, and multicast targets (with RFC1918/ULA/CGNAT also blocked on HTTPS Web Bot Auth directories, while LAN feeds/GeoIP/webhooks and split-DNS site checks continue to work).
- **Harden traps, WAF, feeds, and syslog bans:** IPv6 trap hits now ban the `/64` prefix; browser-initiated cross-site/subresource requests no longer trigger trap auto-bans or `/verify` failure bans; trial (`mode: shadow`) rules no longer disable WAF or traps; full WAF inspection runs under the concurrency cap; empty HTTP 200 feed replies keep the last-known-good snapshot; `POST /api/v1/decisions` supports `automated: true` (used by `deploy/syslog`) so sidecar bans stay below manual operator bans and verified crawlers; and the spoofable `link-previews` preset is removed from shipped examples.
- **Harden Console & Control API:** `PUT /api/v1/config` re-verifies server-only invariants atomically under the reload lock and binds webhook URLs per webhook name; Console login rate limiting uses per-IP/IPv6-`/64` buckets (with opt-in `AEGIS_UI_TRUSTED_PROXIES` / `--trusted-proxies` for reverse proxies) and never locks out clean IPs under a global flood; empty configured password files fail startup; deleting a passkey immediately invalidates sessions minted by that passkey; `/verify` enforces a 10s body read deadline; and challenge/API responses send `X-Content-Type-Options: nosniff`.

### Removed
- **CrowdSec integration (breaking):** Aegis no longer pulls decisions from or sends alerts to a CrowdSec Local API. A config that still has a `crowdsec:` block loads, ignores it and warns (in the log and in the console's validate result), so those bans stop applying after the upgrade. Also removed: `PUT /api/v1/integrations/crowdsec/connection`, `integrations.crowdsec` in `GET /api/v1/status`, `aegisctl integrations test crowdsec`, and the `aegis_crowdsec_*` metrics. A key or password saved from the console stays in the `secrets` directory until you delete it.
- **Aegis is read-only with Cloudflare (breaking, [ADR-0012](docs/adr/0012-cloudflare-read-only.md)):** Aegis no longer writes to a Cloudflare account. Removed the IP-list sync, the ASN WAF rule, automatic Under Attack, `aegis cloudflare setup` (including `--asn-header`), and the `aegis_cloudflare_actions_total` / `aegis_cloudflare_errors_total` metrics. The `cloudflare:` block keeps `enabled`, the token source, `account_id` and `zones`; a config that still sets a removed write setting loads with that setting ignored and a warning naming it. `GET /api/v1/status` now reports `cloudflare` as `{enabled, token_set, zones}`. To block Aegis bans at Cloudflare's edge, upload Aegis's Cloudflare CSV/JSON export to your IP list; the visitor-network header rule is now a documented dashboard step.

### Added
- **Argon2id WebAssembly Proof-of-Work ([ADR-0015](docs/adr/0015-argon2id-proof-of-work.md)):** memory-hard PoW (`pow-argon2id`) with a committed reproducible Rust WASM solver (`make wasm-check`), `wasm_fallback: reject` default, spend-before-verify, bounded concurrency, and per-IP `/verify` limits.
- **Automated-browser checks (`challenge.automation`):** optional `off | observe | enforce` detection of stock Playwright, Puppeteer, and Selenium browsers during challenge verification.
- **Built-in trap paths, public blocklist presets, and alert webhooks:** `traps:` denies or auto-bans scanners hitting decoy WordPress and dotfile paths; `feeds:` adds keyless community blocklist presets (`spamhaus-drop`, `spamhaus-dropv6`, `emergingthreats-compromised`, `cins-army`); `alerts:` dispatches JSON, Slack, and Discord spike webhooks.
- **Automated GeoIP/ASN MMDB lookup (`identity.geoip`):** optional keyless daily in-memory ASN and country MMDB auto-fetch (plus server-only custom HTTPS URLs) enriching both web and ingested router events.
- **Web Console authentication, RBAC, and Protection Monitor ([ADR-0016](docs/adr/0016-console-auth-and-rbac.md)):** multi-user Argon2id/bcrypt YAML accounts (`aegis-ui hash-password`), `admin` and `read-only` roles, OIDC (Auth Code + PKCE), WebAuthn passkeys, and a single-pane Protection Monitor dashboard with interactive Apache ECharts visualizations.
- **Native router/firewall log ingestion (`POST /api/v1/events`) and standalone syslog sidecar (`deploy/syslog/`):** ingests `firewall.drop` events with optional automated bans.
- **Connect Cloudflare and alert webhooks through the Control API:** no more creating secret files on the server by hand. New admin endpoints under `/api/v1/integrations/` save keys, tokens and webhook addresses into Aegis's own private `secrets` directory, never return them, and apply the change without a restart. Needs `server.admin.writable: true`.
- **Protection summary:** `GET /api/v1/events/summary` reports what was stopped over a time range, which protection stopped it, the top networks, countries and sites, router drops, and a timeline.
- **See which networks visitors come from, and challenge datacenters:** events now carry `asn_org` (the network owner's name, from your ASN database; also `req.asn_org` in rules) and `datacenter: true` for addresses on a datacenter feed, including router logs. Two new feed presets list hosting and cloud networks (`datacenters-ipv4`, `server-ips`), and the `datacenter-challenge` policy preset asks those visitors for a proof of work. All off until configured. SQL event history gains `asn_org` and `datacenter` columns on first start; an older Aegis will then refuse to write to those tables.
- **Control how long router and firewall logs are kept:** `events.history.ingested` gives them their own `keep` and `max_events`, or turns saving them off, without a restart. `POST /api/v1/events/prune` deletes stored events on demand (and can shrink the file), `GET /api/v1/events/stats` shows how much is stored, and `events.outputs[].scope` writes only router logs or everything but them. Nothing changes until you set it. The `file` backend moves already stored router logs into their own bucket on first start; an older Aegis reading that file will not show them.
- **Optional web application firewall ([ADR-0017](docs/adr/0017-optional-coraza-waf.md)):** `waf.enabled: true` checks requests with Coraza and the OWASP Core Rule Set on their way to the upstream. Starts in `mode: observe` (records, blocks nothing); `enforce` blocks; each route can override. Off by default, proxy mode only; build with `-tags aegis_no_waf` to leave it out.
- **Event history in a database ([ADR-0014](docs/adr/0014-database-event-history.md)):** `events.history.backend: sqlite`, `postgres`, `mysql` (also MariaDB) or `clickhouse` keeps history in two plain tables you can query with your own tools (Postgres: TimescaleDB hypertable compatible). Databases keep every visit by default; `keep: 0` on Postgres leaves retention to the database. The connection string comes from `dsn_env`/`dsn_file`, and a database that is down never stops Aegis from starting. `allowed_sample_percent` now defaults by backend when it is not set (1 for `file`, 100 for a database). Tables are created and upgraded by goose migrations. ClickHouse keeps every event and uses a table TTL for `keep`. Build tags `aegis_no_sqlite`, `aegis_no_postgres`, `aegis_no_mysql` and `aegis_no_clickhouse` leave a driver out of a smaller build.
- **Domains report:** `GET /api/v1/domains` lists every hostname from your sites, the traffic Aegis saw (event history, default the last 7 days) and your Cloudflare settings, grouped by registered domain (Public Suffix List), each with a status: protected, watch-only, no traffic, caught only by the catch-all site, reaching no site, or named in Cloudflare but not set up. Domains are a view, not a setting: sites still own their hostnames.
- **Export bans for Cloudflare, applied by you ([ADR-0013](docs/adr/0013-cloudflare-export.md)):** `GET /api/v1/export/cloudflare` and `aegisctl export cloudflare` prepare the active bans in Cloudflare's IP list CSV and list-items formats, with the custom rule expressions to paste (IP list and ASN), and list what was left out and why (private addresses, ranges broader than /24 or /48, trusted proxies and Cloudflare's own ranges, JA4 bans, past 10,000 items). Aegis sends nothing to Cloudflare.
- **Idempotent `aegis keygen --if-missing` and out-of-the-box Docker Compose PoW demo:** Added `--if-missing` to `aegis keygen` (skips cleanly when `--out` already exists as a regular file) and wired a hardened one-shot `aegis-init` service in `examples/docker-compose.yml` to generate `/var/lib/aegis/keys.json` on first start. `examples/compose/aegis.yaml` now enables the built-in policy presets (`public-discovery`, `common-probes`, `ai-scrapers`) and adds a `/challenge-me` demo rule so `docker compose up` demonstrates the SHA-256 PoW challenge immediately without weakening fail-closed key requirements in `aegis`.
- **Verified-crawler User-Agent impersonation scoring:** Built-in verified-crawler feed presets (`googlebot`, `bingbot`, `applebot`, `openai-searchbot`, `openai-chatgpt-user`, `openai-gptbot`) now add a `+50` risk score (reaching the default PoW threshold of `40`) with tag and reason `crawler_impersonation:<preset>` when a request claims that crawler's `User-Agent` from an IP outside its loaded feed. Fails open when a feed is not configured, failed to load, or is empty; configurable per feed via `feeds[].impersonation_check` (`score` or `off`) and `feeds[].impersonation_score` (`[1,100]`).
- **Per-route request header stripping:** `server.proxy.routes[].strip_request_headers` lists header names removed before proxying to that route's upstream (`Host` is rejected; use `rewrite_host`). Also in the Web Console Routes editor.
- **Access log:** `server.access_log: true` (proxy mode, off by default, restart-only) logs one line per request to stdout: client IP, country, ASN, method, host, path (without the query string), User-Agent (first 256 bytes), status, route, action, score, reason and duration. Platforms where the admin API is unreachable, such as Render, can now see each decision in their logs.

### Fixed
- **Web Console off-loopback `Host` rejection UX:** When `aegis-ui` rejects a non-loopback `Host` header (default DNS-rebinding protection), browser requests (`Accept: text/html`) now receive a minimal, self-contained HTML `403` page with a strict hash-pinned CSP naming the rejected host and showing how to allow it via `AEGIS_UI_ALLOWED_HOSTS=<host>` or `--allowed-hosts=<host>`, while API clients continue to receive JSON `{"error":"disallowed Host header"}`. Rejected hosts also emit a rate-limited one-line server-side `WARN` log.
- **`ai-scrapers` preset now matches `curl/`:** `preset:ai-scrapers:http-clients` now includes `curl/` alongside `python-requests`, `Go-http-client`, `Wget`, and other generic HTTP clients.
- **`rewrite_host` routes to Cloudflare-fronted upstreams (Render and others):** these routes now drop `CF-Connecting-IP`, `CF-Connecting-IPv6` and `True-Client-IP` before proxying. Cloudflare refused requests that arrived already carrying `CF-Connecting-IP` (error 1000, "DNS points to prohibited IP"), so every request from Aegis on Render to another Render service failed. The origin still receives the client address in `X-Forwarded-For` (see below).
- **Origins now see the client Aegis evaluated:** behind a trusted proxy, Aegis sent the proxy's own address (for example `::1` on Render) as `X-Forwarded-For`. It now sends the client it resolved from that proxy's headers in `X-Forwarded-For` and `X-Real-IP`, and `X-Forwarded-Proto: https` when the proxy reported HTTPS. `X-Real-IP` is always overwritten, so a client outside `identity.trusted_proxies` can no longer pass its own value to the origin; such clients are still forwarded as the connecting address.

## [0.3.1] - 2026-12-09

### Added
- **One-command P-384 mTLS bundle generator:** `aegis keygen --mtls --hosts <names/ips> --out-dir <dir>` creates a dedicated `0600` P-384 CA, server cert/key, and client cert/key using Go stdlib only.
- **Env-var mTLS PEM support for remote admin deployments:** Added `server.admin.mtls_client_ca_env`, `tls_cert_env`, and `tls_key_env` (redacted in `/api/v1/config`) on `aegis`, plus `AEGIS_CA_CERT_PEM`, `AEGIS_CLIENT_CERT_PEM`, and `AEGIS_CLIENT_KEY_PEM` on `aegis-ui` and `aegisctl` (accepting raw PEM, `\n`-escaped PEM, or base64 PEM), alongside [examples/remote-mtls.yaml](examples/remote-mtls.yaml). Remote admin mTLS requires a direct TCP path to `admin_listen` (Render's private network on paid services, or platforms that pass raw TCP such as Fly or Railway TCP proxy); it does not work through Render's public HTTPS edge (TLS terminates at Render's edge on a single public port, so client certificates never reach Aegis) or on Render's free plan (free web services cannot receive private network traffic, per `render.com/docs/private-network`).
- **Per-route outbound `Host` rewriting:** Added `server.proxy.routes[].rewrite_host` (default `false`) in config and the Web Console Routes editor so Aegis can proxy cleanly to Host-routed platforms (Render, Fly, Cloud Run) while preserving `X-Forwarded-Host`.

## [0.3.0] - 2026-12-08

### Added
- **Core edge proxy and forward-auth:** Pure-Go (`CGO_ENABLED=0`) inline reverse proxy and `forward-auth` verifier with signed redirect challenge flows, direct TLS 1.3 with native stdlib JA4 fingerprinting, PROXY protocol v2, and optional MaxMind GeoIP MMDB enrichment.
- **Risk-tiered challenges and policy engine:** Structured YAML and canonical CEL policy rules, starter policy presets (`public-discovery`, `link-previews`, `common-probes`, `ai-scrapers`), external policy import support, `enforce`/`shadow` modes, multi-threaded WebWorker SHA-256 Proof-of-Work with custom HTML templates, and `HS256` fingerprint-bound pass tokens.
- **Behavioral engine and origin backpressure:** Sharded, memory-capped GCRA leaky buckets (bursts, 4xx storms, challenge abandonment and failure escalation, multi-binding `jti` cookie-replay detection, persistent `ban_ttl` auto-bans) and origin-latency backpressure.
- **Threat feeds, verified crawlers, and Web Bot Auth:** Local and remote HTTP CIDR/JSON feed syncer with ETag caching and fail-open retention, built-in verified-crawler presets (`googlebot`, `bingbot`, `applebot`, `openai-searchbot`), and stdlib Ed25519 RFC 9421 Web Bot Auth verification against synced JWK directories.
- **Storage and high availability:** Bounded in-memory store, embedded `bbolt` persistence, and zero-dependency pure-Go Redis/Valkey HA `StateStore` with a local hot-path mirror, bounded `HSCAN` reconciliation, TLS 1.3 and ACL `AUTH`, and local fallback (`aegis_store_fallback_active`).
- **Edge exporters and external LAPI connectors:** Optional Cloudflare edge exporter (Custom IP List, one Aegis-managed ASN WAF Custom Rule, hysteresis-gated Under Attack trigger, `dry_run: true` default) and bidirectional external LAPI decision and alert sync.
- **Control plane, CLI/TUI, and Web Console:** Frozen OpenAPI 3.1 Control API (`/api/v1/*` over Unix socket, loopback TCP, or TLS 1.3 mTLS), `aegisctl` CLI and live `top` TUI, separate Mantine v7 Web Console (`ui/`) with live protection settings and server-side `[REDACTED]` secret preservation, `SIGHUP` and `server.watch_reload`, and Prometheus and Grafana observability.
- **Generated references:** Auto-generated configuration reference, JSON Schema, OpenAPI 3.1 spec, Prometheus metrics reference, and CLI reference via `go generate ./...`.
