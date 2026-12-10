# ADR-0011: Event history and event outputs

## Status

Accepted (2026-12-09).

## Context

The console's event list (`GET /api/v1/events`) is an in-memory ring of the last
`server.admin.max_recent_events` events. A restart or redeploy empties it, so operators lose the
record of what was challenged, blocked and banned. Operators run very different setups: some want
nothing on disk, some want a local file, some already run a database or a log pipeline. Aegis must
not pick one for them (ENGINEERING.md, product principles).

Every visit produces an event, including allowed ones. A busy site (one million visits a day) would
fill any local store within hours if everything were kept, so "keep everything locally" is not a
viable default.

## Decision

1. **One query interface in `pkg/engine`:** `EventHistory` (`QueryEvents`, `QueryCounts`). The
   admin API reads history only through it, so further backends (SQLite, Postgres, MySQL,
   ClickHouse) can be added later without touching the API or the console.
2. **Backends, chosen with `events.history.backend`:**
   - `memory` (default): today's ring, unchanged. Lost on restart.
   - `file`: the built-in embedded database (bbolt, already a core dependency; ADR-0008), in its own
     file (default `/var/lib/aegis/events.db`), separate from the decision store.
3. **What the file backend keeps (`events.history.record`):** every security-relevant event kind
   (everything except `request.allowed` by default) plus a configurable percentage of allowed
   visits (default 1%), and per-minute counts of all events by kind and domain so totals stay exact
   while individual allowed visits are sampled. Bounded by age (`keep`, default 7 days) and count
   (`max_events`, default 100,000), whichever is reached first; freed pages are reused, so the file
   stops growing once the bounds are reached.
4. **Never slow visitors down:** history and outputs are event-bus sinks with their own bounded
   queues and a background writer that batches about once a second. When a queue is full the event
   is dropped and counted (`aegis_event_sink_dropped_total{sink}`), matching ADR-0001. Write errors
   are counted (`aegis_event_sink_errors_total{sink}`) and logged; they never stop the proxy.
5. **Outputs (`events.outputs`):** optional copies of every event, one JSON object per line, to
   stdout or a size-rotated file, for any log shipper. Outputs are not sampled.
6. **API:** `GET /api/v1/events` accepts `since`, `until`, `kind`, `host` and `limit`; without them it
   behaves as before. `GET /api/v1/events/counts` returns the per-minute counts. At startup the live
   ring is refilled from the file backend, so the console shows history immediately after a deploy.

## Consequences

- Deploys no longer erase history when `backend: file` is chosen; the default stays in-memory, so
  existing installs see no change.
- Sampling means the file backend does not list every allowed visit; the counts keep totals exact.
  Operators who need every visit use an output or (later) a database backend.
- No new dependencies. SQL and ClickHouse backends will each need their own driver decision.

## Addendum (2026-12-10): ingested logs

Router and firewall drops sent to `POST /api/v1/events` outnumber web events by far and shared their
limits. Changes:

- `events.history.ingested` (`enabled`, `keep`, `max_events`), applied on reload. Unset values mean
  "as before", so upgrading deletes nothing.
- The `file` backend keeps ingested events in a second bucket. bbolt never shrinks a file, so a prune
  with `compact` copies it with bbolt's own `Compact` and swaps the copy in; the old file stays in use
  if any step fails. SQLite uses `VACUUM`.
- `POST /api/v1/events/prune` and `GET /api/v1/events/stats`. ClickHouse refuses pruning and per-class
  limits rather than ignoring them: its table TTL is the standard tool.
