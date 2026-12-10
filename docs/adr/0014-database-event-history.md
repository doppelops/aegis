# ADR-0014: Event history in a database (SQLite, Postgres, MySQL/MariaDB, ClickHouse)

## Status

Accepted (2026-12-09), after review by agy. Builds on [ADR-0011](0011-event-history.md).

## Context

ADR-0011 gave event history one query interface (`engine.EventHistory`) and two backends: `memory`
and `file` (bbolt). The file backend samples allowed visits and keeps at most a week by default, so
it cannot answer "every visit for the last 90 days" and cannot be queried with other tools.
Operators who already run a database want history there, where their own dashboards, SQL and
retention policies apply. The operator chooses; no database is required (product principles).

Scope: event history only. Bans and pass state stay in the decision store (bbolt or Redis,
ADR-0010); they have different consistency needs.

## Decision

1. **Same interface, more backends.** `events.history.backend` gains `sqlite`, `postgres`, `mysql`
   and `clickhouse`. Each implements `engine.EventHistory` (`QueryEvents`, `QueryCounts`) and the
   batch writer the file backend uses, so the API, console and refill at startup do not change.
2. **Standard drivers through `database/sql`, all pure Go (`CGO_ENABLED=0`):**

   | Backend | Driver | Why |
   | :--- | :--- | :--- |
   | `sqlite` | `modernc.org/sqlite` | The established pure-Go SQLite; no C toolchain |
   | `postgres` | `github.com/jackc/pgx/v5` (`stdlib`) | The de facto Go Postgres driver |
   | `mysql` (also MariaDB) | `github.com/go-sql-driver/mysql` | The standard Go MySQL driver |
   | `clickhouse` | `github.com/ClickHouse/clickhouse-go/v2` | ClickHouse's official driver |

   Each driver is isolated in its own package under `internal/events/` (depguard), recorded in
   ADR-0008 when it lands. Binary size is measured per driver; if the total grows by more than about
   15 MB, drivers move behind build tags so a slim build can leave them out.
3. **Two tables, the same model as the file backend:**
   - `aegis_events`: one row per kept event. Typed columns for what is filtered and grouped
     (`ts`, `kind`, `host`, `route`, `ip`, `asn`, `country`, `ja4`, `action`, `mode`, `score`,
     `reason`) plus the full event as JSON, so new event fields need no schema change.
   - `aegis_event_counts`: per-minute counts of every event by kind and host, added to on each batch
     (upsert), so totals stay exact even when allowed visits are sampled.
   - ClickHouse keeps every event in a `MergeTree` table ordered by `(ts, kind, host)` and answers
     counts with `GROUP BY toStartOfMinute(ts)`; it needs no counts table.
   - Postgres uses a plain table with an index on `ts`; operators may turn it into a TimescaleDB
     hypertable themselves. Aegis does not require TimescaleDB. So that `create_hypertable` works
     unchanged, `aegis_events` has no key that leaves out `ts` (its key, where one is needed, is
     `(ts, id)`).
   - `aegis_event_counts` has the key `(minute, kind, host)` with `host NOT NULL DEFAULT ''`, so the
     upsert (`ON CONFLICT` / `ON DUPLICATE KEY UPDATE`) also works for events without a host.
   - Timestamps are stored with microsecond precision (what Postgres `TIMESTAMPTZ` and MySQL
     `DATETIME(6)` hold); every backend truncates to microseconds before writing and comparing, and
     paging uses `(ts, id)`, so `since`/`until` behave the same everywhere.
   - `events.history.table_prefix` (default `aegis_`, must match `^[a-z][a-z0-9_]{0,31}$`) lets
     several Aegis installs share a database. It is validated before it is used in any statement.
4. **What is kept:** `events.history.record` works as for `file`. Database backends default to
   keeping every event (`allowed_sample_percent: 100`), because that is why one is chosen. The
   default depends on the backend, so it is applied only when the setting is absent from
   `aegis.yaml` (the config keeps "not set" apart from a value); switching `backend` to `postgres`
   alone gives 100%, not the file backend's 1%. ClickHouse has no counts table, so it must keep every
   event: a narrower `record` with `backend: clickhouse` is a validation error.
5. **Retention:** `keep` (age) applies to events and per-minute counts on every backend: a
   background job deletes older rows in small batches (Postgres has no `DELETE ... LIMIT`, so it
   deletes by `ctid` from a limited subquery); ClickHouse uses a table `TTL`. On server databases
   `keep: 0` means Aegis deletes nothing, for operators who use the database's own retention
   (TimescaleDB `add_retention_policy`, their own jobs). `max_events` applies to `sqlite` only;
   server databases are bounded by age, and their operators manage space.
6. **Schema setup (revised 2026-12-10):** the first version of this ADR said no migration framework
   would be added. That was an agent's choice, not the owner's, and it slipped through review; the
   owner then chose [goose](https://github.com/pressly/goose), the common Go migration tool, in
   line with "use the accepted norm" (AGENTS.md). Tables are created and changed by goose: numbered SQL files per database embedded in the binary
   (`internal/events/sqlhistory/migrations/<db>/`), applied versions in
   `aegis_goose_db_version`, and goose's lock (Postgres advisory lock, MySQL lock table) so two
   instances never migrate at once. They run on the first successful connection (at startup, or
   later from the background retry when the database was down). Tables a newer Aegis migrated
   further are refused, never written. Aegis never drops or alters tables it did not create.
7. **Connection details are secrets:** `events.history.dsn_env` or `dsn_file` (one of them; the DSN
   usually holds a password), never a plain value. Both are server-only settings (console saves
   cannot change them, as for other secret sources). TLS and timeouts use each driver's standard DSN
   options. `sqlite` uses `path` instead. `dsn_env`, `dsn_file` and `table_prefix` are server-only;
   `dsn_env`/`dsn_file` are redacted in `GET /api/v1/config`.
8. **Never slow visitors down, never block startup:** writes stay on the history sink's bounded
   queue and batch writer (ADR-0001, ADR-0011): when the database is slow or down, events are
   dropped and counted, and the writer retries with backoff. Aegis starts when the database is
   unreachable; history reads answer 503 until it connects, and the startup refill is skipped.
9. **SQLite specifics:** opened in WAL mode with a busy timeout and a single writer connection
   (readers separate), so batch writes, retention deletes and console queries do not collide
   (`SQLITE_BUSY`). The release matrix (including FreeBSD) must cross-build with `CGO_ENABLED=0`; this
   is checked before the backend is merged.
10. **Testing:** `sqlite` runs in the normal test suite. Postgres, MySQL/MariaDB and ClickHouse run in
   `make test-db` against throwaway containers (one shared conformance test for `EventHistory`), not
   in `make check`.
11. **Order:** `sqlite` and `postgres` first (shared SQL code), then `mysql`, then `clickhouse`.

## Consequences

- Operators can keep every visit for as long as they like and query it with their own tools.
- Four new drivers; each is optional at run time, isolated, and measured for size.
- The default (`memory`) and existing `file` installs see no change.
- Not in scope: shipping events to Loki, S3 or OpenTelemetry (roadmap Phase 5, via `events.outputs`).
