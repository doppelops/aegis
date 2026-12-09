# ADR-0010: Redis/Valkey HA `StateStore` with local mirror fallback (`internal/store/redis`)

- **Status:** Accepted
- **Related:** [THREAT_MODEL.md](../THREAT_MODEL.md), [ADR-0006](0006-crypto-agility-pq-readiness-and-admin-auth.md), [ADR-0008](0008-core-third-party-dependencies.md)

## Context

Aegis ships two single-node `engine.StateStore` backends: `memory` (ephemeral) and `bbolt` (embedded persistent). Both keep active decisions in `*store.MemoryStore` so request-path lookups never wait on disk I/O.

Multi-node HA deployments behind a load balancer need manual operator bans (`POST/DELETE /api/v1/decisions`) and automated behavioral bans (`ban_ttl` on `token.replayed` and `challenge.failed`) to propagate across replicas without adding a synchronous network hop to every HTTP request or breaking traffic when Redis/Valkey goes down.

[ENGINEERING.md](../ENGINEERING.md) requires an ADR before introducing a new storage backend.

## Decision

Implement a pure-Go, zero-dependency Redis/Valkey `engine.StateStore` backend in `internal/store/redis` (`store.backend: redis`), using Go stdlib (`net`, `crypto/tls`, `bufio`, `encoding/json`) over RESP2.

### 1. Zero third-party client dependency (stdlib RESP2)
- Aegis needs six Redis/Valkey commands: `AUTH`, `SELECT`, `PING`, `HSET`, `HDEL`, and `HSCAN`.
- A minimal RESP2 codec in `internal/store/redis/resp.go` with a `testing.F` fuzz target (`FuzzParseRESP`) keeps `go.mod` free of client SDKs, preserves `CGO_ENABLED=0`, works across Redis 6/7/8, Valkey 7/8, Dragonfly, and KeyDB, and allows deterministic in-process fake-server tests.
- All RESP2 reads enforce hard caps: `64 KiB` max line, `64 KiB` max bulk string, `10,000` max elements per frame, `4 MiB` max frame bytes, max nesting depth `4`, and bounded dial/I/O timeouts.

### 2. Zero-latency local mirror and bounded `HSCAN` reconciliation
- Like `internal/store/bbolt`, `redis.Store` owns a bounded local `*store.MemoryStore` mirror (`100,000` max decisions, 10% automated headroom cap).
- **Hot-path reads (`GetDecision`, `ListDecisions`):** Always served from `*store.MemoryStore` with zero network round-trips.
- **Shared Redis/Valkey data model:**
  - Hash key `<key_prefix>:decisions:v1` (default prefix `aegis`) maps field `<scope>\x00<normalized_key>` to canonical JSON-encoded `engine.StoredDecision` (matching `bbolt`).
  - A background worker runs bounded `HSCAN` every `sync_interval` (default `30s`, range `[1s, 10m]`) to pull remote additions and deletions, reconcile local state (skipping local pruning if a scan hits entry or iteration caps), and lazily `HDEL` expired records.
- **Precedence and capacity safety:** Inbound remote mutations pass through `MemoryStore.PutChecked`, preserving manual-over-automated precedence, anti-shortening of active bans, and the 10% automated cap on every replica.

### 3. Startup vs. runtime failure modes (`aegis_store_fallback_active`)
- **Startup:** Fails closed if the initial dial, TLS handshake, `AUTH`/`SELECT`/`PING`, or initial `HSCAN` fails, catching bad credentials, TLS config, or unreachable hosts immediately.
- **Runtime disconnect or timeout (fail-open to local mirror):**
  - If Redis/Valkey becomes unreachable after startup, `redis.Store` switches to local-mirror fallback, sets Prometheus gauge `aegis_store_fallback_active` to `1`, and increments `aegis_store_errors_total`.
  - Requests keep enforcing the cached local mirror at full speed. Local `PutDecision` and `DeleteDecision` calls update the local mirror and record pending dirty keys (capped at `100,000`) for replay.
  - The background loop reconnects with exponential backoff, replays dirty writes, reconciles via `HSCAN`, and resets `aegis_store_fallback_active` to `0`.

### 4. Transport and credential security
- Configured under `store.redis`: `addr`, `db`, `username`, `password_env` / `password_file`, `key_prefix`, `tls_enabled`, `tls_ca_file`, `tls_cert_file`, `tls_key_file`, `allow_insecure_plaintext`, `dial_timeout`, `io_timeout`, `sync_interval`.
- **No inline secrets:** Passwords load only from `password_env` or `password_file` (redacted in `GET /api/v1/config`; never logged or echoed in errors).
- **Safe transport by default:** Non-loopback `store.redis.addr` requires `tls_enabled: true` unless `allow_insecure_plaintext: true` is set (literal `127.0.0.1` and `::1` permit plaintext for local development). TLS defaults to `MinVersion: tls.VersionTLS13` and rejects anything below TLS 1.2.
- **Restart-only contract:** Changing `store.backend` or `store.redis.*` requires restart (listed in `DiffRestartRequired`).

## Consequences

- **Easier / safer:** Zero new `go.mod` dependencies, `CGO_ENABLED=0`, nanosecond hot-path reads with no network hops, automatic local fallback during broker outages (`aegis_store_fallback_active`), and bounded memory on every replica.
- **Harder / trade-offs:** Cross-replica convergence latency is bounded by `sync_interval` (default `30s`) rather than sub-second push. Targets single-endpoint Redis/Valkey (including managed TLS proxies); Redis Cluster slot redirection (`MOVED`/`ASK`) is out of scope because all decisions live under one hash key (`<key_prefix>:decisions:v1`), which hashes to one slot and works behind cluster proxies when using hash tags (`{aegis}:decisions:v1`).
