# ADR-0010: Redis / Valkey HA `StateStore` with Local Mirror Fallback (`internal/store/redis`)

- **Status:** Accepted
- **Related:** [THREAT_MODEL.md](../THREAT_MODEL.md), [ADR-0006](0006-crypto-agility-pq-readiness-and-admin-auth.md), [ADR-0008](0008-core-third-party-dependencies.md)

## Context

Aegis ships two single-node `engine.StateStore` backends: `memory` (ephemeral) and `bbolt` (embedded persistent). Both mirror active decisions in `*store.MemoryStore` so request-path lookups never block on disk I/O.

Multi-node HA deployments behind a load balancer need manual operator bans (`POST/DELETE /api/v1/decisions`) and automated behavioral bans (`ban_ttl` on `token.replayed` / `challenge.failed`) to propagate across replicas without adding a synchronous network hop to every HTTP request or breaking traffic if Redis/Valkey goes down.

[ENGINEERING.md](../ENGINEERING.md) requires an ADR before introducing a new storage architecture or dependency.

## Decision

Implement a pure-Go, **zero-dependency** Redis/Valkey `engine.StateStore` backend under `internal/store/redis` (`store.backend: redis`), using only the Go standard library (`net`, `crypto/tls`, `bufio`, `encoding/json`) over RESP2.

### 1. Zero Third-Party Client Dependency (Stdlib RESP2)
- Aegis only needs a small, fixed set of Redis/Valkey commands: `HELLO`/`AUTH`, `SELECT`, `PING`, `HSET`, `HDEL`, `HSCAN`, `PUBLISH`, and `SUBSCRIBE`.
- Implementing a minimal, bounded RESP2 wire codec in `internal/store/redis/resp.go` (~150 LOC) with a `testing.F` fuzz target (`FuzzParseRESP`) keeps `go.mod` free of transitive client SDKs, preserves `CGO_ENABLED=0`, works across Redis 6/7/8, Valkey 7/8, Dragonfly, and KeyDB, and makes deterministic in-process `net.Pipe` / fake-server testing fast and flake-free.
- All RESP2 reads enforce strict hard caps (maximum bulk string `64 KiB`, maximum array elements `10,000`, maximum nesting depth `4`, bounded read/write/dial timeouts) so a misbehaving or compromised broker cannot cause unbounded memory allocation.

### 2. Zero-Latency Local Mirror + Pub/Sub + Bounded `HSCAN` Reconciliation
- Just like `internal/store/bbolt`, `redis.Store` owns a bounded local `*store.MemoryStore` mirror (`defaultMaxDecisions = 100,000`).
- **Hot-path reads (`GetDecision`, `ListDecisions`):** Always served directly from `*store.MemoryStore` with **zero network round-trips** and zero risk of request latency spikes.
- **Shared Redis/Valkey data model:**
  - Hash key `<key_prefix>:decisions:v1` (default prefix `aegis`) maps field `<scope>\x00<normalized_key>` to the canonical JSON-encoded `engine.StoredDecision` (matching the `bbolt` record format).
  - Pub/Sub channel `<key_prefix>:events:v1` broadcasts compact mutation events (`put` / `del`, tagged with a random per-node `origin_id` so nodes skip their own echoes) for sub-second cross-replica convergence.
  - A background reconciliation worker runs bounded `HSCAN` every `sync_interval` (default `30s`, range `[1s, 10m]`) to heal missed Pub/Sub messages after transient disconnects, apply remote additions/deletions, and lazily `HDEL` expired records.
- **Precedence & capacity safety:** Every inbound remote mutation passes through `MemoryStore.PutChecked`, preserving manual-over-automated precedence, anti-shortening of active bans, and the 10% automated headroom cap on every replica.

### 3. Startup vs. Runtime Failure Modes (`aegis_store_fallback_active`)
- **Startup:** Fails closed if the initial dial, TLS handshake, `AUTH`/`SELECT`, or initial `HSCAN` fails — catching credential, TLS, or network misconfigurations immediately instead of silently running isolated.
- **Runtime disconnect / timeout (fail-open to local mirror):**
  - If Redis/Valkey becomes unreachable after startup, `redis.Store` immediately switches to local-mirror fallback, sets Prometheus gauge `aegis_store_fallback_active` to `1`, and increments `aegis_store_errors_total`.
  - Requests continue enforcing the cached local mirror at full speed; local `PutDecision` / `DeleteDecision` calls continue updating the local mirror and record pending dirty keys (bounded by `max_entries`) for replay.
  - A background reconnect loop retries with capped exponential backoff (`1s` → `30s`), re-establishes command + Pub/Sub connections, flushes pending local writes, reconciles via `HSCAN`, and resets `aegis_store_fallback_active` to `0`.

### 4. Transport & Credential Security
- Configured under `store.redis`: `addr`, `db`, `username`, `password_env` / `password_file`, `key_prefix`, `tls_enabled`, `tls_ca_file`, `tls_cert_file`, `tls_key_file`, `allow_insecure_plaintext`, `dial_timeout`, `io_timeout`, `sync_interval`.
- **No inline secrets:** Passwords load exclusively via `password_env` or `password_file` (redacted in `GET /api/v1/config`; never logged or echoed in errors).
- **Safe transport by default:** Non-loopback `store.redis.addr` requires `tls_enabled: true` unless `allow_insecure_plaintext: true` is explicitly set (loopback `127.0.0.1`/`::1` permits plaintext for local development). TLS uses stdlib `crypto/tls` with `MinVersion: tls.VersionTLS13` (falling back to TLS 1.2 only if explicitly configured, never < 1.2).
- **Restart-only contract:** Changing `store.backend` or `store.redis.*` connection parameters requires restart (consistent with `store.path` in `DiffRestartRequired`).

## Consequences

- **Easier / Safer:** Zero new `go.mod` dependencies, pure Go `CGO_ENABLED=0`, nanosecond hot-path decision reads with zero network hops, resilient local fallback during broker outages (`aegis_store_fallback_active`), and clean multi-replica ban convergence.
- **Harder / Trade-offs:** Targets single-endpoint Redis/Valkey (including managed TLS proxies like AWS ElastiCache / Upstash / HAProxy-fronted Sentinel); Redis Cluster slot redirection (`MOVED`/`ASK`) is intentionally out of scope because Aegis stores all decisions under a single hash key (`<key_prefix>:decisions:v1`), which hashes to one slot and works cleanly even behind cluster proxies when using hash tags (`{aegis}:decisions:v1`).
