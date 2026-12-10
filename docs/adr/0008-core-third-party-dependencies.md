# ADR-0008: Core third-party dependencies

- **Status:** Accepted
- **Related:** [ENGINEERING.md](../ENGINEERING.md)

## Context

Aegis prefers the Go standard library and records an ADR before adopting major third-party modules in `go.mod`. Every shipping dependency must compile with `CGO_ENABLED=0`.

## Decision

Adopt these pure-Go third-party modules, each isolated inside its corresponding `internal/*` adapter while `pkg/engine` and `pkg/ja4` stay stdlib-only:

| Module | Isolated package | Rationale | Trade-off |
| :--- | :--- | :--- | :--- |
| `gopkg.in/yaml.v3` | `internal/config` | Go YAML v3 parser with strict `KnownFields(true)` decoding | No stdlib YAML parser |
| `github.com/prometheus/client_golang` | `internal/telemetry` | Prometheus `/metrics` exposition, histograms, and registry | Adds ~2 MB of telemetry deps |
| `github.com/oschwald/maxminddb-golang` | `internal/identity` | Pure-Go MMDB reader for optional ASN and country lookups | Used only when MMDB paths are configured |
| `github.com/google/cel-go` | `internal/policy` | Non-Turing-complete, type-checked, linear-time policy expression language | Largest dependency (~6 to 8 MB binary size); isolated inside `internal/policy` |
| `go.etcd.io/bbolt` | `internal/store/bbolt` | Pure-Go ACID embedded KV store with no SQL migration layer | Key-value only (no ad-hoc SQL queries) |
| `modernc.org/sqlite` (added 2026-12-09) | `internal/events/sqlhistory/drivers` | Pure-Go SQLite for the `sqlite` event history backend (ADR-0014) | Large (a C-to-Go translation of SQLite); only registered, used when chosen |
| `github.com/jackc/pgx/v5` (added 2026-12-09) | `internal/events/sqlhistory/drivers` | The de facto Go Postgres driver, for the `postgres` event history backend (ADR-0014) | Used only when chosen |
| `github.com/ClickHouse/clickhouse-go/v2` (added 2026-12-10) | `internal/events/sqlhistory/drivers` | ClickHouse's official Go driver, for the `clickhouse` event history backend (ADR-0014) | About 7 MB; pulls ch-go, compression and OpenTelemetry trace packages. Build tag `aegis_no_clickhouse` leaves it out |
| `github.com/go-sql-driver/mysql` (added 2026-12-10) | `internal/events/sqlhistory/drivers` | The standard Go MySQL/MariaDB driver, for the `mysql` event history backend (ADR-0014) | Used only when chosen |
| `github.com/pressly/goose/v3` (added 2026-12-10) | `internal/events/sqlhistory` | The common Go migration tool: numbered SQL files per database, a version table, a lock so two instances never migrate at once | Library only (no drivers compiled in); pulls `mfridman/interpolate` and `go.uber.org/multierr` |
| `golang.org/x/net/publicsuffix` (added 2026-12-09) | `internal/domains` | The Go team's implementation of the Public Suffix List, the accepted way to find a hostname's registered domain (`www.example.co.uk` -> `example.co.uk`) for the Domains report | The list is compiled in, so it changes only when the module is updated |

## Consequences

- **Easier / safer:** Every module compiles with `CGO_ENABLED=0` and stays behind `pkg/engine` boundaries enforced by `depguard`.
- **Harder / trade-offs:** `cel-go` adds several megabytes to the `aegis` binary size, accepted as the cost of safe, linear-time policy expressions.
