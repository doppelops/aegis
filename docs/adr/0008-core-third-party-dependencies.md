# ADR-0008: Core third-party dependencies

- **Status:** Accepted
- **Related:** [ENGINEERING.md](../ENGINEERING.md)

## Context

Aegis prefers the Go standard library and records an ADR before adopting major third-party modules in `go.mod`. Every shipping dependency must compile with `CGO_ENABLED=0`.

## Decision

Adopt five pure-Go third-party modules, each isolated inside its corresponding `internal/*` adapter while `pkg/engine` and `pkg/ja4` stay stdlib-only:

| Module | Isolated package | Rationale | Trade-off |
| :--- | :--- | :--- | :--- |
| `gopkg.in/yaml.v3` | `internal/config` | Go YAML v3 parser with strict `KnownFields(true)` decoding | No stdlib YAML parser |
| `github.com/prometheus/client_golang` | `internal/telemetry` | Prometheus `/metrics` exposition, histograms, and registry | Adds ~2 MB of telemetry deps |
| `github.com/oschwald/maxminddb-golang` | `internal/identity` | Pure-Go MMDB reader for optional ASN and country lookups | Used only when MMDB paths are configured |
| `github.com/google/cel-go` | `internal/policy` | Non-Turing-complete, type-checked, linear-time policy expression language | Largest dependency (~6 to 8 MB binary size); isolated inside `internal/policy` |
| `go.etcd.io/bbolt` | `internal/store/bbolt` | Pure-Go ACID embedded KV store with no SQL migration layer | Key-value only (no ad-hoc SQL queries) |

## Consequences

- **Easier / safer:** Every module compiles with `CGO_ENABLED=0` and stays behind `pkg/engine` boundaries enforced by `depguard`.
- **Harder / trade-offs:** `cel-go` adds several megabytes to the `aegis` binary size, accepted as the cost of safe, linear-time policy expressions.
