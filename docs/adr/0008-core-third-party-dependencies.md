# ADR-0008: Core Third-Party Dependencies

- **Status:** Accepted
- **Related:** [ENGINEERING.md](../ENGINEERING.md)

## Context

Aegis prefers the Go standard library and records an ADR before adopting major architectural third-party modules in `go.mod`. All shipping dependencies must compile with `CGO_ENABLED=0`.

## Decision

Approve five pure-Go third-party dependencies, each strictly isolated inside its corresponding `internal/*` adapter (`pkg/engine` and `pkg/ja4` remain 100% stdlib-only):

| Module | Isolated Package | Rationale | Trade-off |
| :--- | :--- | :--- | :--- |
| `gopkg.in/yaml.v3` | `internal/config` | Standard Go YAML v3 parser supporting strict `KnownFields(true)` decoding | Minor dependency; no stdlib YAML parser |
| `github.com/prometheus/client_golang` | `internal/telemetry` | Canonical Prometheus `/metrics` exposition, histograms, and registry | Adds standard telemetry deps (~2 MB) |
| `github.com/oschwald/maxminddb-golang` | `internal/identity` | Pure-Go, zero-CGo, allocation-light MMDB reader for optional ASN/Country lookups | Only active when MMDB paths are configured |
| `github.com/google/cel-go` | `internal/policy` | Non-Turing-complete, type-checked, linear-time policy expression language | Adds ~6–8 MB to binary size (largest dep); isolated strictly inside `internal/policy` |
| `go.etcd.io/bbolt` | `internal/store/bbolt` | Battle-tested pure-Go ACID embedded KV store; tiny footprint and zero SQL migration overhead vs. SQLite | Key-value only (SQL audit store remains an optional future adapter) |

## Consequences

- **Easier / Safer:** Every core module is pure Go (`CGO_ENABLED=0`), widely audited, and isolated behind `pkg/engine` boundaries enforced by `depguard`.
- **Harder / Trade-offs:** `cel-go` increases the `aegis` binary size by several megabytes (expected and accepted as the cost of safe, linear-time policy expressions).
