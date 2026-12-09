# Contributing to Aegis

Thanks for your interest in contributing to Aegis!

## Prerequisites

- **Go 1.26+** (`CGO_ENABLED=0` for shipping binaries; `-race` tests use CGo locally)
- **golangci-lint** (`v2.15+`) and **govulncheck**
- **Node.js 22+** (only if working on the optional Mantine Web Console under `ui/`)

## Development Workflow

1. **Keep PRs small and vertical:** Target ≤ 400 net added non-test Go lines per PR (CI hard-fails above 600).
2. **Start with a failing test:** Write a black-box acceptance or unit test (`httptest` + real `StateStore`, zero mock frameworks, never use `time.Sleep`) before implementing the change.
3. **Respect package boundaries:** `pkg/engine` and `pkg/ja4` depend only on the Go standard library; peer `internal/*` adapters communicate via `pkg/engine` contracts (enforced by `depguard` in CI).
4. **Zero-drift generated docs:** Run `go generate ./...` whenever config structs, CLI flags, OpenAPI schemas, or Prometheus metrics change.
5. **Security & fuzzing:** Add a `testing.F` fuzz target for any parser touching network bytes, headers, tokens, or external feeds, and document new failure modes in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Running Checks Locally

```bash
# Full pre-PR verification (race tests, golangci-lint, govulncheck, docs drift, pure-Go build)
make check

# Web Console BFF tests & frontend build (when touching ui/)
(cd ui/server && go test -race -count=1 ./...)
npm --prefix ui run build
```

## Commit Style

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `perf:`, `refactor:`, `test:`, `docs:`, or `ci:`.

For detailed architectural rules and testing standards, see [docs/ENGINEERING.md](docs/ENGINEERING.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
