# Contributing to Aegis

## Prerequisites

- Go 1.26+ (`CGO_ENABLED=0` for shipping binaries; `-race` tests use CGo locally)
- `golangci-lint` (`v2.15+`) and `govulncheck`
- Node.js 22+ (only if modifying the Web Console under `ui/`)

## Development workflow

1. **Keep PRs small:** Aim for 400 or fewer net added non-test Go lines per PR. CI fails above 600 lines unless a maintainer applies the `large-pr-ok` label.
2. **Write a failing test first:** Start changes with a black-box acceptance or unit test using `httptest` and a real `StateStore`, without mock frameworks or `time.Sleep`.
3. **Keep package boundaries intact:** `pkg/engine` and `pkg/ja4` import Go stdlib only. Peer `internal/*` adapters communicate through `pkg/engine` contracts, enforced by `depguard` in CI.
4. **Regenerate docs when schemas change:** Run `go generate ./...` after editing config structs, CLI flags, OpenAPI schemas, or Prometheus metrics.
5. **Fuzz untrusted parsers:** Add a `testing.F` target for any parser touching network bytes, headers, tokens, or external feeds, and add new failure modes to [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Running checks locally

```bash
# Full pre-PR verification (race tests, golangci-lint, govulncheck, docs drift, pure-Go build)
make check

# Web Console BFF tests and frontend build (when changing ui/)
(cd ui/server && go test -race -count=1 ./...)
npm --prefix ui run build
```

## Commit style

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `perf:`, `refactor:`, `test:`, `docs:`, or `ci:`.

See [docs/ENGINEERING.md](docs/ENGINEERING.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for architecture rules and testing standards.
