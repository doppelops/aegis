# Aegis Engineering and DevOps Standards

> Related: [ARCHITECTURE.md](ARCHITECTURE.md), [adr/0004-ci-budget-and-benchmark-gating.md](adr/0004-ci-budget-and-benchmark-gating.md)

This document describes the engineering, testing, CI, and release standards for `github.com/doppelops/aegis`.

---

## 1. Architecture and build standards

- **Toolchain:** Go `1.26+` in `go.mod` and CI (used for stdlib `testing/synctest`, `tls.ClientHelloInfo.Extensions`, and hybrid post-quantum `crypto/tls`).
- **Functional core, imperative shell:**
  - Pure logic (`pkg/engine`, `pkg/ja4`, PoW verification, CIDR matching) is written as deterministic functions with no I/O or global state.
  - I/O adapters (`internal/ingress/*`, `internal/store/*`, `cmd/aegis`) handle HTTP, disk, and network boundaries.
- **Outside-in acceptance testing:**
  - Start feature changes with a black-box acceptance or integration test at the real HTTP boundary using `httptest` and a real `StateStore` (`bbolt` in `t.TempDir()`, no mock frameworks).
  - Do not weaken assertions, add `t.Skip`, add unexplained `//nolint` directives, or raise linter limits to pass broken code.
- **Pure-Go release binaries (`CGO_ENABLED=0`):** Release binaries, `pkg/ja4`, `cel-go`, `bbolt`, and the Redis/Valkey `StateStore` compile with `CGO_ENABLED=0` and zero CGo dependencies in `go.mod`. (`go test -race` uses CGo internally on Linux for the race detector during tests.)
- **Minimal dependencies and ADR gate:** Prefer the Go standard library (`net/http`, `net/netip`, `crypto/hmac`, `crypto/sha256`, `crypto/tls`, `log/slog`, `sync/atomic`). Major architectural dependencies require an ADR under `docs/adr/`.
- **Explicit context and deterministic time:** Every background goroutine respects `context.Context`. Do not use `time.Sleep` in tests:
  - Unit and concurrency tests without real sockets inject `engine.Clock` and use stdlib `testing/synctest`.
  - HTTP and socket acceptance tests use `httptest` with injected `engine.Clock` (`testing/synctest` does not support real network sockets).

---

## 2. Automated CI quality gates

GitHub Actions (`.github/workflows/ci.yml`) runs three parallel jobs on every pull request and push to `main` ([ADR-0004](adr/0004-ci-budget-and-benchmark-gating.md)):

1. **Lint, complexity, and package boundaries (`golangci-lint v2.15.0`):**
   - Core linters: `errcheck`, `govet`, `staticcheck`, `gosec`, `bodyclose`, `nilerr`, `revive`, `exhaustive`, `unused`, `unparam`, `ineffassign`, and `nolintlint` (requires a specific linter name on every `//nolint`).
   - Complexity caps in `.golangci.yml`: `cyclop` (`<= 15`), `gocognit` (`< 15`), and `funlen` (`<= 80` lines / `<= 50` statements).
   - `depguard` rules (matching [ARCHITECTURE.md](ARCHITECTURE.md)): `pkg/engine` and `pkg/ja4` import Go stdlib only; `internal/*` adapters import `pkg/engine`, `internal/telemetry`, `internal/config`, and their own parent package (`internal/ingress/listener` may also import `pkg/ja4`). Cross-imports between peer adapters fail CI.
2. **PR size gate (`.github/scripts/check-pr-loc.sh`):**
   - Reports net added non-test `*.go` lines (excluding blank/comment lines, `*_test.go`, generated files, embedded challenge assets, YAML examples, and markdown docs), warns above 400 lines, and fails above 600 lines unless a maintainer applies `large-pr-ok`.
3. **Race tests and allocation assertions:**
   - `go test -race -count=1 ./...` runs all unit tests, `tests/acceptance/`, example YAML validation (`TestExampleConfigsValid`), and deterministic `testing.AllocsPerRun` budgets (0 allocs/op on CIDR lookup and policy evaluation, `<= 1` alloc/op on clean `engine.Evaluate`, and bounded allocs on `HS256` token verification).
   - Web Console BFF tests (`ui/server`) and frontend builds (`npm --prefix ui run build`) run locally via [CONTRIBUTING.md](../CONTRIBUTING.md) and in `.github/workflows/release.yml`.
4. **Fuzz smoke suite (`testing.F`):**
   - 24 `Fuzz*` targets cover untrusted parsers across `pkg/engine`, `internal/identity`, `internal/ingress/listener`, `internal/ingress/forwardauth`, `internal/challenge`, `internal/config`, `internal/feeds`, `internal/exporters`, `internal/policy`, and `internal/store` (`pkg/ja4` delegates wire parsing to Go stdlib `crypto/tls` per [ADR-0007](adr/0007-ja4-via-stdlib-clienthelloinfo.md)).
   - CI runs `-fuzztime=3s` per target on pushes to `main`.
5. **Docs drift and link checks:**
   - `make docs-drift` runs `go generate ./...` and fails if `docs/` differs, keeping [config.md](reference/config.md), [config.schema.json](reference/config.schema.json), [cli.md](reference/cli.md), [metrics.md](reference/metrics.md), and [openapi.yaml](reference/openapi.yaml) in sync with code.
   - `make parity-check` (`go run ./tests/parity`, also run by `go test ./...`) compares the engine's policy presets, feed presets, trap presets, top-level config sections and Control API routes with the Console source (`ui/src`) and fails when one has no Console control. Something deliberately YAML-only or CLI-only gets a one-line reason in `tests/parity/allowlist.json`. It also flags Console code that writes `profiles.default`, because a site can use any profile.
   - `make test-e2e` (`tests/e2e`, Playwright with its own `package.json`) starts the real `aegis` and `aegis-ui` plus a local origin on free localhost ports, using a non-default profile (`mysite`), and drives the Console in headless Chromium: Datacenter action, solving a real proof of work, a deny rule, MCP calls, Watch only vs Enforce, and an errors-free pass over every page. It checks the whole loop (Console click, API save, real proxy decision, Console numbers), not just that the page builds. It needs no internet. In CI it runs as the `e2e` job.
   - `lychee --offline` checks internal markdown links across `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, and `docs/`.
6. **Security, packaging, and cross-build checks:**
   - `govulncheck ./...` fails on reachable vulnerabilities.
   - `make mod-tidy-check` verifies `go.mod` and `go.sum`.
   - PRs build `linux/amd64` (`make build`) and validate `.goreleaser.yaml`; `main` pushes cross-compile `linux/amd64`, `linux/arm64`, `darwin/arm64`, and `freebsd/amd64` with `CGO_ENABLED=0` and build the multi-arch container image.

---

## 3. Release and packaging pipeline

`.github/workflows/release.yml` triggers on version tags (`vX.Y.Z`):

- **Container images:** Multi-arch (`linux/amd64`, `linux/arm64`) `distroless/static-debian12:nonroot` images published to `ghcr.io/doppelops/aegis` and `ghcr.io/doppelops/aegis-ui`.
- **Static binaries (`CGO_ENABLED=0`):** `linux/amd64`, `linux/arm64`, `darwin/arm64`, and `freebsd/amd64` tarballs containing `aegis`, `aegisctl`, `LICENSE`, `README.md`, `deploy/systemd/aegis.service`, and `examples/*.yaml`, alongside `checksums.txt`.
- **Supply-chain artifacts:** Keyless OIDC Cosign signatures for `checksums.txt` and container images, Syft SPDX SBOMs per archive, and GitHub SLSA provenance attestations.

---

## 4. Compatibility and commit hygiene

- **Additive operator contracts:** `aegis.yaml` (`version: 1`), Prometheus metric names and labels, pass-token wire format (`alg`/`kid`/`jti`) and `keys.json`, `bbolt`/Redis decision record layout, canonical CEL variables, and `/api/v1/*` evolve additively across minor releases.
- **Public Go packages (`pkg/engine`, `pkg/ja4`):** Experimental during `v0.x` (changes noted in release notes); SemVer-stable from `v1.0.0`.
- **Conventional Commits:** Use `feat:`, `fix:`, `perf:`, `docs:`, `refactor:`, `test:`, or `ci:` prefixes.

---

## 5. Architecture Decision Records (`docs/adr/`)

Non-trivial architectural trade-offs (storage backend design, JA4 fingerprinting, exporter safety, crypto/admin auth, or third-party dependencies) are recorded in `docs/adr/NNNN-short-title.md` with Context, Decision, and Consequences sections.
