# Aegis — Engineering & DevOps Standards

> Related: [ARCHITECTURE.md](ARCHITECTURE.md), [adr/0004-ci-budget-and-benchmark-gating.md](adr/0004-ci-budget-and-benchmark-gating.md)

This document describes the engineering, testing, performance, CI/CD, and release standards for `github.com/doppelops/aegis`.

---

## 1. Architecture & Build Standards

* **Toolchain:** Pin Go `1.26+` in `go.mod` and CI (required for stdlib `testing/synctest`, `tls.ClientHelloInfo.Extensions`, and hybrid PQ `crypto/tls`).
* **Functional Core, Imperative Shell:**
  * Pure logic (`pkg/engine`, `pkg/ja4`, PoW math, CIDR matching) is written as deterministic `struct in → struct out` functions with zero I/O or global state.
  * Thin I/O adapters (`internal/ingress/*`, `internal/store/*`, `cmd/aegis`) handle HTTP, disk, and network boundaries.
* **Outside-In Acceptance Testing:**
  * Start feature changes with a black-box acceptance or integration test at the real HTTP boundary (`httptest` + real `StateStore`, `bbolt` in `t.TempDir()`, zero mock frameworks).
  * Never weaken an assertion, insert `t.Skip`, add an unexplained `//nolint`, or raise linter limits to make broken code pass.
* **Pure Go Shipping Binaries (`CGO_ENABLED=0`):** Release binaries, `pkg/ja4`, `cel-go`, `bbolt`, and the Redis/Valkey `StateStore` compile with `CGO_ENABLED=0` and zero CGo dependencies in `go.mod`. (`go test -race` uses CGo internally on Linux for the race detector during test runs.)
* **Minimal Dependencies & ADR Gate:** Prefer the Go standard library (`net/http`, `net/netip`, `crypto/hmac`, `crypto/sha256`, `crypto/tls`, `log/slog`, `sync/atomic`). Major architectural dependencies require an ADR under `docs/adr/`.
* **Explicit Context & Deterministic Time:** Every background goroutine respects `context.Context`. Never use `time.Sleep` in tests:
  * **Unit & concurrency tests (no real sockets):** Inject `engine.Clock` and use stdlib `testing/synctest` for instant, flake-free timer/concurrency testing.
  * **HTTP/socket acceptance tests:** Use `httptest` with injected `engine.Clock` (`testing/synctest` does not support real network sockets).

---

## 2. Automated Quality Gates (CI on Every PR)

GitHub Actions runs **parallel jobs** on every pull request targeting `main` (see [ADR-0004](adr/0004-ci-budget-and-benchmark-gating.md)):

1. **Lint, Complexity & Architecture Boundaries (`golangci-lint`):**
   * Core linters: `errcheck`, `govet`, `staticcheck`, `gosec`, `bodyclose`, `nilerr`, `revive`, `exhaustive`, `unused`, `unparam`, `ineffassign`, `nolintlint` (requires specific linter name + justification on any `//nolint`).
   * **Complexity caps:** `cyclop` (≤ 15), `gocognit` (≤ 15), `funlen` (≤ 80 lines).
   * **`depguard` package boundaries (matching [ARCHITECTURE.md](ARCHITECTURE.md)):**
     * `pkg/engine` and `pkg/ja4` may import Go stdlib only.
     * `internal/*` adapters may import `pkg/engine`, `internal/telemetry`, `internal/config`, and their own parent package (`internal/feeds/*` → `internal/feeds`, `internal/exporters/*` → `internal/exporters`, `internal/store/*` → `internal/store`, `internal/ingress/*` → `internal/ingress`). `internal/ingress/listener` may also import `pkg/ja4`. Peer-adapter cross-imports fail CI.
2. **PR Size / LOC Gate:**
   * CI reports net added non-test `*.go` code lines (excluding blank/comment-only lines, `*_test.go`, `// Code generated` files, embedded challenge assets, YAML examples, and markdown docs), warns above **400 LOC**, and fails above **600 LOC** unless labeled `large-pr-ok` by a maintainer.
3. **Race-Enabled Tests:**
   * `go test -race -count=1 ./...` across all packages, including black-box `tests/acceptance/`, plus the Web Console BFF (`ui/server`) and frontend build (`ui/`).
4. **Fuzz Smoke Suite (`testing.F`):**
   * Fuzz targets cover untrusted edge parsers (`pkg/ja4` delegates wire parsing to Go stdlib `crypto/tls` per [ADR-0007](adr/0007-ja4-via-stdlib-clienthelloinfo.md)):
     * `internal/identity` (`X-Forwarded-For`, single-IP headers & path canonicalization)
     * `internal/ingress/listener` (PROXY protocol v2 parser)
     * `internal/challenge` (PoW verification, `HS256` pass-cookie parser & custom challenge template validation)
     * `internal/feeds` (text/JSON feed parsers & RFC 9421 Web Bot Auth signatures)
     * `internal/store/redis` (RESP2 wire parser)
     * `internal/config` (`config.Decode` strict YAML parser exposed via `/api/v1/config/validate`)
     * `internal/policy` (`policy.New` CEL compiler exposed via `/api/v1/config/validate`)
   * Time-boxed fuzz smoke pass runs in PR CI (`-fuzztime=3s` per target).
5. **Hot-Path Benchmarks (`go test -bench -benchmem`):**
   * **Hard PR gates (deterministic `allocs/op`):**
     * CIDR radix-tree lookup: `0 allocs/op`
     * Clean-path `engine.Evaluate` & bound `HS256` token verification: regression-checked `allocs/op` budgets.
   * **Advisory `ns/op` targets** (per [ADR-0004](adr/0004-ci-budget-and-benchmark-gating.md)):
     * CIDR radix-tree lookup: `< 200 ns/op`
     * Valid `HS256` bound pass-token verification: `< 2 µs/op`
     * Full `engine.Evaluate` clean-path scoring: `< 5 µs/op`
6. **Docs-as-Code Drift & Link Checks:**
   * `go generate ./... && git diff --exit-code docs/` ensures generated config (`docs/reference/config.md`, `config.schema.json`), CLI (`docs/reference/cli.md`), metrics (`docs/reference/metrics.md`), and OpenAPI (`docs/reference/openapi.yaml`) stay in sync with Go source.
   * Example YAML validation test (`TestExampleConfigsValid`) runs on every PR.
   * `lychee --offline` checks internal markdown links.
7. **Security & Cross-Build Hygiene:**
   * `govulncheck ./...` (fail on reachable vulnerabilities).
   * `go mod tidy` diff check.
   * Pure-Go cross-platform compile check (`CGO_ENABLED=0` for `linux/amd64`, `linux/arm64`, `darwin/arm64`, `freebsd/amd64`).

---

## 3. Release & Packaging Pipeline (GoReleaser)

Triggered on semantic version tags (`vX.Y.Z`) cut from a green `main` commit:

* **Container Images:** Multi-arch (`linux/amd64`, `linux/arm64`) `distroless/static-debian12:nonroot` images published to `ghcr.io/doppelops/aegis` and `ghcr.io/doppelops/aegis-ui`.
* **Static Binaries (`CGO_ENABLED=0`):** `linux/amd64`, `linux/arm64`, `darwin/arm64`, `freebsd/amd64` tarballs with SHA-256 checksums and a hardened systemd unit ([deploy/systemd/aegis.service](../deploy/systemd/aegis.service)).
* **Supply Chain Integrity:** Releases and container images are signed with **Cosign** (keyless OIDC) with attached **SBOM**s (Syft) and GitHub SLSA provenance attestations.

---

## 4. Compatibility & Commit Hygiene

* **Additive-Only Operator Contracts:** Config schema (`version: 1`), Prometheus metric names/labels, pass-token wire format (`alg`/`kid`/`jti`) & `keys.json`, `bbolt`/Redis decision record layout, canonical CEL variables, and `/api/v1/*` Control API contracts evolve additively across minor releases.
* **Public Go APIs (`pkg/engine`, `pkg/ja4`):** Experimental during `v0.x` (changes noted in release notes), SemVer-stable from `v1.0.0`.
* **Conventional Commits:** Use `feat:`, `fix:`, `perf:`, `docs:`, `refactor:`, `test:`, `ci:` prefixes so GoReleaser generates clean changelogs on release tags.

---

## 5. Architecture Decision Records (`docs/adr/`)

Non-trivial architectural trade-offs (storage backend design, JA4 fingerprinting, exporter safety, crypto/admin auth, or major dependencies) are recorded under `docs/adr/NNNN-short-title.md` with **Context**, **Decision**, and **Consequences**.
