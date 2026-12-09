# ADR-0004: Parallel CI jobs and deterministic allocation gating

- **Status:** Accepted
- **Related:** [ENGINEERING.md](../ENGINEERING.md)

## Context

Running `golangci-lint`, `go test -race`, 24 `testing.F` fuzz targets, four cross-compiles, `govulncheck`, docs-drift checks, `lychee`, GoReleaser, and multi-arch container builds sequentially slows PR feedback. Wall-clock `ns/op` benchmark assertions also flake on shared GitHub Actions runners due to noisy-neighbor CPU variance.

## Decision

1. **Split CI into three parallel jobs:** `.github/workflows/ci.yml` runs `Lint, Boundaries & PR Size`, `Tests, Fuzz, Cross-Build, Security & Docs`, and `Packaging & Multi-Arch Container Check` in parallel, cancelling superseded PR runs via `concurrency`. PRs run fast single-arch builds (`linux/amd64`); pushes to `main` run the 24 fuzz targets (`-fuzztime=3s` each), four-target cross-builds, GoReleaser snapshots, and multi-arch container builds.
2. **Gate PRs on deterministic allocation counts, not `ns/op`:** Enforce hot-path allocation budgets via `testing.AllocsPerRun` tests inside `go test -race` (0 allocs/op on CIDR table lookup and policy evaluation, `<= 1` alloc/op on clean `engine.Evaluate`, bounded allocs on `HS256` token verify). Allocation counts do not vary with runner CPU load.
3. **Keep `Benchmark*` suites for local profiling:** Hot-path `Benchmark*` functions remain in `pkg/engine`, `internal/feeds`, `internal/policy`, `internal/challenge`, and `internal/behavior` for manual profiling with `go test -bench -benchmem`.

## Consequences

- **Easier / safer:** Fast, deterministic PR checks that catch hot-path allocation regressions (the main driver of Go GC pressure under flood) without CPU-jitter flakes.
- **Harder / trade-offs:** Pure CPU-bound regressions that allocate zero bytes are caught by code review and local benchmarks rather than a PR runner wall-clock gate.
