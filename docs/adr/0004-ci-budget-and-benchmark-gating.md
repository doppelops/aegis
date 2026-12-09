# ADR-0004: Parallel PR CI Budget & Deterministic `allocs/op` Benchmark Gating

- **Status:** Accepted
- **Related:** [ENGINEERING.md](../ENGINEERING.md)

## Context

Running `golangci-lint`, `go test -race`, four `testing.F` fuzz targets (`5s` each), four cross-compiles, `govulncheck`, docs-drift checks, `lychee`, and hot-path benchmarks sequentially exceeds the ~2-minute PR feedback target. Furthermore, wall-clock `ns/op` benchmark assertions on shared GitHub Actions runners suffer from CPU noisy-neighbor variance and cause flaky PR failures.

## Decision

1. **Parallelize PR CI jobs:** Split PR CI into concurrent jobs (`lint-and-size`, `test-build-security`, and `packaging`) and run PR fuzz smoke at `-fuzztime=3s` per target with `concurrency` cancellation on superseded PR pushes so wall-clock PR feedback stays fast.
2. **Gate PRs on deterministic `allocs/op`, not `ns/op`:** Enforce allocation budgets in PR CI (e.g., `0 allocs/op` for CIDR radix-tree lookup; bounded `allocs/op` for clean-path `engine.Evaluate` and `HS256` token verify), which are invariant across shared runner CPU jitter.
3. **Track `ns/op` as advisory / nightly regression checks:** Keep latency targets (`< 200 ns/op` CIDR lookup, `< 2 µs/op` `HS256` token verify, `< 5 µs/op` clean `Evaluate`) as documented targets checked via `benchstat` on scheduled/nightly runs rather than hard PR failure gates.

## Consequences

- **Easier / Safer:** Fast, flake-free PR CI while still mechanically blocking hot-path allocation regressions (the #1 cause of Go GC pressure under DDoS).
- **Harder / Trade-offs:** Pure CPU-bound regressions that allocate zero bytes are caught by nightly `benchstat` + human review rather than blocking PR merge immediately.
