## What Changed

-

## Why

-

## Testing

- [ ] `make check` (`go test -race`, `golangci-lint`, `govulncheck`, `docs-drift`, `mod-tidy-check`, pure-Go `build`)
- [ ] New or updated tests covering the change (no `time.Sleep`)
- [ ] `go generate ./...` run (if config, CLI, OpenAPI, or metrics changed)
- [ ] `docs/THREAT_MODEL.md` updated (if a new failure mode was introduced)

## Dependencies / Failure Modes

- New third-party dependencies: None
- New failure modes: None
