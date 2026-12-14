GOPATH_BIN := $(shell go env GOPATH)/bin
export PATH := $(GOPATH_BIN):$(PATH)

.PHONY: check test test-db test-e2e lint parity-check vuln docs-drift mod-tidy-check build cross-build wasm-build wasm-check loc clean

check: test lint vuln docs-drift mod-tidy-check wasm-check build

test:
	go test -race -count=1 ./...

lint:
	golangci-lint run ./...

# Live end-to-end: the real aegis and aegis-ui plus a local origin, driven by headless Chromium
# (tests/e2e). Offline; builds what it needs. Set E2E_INSTALL_BROWSER=1 to fetch Playwright's
# Chromium (CI does), or E2E_BROWSER_CHANNEL=chrome to use an installed Google Chrome instead.
test-e2e:
	CGO_ENABLED=0 go build -o bin/aegis ./cmd/aegis
	CGO_ENABLED=0 go build -o bin/aegis-e2e-panels ./tests/e2e/panelplugin
	CGO_ENABLED=0 go build -C ui/server -o ../../bin/aegis-ui .
	test -d ui/node_modules || npm --prefix ui ci --ignore-scripts --no-audit --no-fund
	npm --prefix ui run build
	test -d tests/e2e/node_modules || npm --prefix tests/e2e ci --no-audit --no-fund
	$(if $(E2E_INSTALL_BROWSER),cd tests/e2e && npx playwright install --with-deps chromium)
	npm --prefix tests/e2e test

# Every engine preset, config section and Control API route needs a Console control (or a reason in
# tests/parity/allowlist.json); the Console must not write profiles.default.
parity-check:
	go run ./tests/parity

vuln:
	govulncheck ./...

docs-drift:
	go generate ./...
	git diff --exit-code docs/
	@test -z "$$(git status --porcelain docs/)" || (echo "Untracked or modified files in docs/:" >&2; git status --short docs/ >&2; exit 1)

mod-tidy-check:
	go mod tidy -diff

build:
	CGO_ENABLED=0 go build -o bin/aegis ./cmd/aegis
	CGO_ENABLED=0 go build -o bin/aegisctl ./cmd/aegisctl

cross-build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /dev/null ./cmd/aegis ./cmd/aegisctl
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /dev/null ./cmd/aegis ./cmd/aegisctl
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o /dev/null ./cmd/aegis ./cmd/aegisctl
	CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -o /dev/null ./cmd/aegis ./cmd/aegisctl

loc:
	@total=0; \
	for f in $$(find . -name '*.go' ! -name '*_test.go' -not -path './.git/*' | sort); do \
		awk 'NR <= 5 && /^\/\/ Code generated/ { found = 1 } END { exit !found }' "$$f" && continue; \
		n=$$(wc -l < "$$f"); \
		printf "%5d %s\n" "$$n" "$$f"; \
		total=$$((total + n)); \
	done; \
	printf "%5d total non-test Go LOC\n" "$$total"

clean:
	rm -rf bin/

wasm-build:
	./scripts/build-wasm.sh

wasm-check:
	sha256sum -c internal/challenge/assets/pow-argon2id.wasm.sha256

# Event history against real databases (ADR-0014), in throwaway containers; not part of make check.
test-db:
	./scripts/test-db.sh
