GOPATH_BIN := $(shell go env GOPATH)/bin
export PATH := $(GOPATH_BIN):$(PATH)

.PHONY: check test test-db lint vuln docs-drift mod-tidy-check build cross-build wasm-build wasm-check loc clean

check: test lint vuln docs-drift mod-tidy-check wasm-check build

test:
	go test -race -count=1 ./...

lint:
	golangci-lint run ./...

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
