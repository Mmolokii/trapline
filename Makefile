# Trapline build and check targets. CI runs these same targets
# (.github/workflows/ci.yml); `make ci` runs CI's steps locally, in order.
#
# Every recipe runs with bash -euo pipefail, so a failing command in a pipe
# fails the target. Never hide an exit code (AGENTS.md, never-do list).

SHELL       := bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

BIN          := bin/trapline
PKG          := github.com/Mmolokii/trapline
GOLANGCI_LINT_VERSION := 2.15.0

# Packages that must build on any OS: everything downstream of the event
# source works on platform-neutral events (DESIGN.md §6). Add each new
# portable package here.
PORTABLE_PKGS := ./internal/agent ./internal/audit ./internal/bait ./internal/config ./internal/daemon ./internal/detect ./internal/event/... ./internal/ipc ./internal/learning ./internal/logfile ./internal/notify ./internal/policy ./internal/respond ./internal/source ./internal/source/eslogger ./internal/source/replay ./internal/source/sourcetest

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X $(PKG)/internal/version.Version=$(VERSION) \
	-X $(PKG)/internal/version.Commit=$(COMMIT) \
	-X $(PKG)/internal/version.Date=$(DATE)

.PHONY: help
help: ## List targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-z-]+:.*## / {printf "  %-14s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: build
build: ## Build bin/trapline for this machine
	go build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/trapline
	./scripts/harden.sh $(BIN)

.PHONY: test
test: ## Unit tests with the race detector and per-package coverage tiers (coverage-tiers.json)
	go test -race -covermode=atomic -coverprofile=coverage.out ./...
	go run ./tools/covercheck -profile coverage.out -config coverage-tiers.json

.PHONY: e2e
e2e: e2e-respond e2e-tamper e2e-daemon ## Live tests against the real eslogger and process control (asks for sudo; needs Full Disk Access on a real Mac)
	go test -c -tags e2e -o bin/eslogger-e2e.test ./internal/source/eslogger
	sudo ./bin/eslogger-e2e.test -test.run '^TestE2E' -test.count=1 -test.v

.PHONY: e2e-respond
e2e-respond: ## Live test of freeze, resume and kill (asks for sudo; acts only on a process it starts)
	go test -c -tags e2e -o bin/respond-e2e.test ./internal/platform/darwin
	sudo ./bin/respond-e2e.test -test.run '^TestE2E(Freeze|Kill)' -test.count=1 -test.v

.PHONY: e2e-daemon
e2e-daemon: ## Live test of the whole daemon (asks for sudo; needs Full Disk Access on a real Mac)
	go test -c -tags e2e -o bin/daemon-e2e.test ./internal/cli
	sudo ./bin/daemon-e2e.test -test.run '^TestE2EDaemon' -test.count=1 -test.v

.PHONY: e2e-tamper
e2e-tamper: ## Live test of waking a frozen process (asks for sudo; needs Full Disk Access on a real Mac)
	go test -c -tags e2e -o bin/tamper-e2e.test ./internal/platform/darwin
	sudo ./bin/tamper-e2e.test -test.run '^TestE2ETamper' -test.count=1 -test.v

.PHONY: lint
lint: ## golangci-lint (formatting, vet, staticcheck, gosec, ...)
	@v=$$(golangci-lint version --short 2>/dev/null); \
	if [[ "$${v#v}" != "$(GOLANGCI_LINT_VERSION)" ]]; then \
		echo "✗ golangci-lint $$v found; this repo pins $(GOLANGCI_LINT_VERSION)"; exit 1; \
	fi
	golangci-lint run ./...

.PHONY: fmt
fmt: ## Format code (gofumpt + goimports via golangci-lint)
	golangci-lint fmt ./...

.PHONY: portable
portable: ## Platform-neutral packages type-check for Linux and Windows (tests included)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet $(PORTABLE_PKGS)
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet $(PORTABLE_PKGS)

.PHONY: mod-check
mod-check: ## go.mod and go.sum are tidy and verified
	go mod tidy -diff
	go mod verify

.PHONY: vuln
vuln: ## Known vulnerabilities in reachable code (govulncheck)
	go tool govulncheck ./...

.PHONY: workflows
workflows: ## Lint GitHub Actions workflows (actionlint)
	go tool actionlint

.PHONY: zizmor
zizmor: ## Audit workflows for security problems (needs zizmor installed)
	zizmor --offline .github/

.PHONY: release-check
release-check: ## Validate .goreleaser.yaml and build a snapshot release
	goreleaser check
	goreleaser build --snapshot --clean

.PHONY: ci
ci: ## Run every CI step locally, in CI's order
	scripts/ci-local.sh

.PHONY: clean
clean: ## Remove build output
	go clean
	rm -f coverage.out
	rm -rf ./bin ./dist
