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
COVER_MIN    := 80
GOLANGCI_LINT_VERSION := 2.15.0

# Packages that must build on any OS: everything downstream of the event
# source works on platform-neutral events (DESIGN.md §6). Add each new
# portable package here.
PORTABLE_PKGS := ./internal/event/... ./internal/source ./internal/source/sourcetest ./internal/source/eslogger ./internal/source/replay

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

.PHONY: test
test: ## Unit tests with the race detector and the coverage gate
	go test -race -covermode=atomic -coverprofile=coverage.out ./...
	@total=$$(go tool cover -func=coverage.out | awk '/^total:/ {sub("%","",$$3); print $$3}'); \
	if awk -v t="$$total" -v m="$(COVER_MIN)" 'BEGIN {exit !(t+0 >= m+0)}'; then \
		echo "✓ coverage $$total% (minimum $(COVER_MIN)%)"; \
	else \
		echo "✗ coverage $$total% is below the $(COVER_MIN)% minimum"; exit 1; \
	fi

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
