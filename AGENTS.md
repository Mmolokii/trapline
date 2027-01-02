# AGENTS.md

Instructions for AI coding agents (and humans) working in this repository. Read this before changing anything. The repo is public, and every commit, PR and issue is visible to reviewers.

Trapline is a macOS deception tool: it plants decoy credential files and freezes any process that touches them, using Endpoint Security events from `eslogger`. Start with [DESIGN.md](DESIGN.md), the [threat model](docs/threat-model.md) and the plan in [docs/BUILD_PROMPT.md](docs/BUILD_PROMPT.md). Current state: [PROGRESS.md](PROGRESS.md).

## Setup (exact commands)

Requires macOS 15+, Go 1.27 (pinned in `go.mod`), golangci-lint 2.15.0 and GoReleaser 2.

```bash
brew install go golangci-lint goreleaser zizmor
```

```bash
make ci
```

`make ci` must end with `✓ ci-local passed every CI step` before you open a PR.

## Commands

| Task | Command |
|---|---|
| Build `bin/trapline`, signed for the hardened runtime (a plain `go build` isn't, and the daemon doesn't take it for Trapline) | `make build` |
| Tests with race detector and per-package coverage tiers | `make test` |
| Lint and format check (golangci-lint, pinned version) | `make lint` |
| Fix formatting | `make fmt` |
| `go.mod` tidy and verified | `make mod-check` |
| Known vulnerabilities (govulncheck, pinned as a Go tool) | `make vuln` |
| Lint workflows (actionlint, pinned as a Go tool) | `make workflows` |
| Workflow security audit | `make zizmor` |
| Platform-neutral packages type-check on Linux and Windows | `make portable` |
| Live tests against the real eslogger and process control (asks for sudo) | `make e2e` |
| Only the live test of the whole daemon (sudo, Full Disk Access) | `make e2e-daemon` |
| Only the live freeze, resume and kill test (sudo, no Full Disk Access) | `make e2e-respond` |
| Only the live test of waking a frozen process (sudo and Full Disk Access) | `make e2e-tamper` |
| Validate GoReleaser config and build a snapshot | `make release-check` |
| **The whole CI gate, locally** | `make ci` |
| Open a PR, if `make ci` passed for this exact commit | `scripts/open-pr.sh <branch> --title … --body-file …` |

`make ci` runs the exact `run:` lines of `.github/workflows/ci.yml`, in order (`scripts/ci-local.sh`). The only CI checks that can't run locally are CodeQL and dependency review, which need GitHub.

Test files: `*_test.go` (unit, no OS side effects, run everywhere), `*_darwin_test.go` / `*_unix_test.go` (need macOS or another Unix), and live tests behind the `e2e` build tag that run the real eslogger as root (`make e2e`: asks for `sudo`, and on a real Mac needs Full Disk Access for your terminal app). CI runs the e2e tests on GitHub's macOS runners in `e2e.yml`, not `ci.yml`, so `make ci` never asks for a password. Those runners have SIP disabled, so Full Disk Access behaviour is only ever tested on a real Mac.

## Where things live

| Path | What |
|---|---|
| `cmd/trapline` | `main`; wires the CLI. Daemon and agent are subcommands ([ADR 0001](docs/adr/0001-go-single-binary.md)) |
| `internal/cli` | Cobra commands. Thin: parse, call a package, format |
| `internal/version` | Build metadata set by `-ldflags` |
| `internal/…` | The rest of the program (event, source, detect, policy, respond, bait, audit, ipc, notify, config, daemon, agent, install, doctor, learning, logfile, measure, platform/darwin): see [BUILD_PROMPT §4](docs/BUILD_PROMPT.md#4-project-structure) |
| `testdata/eslogger/<macos>/` | Recorded, scrubbed eslogger output per macOS version (M1) |
| `testdata/scenarios/<macos>/` | Recorded, scrubbed detection scenarios against real baits: the edge-case matrix (#24) |
| `scripts/` | Pipeline scripts. `e2e-install.sh` installs and uninstalls for real, only on GitHub's runners |
| `tools/` | Development tools with their own tests (`covercheck`) |
| `docs/adr/` | Decisions |

## Enforced by tooling

| Rule | Enforced by |
|---|---|
| gofumpt + goimports formatting; vet, staticcheck, gosec, revive, errorlint and more | `make lint` (`.golangci.yml`) |
| Per-package coverage minimums: 90% for `detect`, `policy`, `respond`, `bait`, `config`, `ipc`, `daemon`, `install`, `doctor`, `notify`; 80% elsewhere; a package without tests fails unless exempted with a reason | `make test` (`tools/covercheck`, `coverage-tiers.json`) |
| `event`, `source` (and future detection and policy packages) have no OS-specific code | `make portable` (`PORTABLE_PKGS` in the Makefile) |
| `go.mod`/`go.sum` tidy and verified | `make mod-check` |
| No known vulnerable code paths | `make vuln`, `security.yml` |
| Actions pinned to SHAs; no template injection; least-privilege tokens | `zizmor` (`security.yml`), `actionlint` |
| CI and local run the same steps | `scripts/ci-local.sh` parses `ci.yml` |
| `make ci` passed for the commit a PR is opened with | `scripts/open-pr.sh`; Claude Code can't run `gh pr create` directly (`.claude/settings.json`) |
| Conventional PR titles; PRs close an issue | `pr-hygiene.yml` |
| No direct pushes to `main`; required checks; squash only | Repository ruleset ([docs/branch-protection.md](docs/branch-protection.md)) |

## Never do

These can't all be enforced by tooling. Breaking one is a bug, even if CI is green.

**Safety of the user's machine**
1. **Never write a bait over an existing file**, into a path a real tool reads automatically, or inside an installed app's data directory ([ADR 0007](docs/adr/0007-bait-safety-rules.md)).
2. **Never point a LaunchDaemon at a user-writable binary.** The daemon runs from a root-owned copy ([ADR 0004](docs/adr/0004-privilege-separation.md)).
3. **Never act on a PID without checking its pidversion** against the event's audit token ([ADR 0003](docs/adr/0003-freeze-with-pid-suspend.md)).
4. **Never allowlist by path**, and never allow shells or interpreters broadly ([ADR 0005](docs/adr/0005-allowlist-by-code-signing-identity.md)).
5. **Never put anything identifying in a bait** (the string "trapline", a shared marker, xattr or timestamp). Baits must not be fingerprintable.
6. **Never commit a real secret, or a realistic generated one, as a fixture.** Test fixtures use obviously fake values (`AKIAEXAMPLE…`), and recorded eslogger output is scrubbed of usernames and paths before commit.

**Honesty**
7. **Never fabricate a number.** Every latency, CPU, event-rate or false-positive figure comes from a command you ran, with its output and the machine spec.
8. **Never hide a failing exit code** (`cmd | tail`, `|| true`). The Makefile runs bash with `-euo pipefail`; keep it that way.
9. **Never weaken a gate to get green**: lowering coverage, deleting or skipping a test, disabling a linter, loosening branch protection. If a gate is wrong, change it in its own PR that says why.
10. **Never claim Trapline blocks or prevents** anything it only detects and freezes.

**Process**
11. **Never start work over 30 minutes without an issue** that has acceptance criteria.
12. **Never add a runtime dependency without justifying it** in the PR: one line on why, and the alternative considered.
13. **Never edit the decision of an accepted ADR.** Write a new one that supersedes it.
14. **Never push to `main`, force-push a shared branch, or merge with `--admin`.**
15. **Never commit `.env` or any secret, and never add AI attribution** (`Co-Authored-By`, "Generated with") to commits or PRs.

## How to deliver a change

1. Take an issue and create a branch: `feat/<issue>-slug`, `fix/…`, `docs/…`, `ci/…`, `chore/…`.
2. Make small conventional commits (`feat(source): supervise eslogger with backoff`).
3. Commit, then run `make ci` and make sure it passes. The pass is recorded for that commit, if nothing is uncommitted.
4. Push the branch and open the PR with `scripts/open-pr.sh`, with the template filled in: `Closes #<issue>`, how it was tested (real output), risk and rollback.
5. A PR is ready when every check is green **and** `gh pr view --json mergeStateStatus` says `CLEAN`.
