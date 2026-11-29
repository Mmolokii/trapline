# Progress

_Last updated: 2026-11-29_ · **Build mode** (no learner tasks)

> Narrative status. The [Trapline board](https://github.com/users/Mmolokii/projects/6) and its issues are the system of record for individual pieces of work. The plan is [docs/BUILD_PROMPT.md](docs/BUILD_PROMPT.md).

## Milestones

| Milestone | Status |
|---|---|
| M0 · Foundations | ✅ Done ([#2](https://github.com/Mmolokii/trapline/pull/2)) |
| M1 · Event source | 🟡 In progress |
| M2 · Bait engine | ⚪ Not started |
| M3 · Detection | ⚪ Not started |
| M4 · Response | ⚪ Not started |
| M5 · Daemon, IPC and CLI | ⚪ Not started |
| M5.5 · Dogfood week | ⚪ Not started |
| M6 · Alerts and UX | ⚪ Not started |
| M7 · Packaging and release | ⚪ Not started |
| M8 · Hardening and v1.0 | ⚪ Not started |

## M0 status (done)

**Done**
- Name chosen: **Trapline** (BUILD_PROMPT §0.1 explains why not Tripwire or Snare)
- Plan written: `docs/BUILD_PROMPT.md` (architecture, features by version, structure, stack, milestones, challenges, docs plan, positioning)
- Go 1.27.4 module `github.com/Mmolokii/trapline`, Cobra CLI with `trapline version` (100% covered)
- Makefile with `build`, `test` (race + 80% coverage gate), `lint` (golangci-lint 2.15.0, pinned), `mod-check`, `vuln`, `workflows`, `zizmor`, `release-check`, `ci`
- `scripts/ci-local.sh` runs the `run:` lines of `ci.yml` in order, so CI and local can't drift
- govulncheck and actionlint pinned as Go tools in `go.mod`
- GoReleaser: universal darwin binary, checksums, draft releases (unsigned until M7)
- Workflows: CI (macOS runner), Security (CodeQL for Go and Actions, govulncheck, dependency review, zizmor), PR hygiene, labels, release
- Dependabot (Go modules, Actions), CODEOWNERS, PR and issue templates, labels
- `AGENTS.md`, `README.md`, `DESIGN.md` v1, threat model v1, `SECURITY.md`, `CONTRIBUTING.md`, code of conduct, MIT license
- ADRs 0001–0007; 0008 and 0009 reserved

**Verified in M0**
- `pid_suspend` and `pid_resume` link from Go via cgo; both return -1 when unprivileged, as expected. Behaviour as root is verified in M4.
- `eslogger` is present on the author's machine (macOS 27.2.1, Apple silicon) and its man page confirms the constraints in ADR 0002 (not an API; Full Disk Access for the responsible process; suppresses its own process group).

- Plan reviewed before M1: amendments §0.6–§0.16 in `docs/BUILD_PROMPT.md` (dynamic prefilter needles for hard links and copies, learning mode that still freezes untrusted code, freeze scope including untrusted ancestors, coverage tiers, FDA loss on unsigned upgrades, and two spikes for M1)
- Branch protection: ruleset `main` with 7 required checks, squash only, no bypass ([docs/branch-protection.md](docs/branch-protection.md)); Dependabot alerts and private vulnerability reporting on
- 10 GitHub milestones (M0–M8 plus M5.5), 51 issues with acceptance criteria (#3–#53), all on the [project board](https://github.com/users/Mmolokii/projects/6)
- M1 starts with the spike in #3

**Next**
- M1: #4 (event types) in progress; then #5–#11 and #54

## M1 status

**#3 spike, done** ([#55](https://github.com/Mmolokii/trapline/pull/55), [ADR 0010](docs/adr/0010-eslogger-process-group-and-ci-runners.md))
- eslogger's process-group suppression hides the starter *and its children*; the daemon must use a new process group (confirmed on macOS 15 and 26 runners)
- A LaunchDaemon can spawn eslogger; GitHub's runners can run it as root (SIP is off there), so live tests go into CI (#54)
- Delivery delay on runners is noisy (p50 11–598 ms across runs); no latency claim until #10 measures real hardware
- On a real Mac (M4, macOS 27.2.1, SIP on): FDA on the daemon binary alone is enough; eslogger needs no grant of its own
- eslogger delivers events in batches: on a quiet Mac, delay from kernel timestamp to read was p50 90 ms, max 252 ms over 100 opens. That sets a floor under detection latency while eslogger is the source (ADR 0010, decision 5)
- The spike code and workflow were removed once the findings were recorded; ADR 0010 describes them

## Decisions pending (the author's)

- Apple Developer Program membership (USD 99/yr): needed for a signed, notarized `.pkg` in M7, and for an Endpoint Security entitlement request later.

## Known issues

- None yet.
