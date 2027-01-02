# Architecture decision records

One file per decision: `NNNN-short-title.md`, from [0000-template.md](0000-template.md). An accepted ADR's decision is never edited; a new ADR supersedes it.

## Numbering

Numbers are assigned in order. Before taking a number, check the reserved list. A plan or issue that cites an ADR that hasn't been written yet reserves its number here, in the same PR.

## Reserved

| Number | For | Milestone |
|---|---|---|
| 0009 | Signing identity, notarization and the `.pkg` layout | M7 |

## Index

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-go-single-binary.md) | Go, shipped as one binary with daemon and agent as subcommands | Accepted |
| [0002](0002-eslogger-as-the-first-event-source.md) | eslogger as the first event source, behind a `Source` interface | Accepted |
| [0003](0003-freeze-with-pid-suspend.md) | Freeze with `pid_suspend`, fall back to `SIGSTOP`, check pidversion first | Accepted |
| [0004](0004-privilege-separation.md) | Root daemon, unprivileged agent and CLI, one authenticated Unix socket | Accepted; who may make changes superseded by [0015](0015-only-root-may-change-anything.md) |
| [0005](0005-allowlist-by-code-signing-identity.md) | Allowlist by code-signing identity, never by path | Accepted |
| [0006](0006-yaml-config-json-state-jsonl-audit.md) | YAML for config, JSON for state, JSON Lines for the audit log | Accepted |
| [0007](0007-bait-safety-rules.md) | Bait safety rules: never overwrite, never auto-read paths, never inside installed apps | Accepted |
| [0008](0008-alert-ui-osascript-first-then-a-swift-helper.md) | Alerts: osascript first, then a small Swift helper app that only draws | Accepted |
| [0010](0010-eslogger-process-group-and-ci-runners.md) | eslogger in its own process group, FDA on `trapline` only, live tests on runners; delivery is batched (≤ ~250 ms) | Accepted |
| [0011](0011-prefilter-single-pass-name-field-scan.md) | Prefilter: one pass over name fields and a hash lookup, case-folded | Accepted |
| [0012](0012-write-browser-decoy-databases-with-mattn-go-sqlite3.md) | Write browser-decoy SQLite databases with `mattn/go-sqlite3` (cgo) | Accepted |
| [0013](0013-app-data-decoys-under-macos-app-data-protection.md) | Keep app-data decoys under macOS's app-data protection; plant them with Full Disk Access | Accepted |
| [0014](0014-do-not-subscribe-to-close-events.md) | Don't subscribe to `close` events, which are over half of eslogger's output | Accepted |
| [0015](0015-only-root-may-change-anything.md) | Only root may ask the daemon to change anything; replaces the admin rule in 0004 | Accepted |
