# 0005. Allowlist by code-signing identity, never by path

- **Status:** Accepted
- **Date:** 2026-11-29
- **Milestone:** M0 (implemented in M3–M4)

## Context

Some legitimate software reads every file: Spotlight (`mds`, `mdworker_shared`), Time Machine (`backupd`), QuickLook, the iCloud file provider, backup tools, antivirus. Users also need to allow specific apps they trust. Whatever identifies "an allowed process" is the most attractive thing for malware to forge.

## Options considered

### By executable path

Simple to read and write. Trivial to bypass: copy any binary to `/tmp/mdworker` or into a folder named like an allowed app. Paths also differ between installs.

### By code-signing identity

Every event from Endpoint Security carries the process's signing ID, team ID, whether it's an Apple platform binary, and its cdhash. Apple platform binaries are identified by signing ID plus the platform-binary flag; third-party apps by signing ID plus team ID. Forging these requires a valid signature from that team.

### By hash (cdhash) only

Strongest, but breaks on every update of the allowed app.

## Decision

Allowlist entries match on code-signing identity: `{signing_id, team_id}` for third-party software, `{signing_id, platform_binary: true}` for Apple's. Unsigned or ad-hoc-signed binaries can only be allowed by cdhash, which the CLI warns about (it breaks on update). Path is shown to the user but never used to decide.

## Consequences

- The built-in defaults (Spotlight, Time Machine, QuickLook, iCloud) can be expressed safely.
- An allowed app that's compromised (e.g. an interpreter like `python3` signed by Apple) would be allowed too. So interpreters and shells (`python3`, `osascript`, `bash`, `zsh`, `perl`, `ruby`, `node`) are **never allowed broadly**: the CLI refuses to add them without a parent-process condition, because infostealers commonly run through them.
- If eslogger stops reporting signing fields, the policy fails closed: the event is treated as unallowed and the source is marked degraded.
