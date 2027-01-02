# 0004. Root daemon, unprivileged agent and CLI, joined by one authenticated Unix socket

- **Status:** Accepted. Who may make changes: superseded by [0015](0015-only-root-may-change-anything.md)
- **Date:** 2026-11-29
- **Milestone:** M0 (implemented in M5)

## Context

Running eslogger and freezing other users' processes needs root and Full Disk Access. Posting notifications needs to run inside the user's login session, which a LaunchDaemon doesn't. Users drive the tool from a terminal without `sudo` for everyday commands. A security tool that adds a privilege-escalation path is worse than no tool.

## Options considered

### Everything in one root daemon, notifications via `launchctl asuser`

Fewer moving parts, but the root process would be spawning UI in user sessions, and every CLI command would need `sudo`.

### Root daemon + per-user LaunchAgent + CLI, over a Unix domain socket

Root does detection and response only. The agent (one per logged-in user) shows alerts. The CLI is unprivileged. Both talk to the daemon over `/var/run/trapline.sock`.

### XPC (Mach service)

The native macOS IPC with code-signing-based peer checks. Needs Objective-C or Swift glue from Go and is harder to test.

## Decision

Root daemon, per-user agent and CLI, joined by a Unix socket. The daemon checks every connection's peer UID and GID with `getpeereid`: read-only requests (status, list alerts) need the console user or an admin; changes (allow, resume, kill, plant, mode) need admin group membership. Requests and responses are small JSON messages with a version field and a size limit.

The daemon's binary is never run from a user-writable location. `trapline install` copies the binary to `/Library/Application Support/Trapline/bin/trapline`, owned `root:wheel`, mode `0755`, and the LaunchDaemon plist points there. Configuration, the bait manifest and the audit log are root-owned (`0644` for config, `0600` for the manifest and log).

## Consequences

- Homebrew's prefix is writable by admin users; pointing a root LaunchDaemon at it would let any admin-level malware replace the binary and gain root. Copying to a root-owned path closes that. `doctor` checks ownership and modes and fails if they're wrong.
- An unprivileged process can't list baits (manifest is `0600`), which keeps them hard to fingerprint.
- UID-based peer checks don't prove *which program* is connecting, only which user. That's acceptable for a local tool whose sensitive operations need admin; XPC with code-signing requirements can replace it later without changing the request types.
- Upgrading means re-running `install` (or the `.pkg` doing it), since the daemon runs a copy.
