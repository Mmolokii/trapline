# 0001. Use Go, shipped as one binary with the daemon and agent as subcommands

- **Status:** Accepted
- **Date:** 2026-11-29
- **Milestone:** M0

## Context

Trapline has three runtime roles: a root daemon (event pipeline and response), a per-user agent (notifications) and a CLI. It must be easy to install, easy to audit, testable in CI, and able to make a few C calls on macOS (`pid_suspend`, `proc_pidinfo`, `getpeereid`). A native Endpoint Security client may come later.

## Options considered

### Go

Static binary, no runtime to install. The standard toolchain has the race detector, fuzzing, coverage and cross-compilation. Goroutines and channels fit a pipeline of stages. cgo covers the few C calls. Weaker for native UI: no first-class AppKit or UserNotifications.

### Swift

The native language for Endpoint Security, UserNotifications and AppKit. But command-line tooling, linting and CI are less mature; the architecture would be harder to port to other platforms; and reviewers outside the Apple ecosystem read it less easily.

### Rust

Memory safety and good C interop. Slower builds and a steeper path for contributors; nothing in this tool needs Rust's guarantees more than Go's (no untrusted parsing in the kernel, no tight memory budget).

### Separate binaries per role (`trapline`, `traplined`, `trapline-agent`)

A smaller root binary. But three things to sign, notarize and keep in step, and Full Disk Access is granted per binary, so users would have to understand which one needs it.

## Decision

Go, built as a single `trapline` binary. `trapline daemon` and `trapline agent` are subcommands launched by launchd.

## Consequences

- One binary to sign, notarize, hash and grant Full Disk Access to.
- The root daemon carries CLI code it doesn't run. Mitigation: the daemon path parses no user-supplied flags beyond its config path, and the IPC surface is narrow ([ADR 0004](0004-privilege-separation.md)).
- Native UI needs a decision of its own (reserved ADR 0008); it may mean a small Swift helper alongside the Go binary.
- We'd know this was wrong if most of the code ended up as cgo wrappers around Apple frameworks; then a Swift daemon would be simpler.
