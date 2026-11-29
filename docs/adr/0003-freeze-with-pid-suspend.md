# 0003. Freeze with `pid_suspend`, fall back to `SIGSTOP`, and check pidversion first

- **Status:** Accepted
- **Date:** 2026-11-29
- **Milestone:** M0 (implemented in M4)

## Context

When a process touches a bait, Trapline should stop it from doing anything more (reading real files, exfiltrating) while keeping it alive for inspection, and let the user resume or kill it. The daemon runs as root.

Two hazards: the offender may have a sibling process (same user) that tries to undo the freeze, and between the event and our action the offender may exit and its PID be recycled by an innocent process.

## Options considered

### `SIGSTOP`

POSIX, public, can't be caught or ignored. But any process of the same user can send `SIGCONT` and undo it, and a stopped process's parent is notified (`SIGCHLD`), which tells malware it has been noticed.

### `pid_suspend` / `pid_resume`

Exported by libSystem (declared in no public header; we declare it ourselves and call it via cgo). Calls `task_suspend` on the process's task, incrementing its suspend count. Undoing it needs `pid_resume` with the same privilege (root or the task port), so a same-user sibling can't. Private interface: Apple could change it. Verified in M0 that it links from Go; it returns -1 unprivileged, as expected.

### `task_for_pid` + `task_suspend` directly

Same effect as `pid_suspend`, more code, and `task_for_pid` has extra restrictions on hardened-runtime targets.

## Decision

Freeze with `pid_suspend`. If it fails, fall back to `SIGSTOP` and record which method was used. Before either, confirm the live process's pidversion (from its audit token) matches the event's audit token; on a mismatch, do nothing and log why. Never act on PID 1, PID 0, our own processes or a short protected list.

## Consequences

- A same-user attacker can't trivially unfreeze the offender; if they try (`SIGCONT`, `pid_resume`), the `signal` and `proc_suspend_resume` events let us alert on it (v1.0).
- The user needs `trapline resume <pid>` (root, via the daemon) to undo a freeze; `kill -CONT` won't work for a `pid_suspend` freeze. Documented in troubleshooting.
- We depend on a private interface. If it breaks, the `SIGSTOP` fallback keeps the feature working with weaker guarantees, and `trapline doctor` reports which method is active.
- Freezing a process that holds a lock other processes need (rare for stealers, possible for a misidentified legitimate app) can hang them. Learning mode and the allowlist exist to keep that from happening to legitimate software.
