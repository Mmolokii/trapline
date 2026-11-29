# 0002. Use eslogger as the first event source, behind a `Source` interface

- **Status:** Accepted
- **Date:** 2026-11-29
- **Milestone:** M0 (implemented in M1)

## Context

Trapline must know, within milliseconds, which process opened, read, copied, renamed or deleted a bait file, with that process's identity (PID, executable, code signature, parent). On macOS the only source with process identity for file operations is Endpoint Security (ES).

A native ES client needs the `com.apple.developer.endpoint-security.client` entitlement, which Apple grants on request to a paid developer account, and the binary must be signed with it. We have neither yet.

`eslogger` (macOS 13+) is Apple's command-line ES client. Run as root, with Full Disk Access granted to the responsible process, it prints ES events as JSON lines. Its man page is blunt: it "is NOT API in any sense", the JSON may change between releases without warning, and it has none of the integrity protection of a system extension. It also only emits NOTIFY events, so it can observe an open but never deny one.

## Options considered

### eslogger, spawned and supervised by the daemon

Works today with root and Full Disk Access. Same data model as `es_message_t`. Unstable schema, NOTIFY only, no kernel-side path muting (every `open` on the system reaches us), and an extra process.

### Native ES client (cgo or Swift)

Stable API, inverted path muting (the kernel only delivers events for baits), AUTH events that can deny an open. Needs the entitlement, a Developer ID and, for the best protection, a system extension.

### FSEvents or kqueue

No process identity. Useless for "who touched this file?".

### DTrace / `fs_usage`

DTrace is restricted by System Integrity Protection. `fs_usage` is a text tool with no stable output either, and it lacks code-signing data.

## Decision

Use eslogger now, wrapped in a `Source` interface that yields platform-neutral events. Plan a native ES client as a second implementation of the same interface once the entitlement exists.

## Consequences

- We decode only the fields we use, ignore unknown ones, and mark the source **degraded** (visible in `trapline status` and `doctor`) when a required field is missing, rather than silently missing detections.
- Recorded, scrubbed eslogger output for each supported macOS version lives in `testdata/eslogger/<version>/`; the decoder is tested and fuzzed against it. A new macOS release means recording a new fixture set before claiming support.
- Every `open` on the system reaches us. A byte-level prefilter runs before JSON decode; its cost is measured in M1 and budgeted.
- eslogger suppresses events from its own process group. The daemon starts it in a separate process group so the daemon's own file activity is still visible (and filtered by PID, explicitly).
- Detection is after the fact. Trapline's claims say "caught and frozen", never "blocked".
- We'd revisit early if a macOS release removes eslogger or restricts it further, or if prefilter CPU cost is unacceptable in M1's measurements.
