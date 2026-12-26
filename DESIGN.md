# Trapline design

_Version 1, written in M0 (2026-11-29). Sections marked **(planned)** describe code that doesn't exist yet; they're updated as each milestone lands._

## 1. Goals and non-goals

**Goals**
- Detect any process that opens, reads, copies, renames, modifies or deletes a decoy file, as fast as the event source allows, with a trustworthy identity for that process. With eslogger that's a median of about 7 ms on a busy Mac and about 252 ms on an idle one (eslogger's output buffering; [measured](docs/performance.md#live-measurements-on-a-real-mac-m1-10), #65).
- Freeze it before it can do more, and let the user decide what happens next.
- Never break the user's machine: no damaged data, no broken tools, no frozen system processes.
- Produce a forensic record good enough for an incident responder.

**Non-goals (v1)**
- Blocking the open before it happens (needs a native ES client; see [ADR 0002](docs/adr/0002-eslogger-as-the-first-event-source.md)).
- Per-process network blocking (needs a Network Extension).
- Defending against an attacker who already has root ([threat model](docs/threat-model.md)).
- Platforms other than macOS (the architecture leaves room; nothing is built).

## 2. Components

```
 eslogger ─stdout─▶ Source ─▶ Prefilter ─▶ Decoder ─▶ Matcher ─▶ Enricher ─▶ Policy ─▶ Responder
                                                        ▲                       │          │
                                              Bait manifest            Allowlist/config   Audit log
                                                                                           │
                                         IPC server (/var/run/trapline.sock) ◀─────────────┘
                                              │                    │
                                         agent (per user)       CLI
```

| Component | Package (planned) | Notes |
|---|---|---|
| Source | `internal/source`, `source/eslogger`, `source/replay` | Yields `event.Event`. eslogger runs in its own process group, supervised with exponential backoff; its stderr is captured to diagnose Full Disk Access failures. |
| Prefilter | `source/eslogger` | One pass over each raw line visits the JSON string values whose key can hold a file name (`path`, `filename`, `target_filename`, `target_name`) and looks the text after the last `/` up in a hash set: base names of current baits plus tracked derivatives (destinations of `link`, `rename`, `clone`, `copyfile`, `exchangedata` whose source is a bait). ASCII case is folded. `signal` and `proc_suspend_resume` (by `event_type`) and lines it can't classify are always kept. About 1.8–2.0 µs per line regardless of how many names are watched ([ADR 0011](docs/adr/0011-prefilter-single-pass-name-field-scan.md), [performance](docs/performance.md#prefilter-m1-8)). |
| Decoder | `source/eslogger` | Decodes only required fields into platform-neutral types. Unknown fields ignored; a missing required field marks the source degraded. |
| Matcher | `internal/detect` | Built in #21. Two indexes from the manifest's files (not folders): canonical path → bait, and `(dev, inode)` → bait, which catches another spelling on a case-insensitive volume and hard links made before Trapline started. The device number comes from a fresh check of the manifest, not from the manifest: macOS renumbers volumes across restarts (#91), and a bait the check can't verify is watched by path only. Each hit has a kind: read, write (open for write, truncate, close after modifying), remove, move, copy (link, clone, copyfile), replace (exchangedata, or a rename or copy landing on a bait). A copy, move or swap whose source is a bait makes the destination a tracked derivative, which carries its planted bait as origin; its path is returned for the prefilter's needles (§0.6). A renamed derivative drops its old name, a deleted one is forgotten, and planted baits stay watched. Derivatives are capped at 4096, so copying a bait over and over can't grow memory, and every copy is still a hit. The deduper makes one incident per (pid, pidversion, planted bait) per window, timed by the events' own timestamps (batched delivery, deterministic replay). |
| Enricher | `internal/detect`, `internal/platform/darwin` | Built in #22. Builds the incident record from a hit: the bait (and its origin, for a copy), the kind and operation, the process with its signing identity, user and TTY from the event, the responsible process, and the ancestry. Ancestry is looked up at detection time behind a `ProcessLookup` interface; on macOS that's `sysctl KERN_PROC_PID` plus `KERN_PROCARGS2` for the executable, with no cgo. The walk ends at launchd, at a parent that already exited (recorded as exited), and at a PID whose process started after its supposed child: the parent exited and its PID was reused, so that process isn't blamed. It is bounded in depth and guarded against cycles. |
| Policy | `internal/policy` | Mode (Learning: alert on everything, freeze only unsigned, ad-hoc or un-notarized code; Enforcing), allowlist ([ADR 0005](docs/adr/0005-allowlist-by-code-signing-identity.md)), per-category severity. Output: Observe (allowed, recorded only), Alert or Freeze; Kill comes in v1.0. `policy.Decide` (built in #25) is a pure function of (process, severity, notarization), mode and allowlist, and returns the reason with the action. An alert-severity category never freezes in either mode. It fails closed: a process without a signing ID or cdhash, or whose signature is no longer valid (`CS_VALID` clear in the event's `codesigning_flags`, #101), is neither allowed nor trusted, and an unknown mode or severity freezes. Shells and interpreters are recognised by signing ID, whatever the vendor or version, and can't be allowed: a rule naming one is refused, and a cdhash rule never matches one. The parent-process condition ADR 0005 leaves room for isn't offered, because events don't carry the parent's signing identity. `policy.DecideChecked` (built in #100) adds the notarization check, which events don't carry. It runs only when the answer can change the action (learning mode, team-signed, freeze severity, not allowed) and for at most 2 s; a failure or timeout leaves it unknown, which alerts and says why. `internal/platform/darwin` answers through Security.framework for the process itself (PID and pidversion in an audit token), offline; App Store software counts as vouched for. A "no" can mean this Mac hasn't seen the ticket of a command-line program yet, so `codesign` then looks it up online once and the process is asked about again. The path is only used for that lookup. Built in #23: the allowlist (rules are `{signing_id, platform_binary}`, `{signing_id, team_id}` or `{cdhash}`, validated, never a path or a signing ID alone), the default rules (Spotlight, Time Machine, QuickLook thumbnails, iCloud Drive and File Provider, by signing IDs read with `codesign` on macOS 27.2.1; QuickLook's spacebar preview is deliberately not allowed), and the own-process filter (registered PID with pidversion, signing ID with team ID, or the exact cdhash for unsigned builds; a signature that is no longer valid rules all three out). |
| Responder | `internal/respond` | Freeze (`pid_suspend`, fallback `SIGSTOP`), Kill (`SIGKILL`), Resume. Freeze scope: the offender plus ancestors that are neither platform binaries nor allowlisted, stopping at the first platform binary. pidversion check and protected-process list first ([ADR 0003](docs/adr/0003-freeze-with-pid-suspend.md)). |
| Audit log | `internal/audit` | JSONL, `fsync` per record, size-rotated ([ADR 0006](docs/adr/0006-yaml-config-json-state-jsonl-audit.md)). |
| IPC | `internal/ipc` | Unix socket, `getpeereid` checks, versioned JSON requests with a size limit ([ADR 0004](docs/adr/0004-privilege-separation.md)). |
| Bait engine | `internal/bait` | Catalog (built in #14): categories → decoys (Exodus, Electrum; Brave, Vivaldi, Opera, Edge or Chromium, one picked at random from those not installed; AWS credentials backup; SSH key; `.env`), each with the app it imitates (bundle names and IDs for installed-app detection), candidate roots and a default severity. A generator is a pure function of a random source (crypto/rand in production) and the time; a property test holds every generator to the anti-fingerprinting contract. Planner (built in #19) turns the catalog into a plan for one home: each decoy is planted, or skipped with a reason (category disabled, app installed with its evidence, a target that exists, a deny-listed path, a symlink on the way, no usable root). The deny list names exact paths real tools read (ssh's default identity names one by one, not `id_*`; `~/.aws/credentials`, `~/.netrc`, …) and matches case-insensitively, as APFS does. The writer runs as root and writes as the user. It opens every component with `O_NOFOLLOW` relative to its parent, requires existing directories to be the user's and not group- or world-writable, creates files with `O_EXCL`, chowns and chmods through the descriptor, keeps nanosecond mtimes, back-dates the directories it creates, puts back the access and modification times of every pre-existing folder it adds an entry to (the home included; #81; a folder's change time can't be set, so it shows when Trapline touched it), and rolls back on failure. Remove deletes a recorded entry only if its dev/inode match, and a directory only if empty, then puts back the times of the pre-existing folders it removed entries from. Manifest (#20) records every file and directory created. Wallet generators (#15) follow the apps' own source: Exodus secure containers with valid headers and checksums, an Electrum JSON wallet with a valid zpub and an encrypted-looking keystore, with random ciphertext that decrypts to nothing. The browser profile (#16) is real SQLite with the schema, page size, header and meta rows of a fresh Chrome profile, recorded on GitHub's macOS runner (`browser-reference.yml`, `testdata/chromium/`) and re-checked monthly against the current Chrome. |
| Config | `internal/config` (built in #13) | YAML at `/Library/Application Support/Trapline/config.yaml`, decoded over the defaults. Unknown or duplicate keys and multiple documents are errors; every value is validated. The file is refused unless it and its directory are root-owned and not writable by group or others (threat model T15). Keys: [docs/configuration.md](docs/configuration.md). |
| Installed-app detection | `internal/bait` (`AppDetector`), `internal/platform/darwin` (built in #18) | An app counts as installed on any of five signals: its bundle in `/Applications`, one folder down (Setapp, Utilities), or in `~/Applications`; Launch Services knows its bundle ID (cgo, `LSCopyApplicationURLsForBundleIdentifier`; under sudo it sees the console user's apps too, measured on macOS 27.2.1); or its data directory exists, even as a symlink. Every signal is reported for `--explain`. A check that fails for any reason other than "doesn't exist" is an error, and the decoy is skipped. `trapline debug apps` shows the result. |
| Agent | `internal/notify`, `trapline agent` | Subscribes to incidents over IPC and shows them. MVP: `osascript`; v1.0: Swift helper (reserved ADR 0008). |

## 3. The life of a detection (planned)

1. A stealer, running as the user, calls `open("~/Library/Application Support/Exodus/exodus.wallet/seed.seco", O_RDONLY)`.
2. The kernel completes the open and Endpoint Security delivers a NOTIFY `open` message to eslogger, which writes one JSON line to its stdout.
3. The Source reads the line. The prefilter finds `seed.seco` in it, so it's decoded.
4. The Matcher finds the path in the bait index. (Had the stealer opened a hard link with a different path, the `(dev, inode)` index would match instead.)
5. The Enricher builds the incident: PID 4242, pidversion 17, `/usr/bin/osascript`, platform binary, parent `Free VPN.app` (team ID `ABCDE12345`, not notarized), operation `open (read)`, category `wallet/exodus`.
6. Policy: mode Enforcing, not allowed (interpreters are never broadly allowed), category severity Freeze.
7. Responder checks PID 4242's pidversion is still 17, calls `pid_suspend(4242)`, and confirms the task is suspended.
8. The audit log gets two records: the detection and the freeze (method, latency from event timestamp to freeze).
9. The IPC server pushes the incident to the console user's agent, which shows the alert. The user clicks Kill; the agent sends `kill {incident_id}`; the daemon re-checks pidversion and sends `SIGKILL`; that action is logged too.

Every timestamp in the chain is recorded, so step 2 → step 7 latency is measured per incident, not estimated.

## 4. Data formats (planned)

- **Event** (`internal/event`, built in #4): `{time, seq, op, access?, modified?, file{path, dev, inode, mode, uid}, dest_path?, process{pid, pidversion, ppid, responsible_pid?, executable, signing_id, team_id?, platform_binary, cdhash?, signature_valid, uid, tty?}, target?, signal?}`. `access` is set for `open`, `modified` for `close`, `dest_path` for operations that create a name or file (rename, link, clone, copyfile, exchangedata), and `target`/`signal` for operations on another process (signal, proc_suspend_resume). Paths are canonical: cleaned, with `/tmp`, `/var` and `/etc` rewritten to `/private/…`. `Event.Validate` rejects an event missing any field the pipeline relies on; a source that produces one reports itself degraded.
- **Source health** (`internal/source`): `{state: starting|healthy|degraded|failed|stopped, reason, detail, since, delivered, dropped}`. `reason` is a stable code (`fda-missing`, `not-root`, `exited`, `decode-error`, `dropped-events`, …) that `status` and `doctor` turn into a fix.
- **Incident / audit record**: `{v: 1, id, time, kind: detection|action, category, bait_id, op, process{…}, ancestry[…], decision{mode, severity, reason}, action{type, method, ok, error?, latency_ms}}`.
- **Manifest** (built in #20): `/Library/Application Support/Trapline/manifest.json`, root `0600`, written atomically (temp file, `fsync`, rename, `fsync` of the directory) after each decoy, and loaded only if it's a root-owned regular file nobody else can read. `{v: 1, home, uid, baits: [{category, decoy, severity, root, planted_at, entries: [{path, dir?, dev, inode, birth?, sha256?}], incomplete?}]}`. `entries` lists every directory and file created, in creation order; `incomplete` marks a decoy whose planting failed, and its `entries` are what the rollback couldn't remove, so `remove` deletes them later (#79); paths are relative to `home`. An entry is identified by its inode and `birth` (birth time in nanoseconds, read after its times were set, since back-dating moves it) on the volume that holds the path now; `dev` is only a record, because macOS renumbers volumes across restarts (#91). An entry from before #91 has no `birth`: a directory is identified by inode, a file by inode and `sha256`, and a file whose inode matches but whose content doesn't is reported `unverified`, left alone and kept in the manifest.
- **IPC**: request `{v: 1, id, method, params}`, response `{v: 1, id, result | error{code, message}}`, newline-delimited, 64 KiB maximum.

## 5. Failure modes

| Failure | Behaviour |
|---|---|
| eslogger can't start (no Full Disk Access) | Source reports `fda-missing`; `status` shows **NOT PROTECTED**; agent shows a one-time alert with the fix. Retry with backoff. |
| eslogger exits mid-run | Restart with exponential backoff (cap 30 s); the gap is logged with its duration. |
| eslogger JSON changes shape | Required field missing → source degraded, `status` says so, `doctor` names the field. |
| Event backlog (daemon too slow) | Bounded channel; on overflow, drop prefiltered-out work first, never matched events; count and log drops. |
| Freeze fails | Try `SIGSTOP`; if that fails too, escalate the alert ("could not freeze") and log the errno. |
| Process exited before freeze | pidversion mismatch or `ESRCH`: record "exited", still alert. |
| Daemon crash | launchd restarts it; the audit log's last partial line is skipped on read. |
| Bait deleted or modified | Detected as an operation on a bait (by whom it was done); `baits list` shows it as missing; `baits plant` repairs. |

## 6. Platform abstraction

Everything from the Matcher onwards operates on `event.Event` and has no OS imports. Platform code is limited to: the Source implementation, the Responder implementation, the IPC peer-credential check, installed-app discovery and launchd integration, each behind an interface with a fake for tests. A Linux port would implement a fanotify Source and a `SIGSTOP`/cgroup-freezer Responder.
