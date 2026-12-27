# Threat model

_Version 1 (M0, 2026-11-29). Reviewed at the end of M8 against the built system._

## Assets

1. The user's real secrets: wallet files and seed phrases, browser passwords, cookies and session tokens, messaging sessions, SSH and cloud keys, `.env` secrets.
2. The integrity of Trapline itself: its binary, configuration, allowlist, bait manifest and audit log.
3. The user's machine staying usable: no broken tools, no frozen system processes, no damaged data.

## Attackers

| Attacker | Capabilities | In scope? |
|---|---|---|
| **A1. Commodity infostealer**, running once as the user (via a cracked app, fake installer, malicious script) | Reads anything the user can read, spawns processes, uses `osascript` to phish the user's password, zips and uploads | **Yes, primary target** |
| **A2. Persistent user-level malware** that knows Trapline exists | Everything A1 can do, plus time to look around: list files, kill user processes, edit user-owned files, try to unfreeze its siblings | **Yes**: detection of tampering, baits that are hard to fingerprint |
| **A3. Malware with admin group membership but not root** | Can write to admin-writable paths such as Homebrew's prefix | **Yes**: the daemon never runs from an admin-writable path ([ADR 0004](adr/0004-privilege-separation.md)) |
| **A4. Root-level attacker** (phished the password and escalated, or exploited the kernel) | Can stop launchd jobs, edit any file, unload anything | **No.** Trapline may still catch the first steps before escalation, but can't protect itself from root |
| **A5. Local user abusing Trapline** | Uses Trapline's privileges to freeze or kill others' processes, or to read files | **Yes**: IPC is authenticated; changes need admin; Trapline never reads or returns file contents |

## Trust boundaries

1. **Kernel → eslogger → daemon.** We trust Endpoint Security's process identity (audit tokens, code-signing fields). We don't trust eslogger's output format to stay stable ([ADR 0002](adr/0002-eslogger-as-the-first-event-source.md)).
2. **Daemon (root) ↔ agent and CLI (user).** The Unix socket. Every request is authenticated by peer UID/GID and size-limited. The daemon never executes anything a client sends and never returns file contents.
3. **Daemon → user's home directory.** The bait engine writes into a directory the user (and A1/A2) control. It must not follow symlinks planted by an attacker to write elsewhere as root: every write uses `O_NOFOLLOW` and `O_EXCL`, and parent directories are checked with `lstat`, owned by the user, before writing. Planting runs with the user's credentials where possible (drop to the user's UID for file creation).
4. **Daemon → external sinks** (ntfy, Discord, webhooks). Outbound only, TLS, no secrets in logs; alert payloads contain process and file metadata, never file contents.
5. **Daemon → Apple** (notarization tickets, #100). In learning mode, when a team-signed program touches a bait and this Mac has no notarization ticket for it, Apple's `codesign` looks one up. Apple learns the hash of that program's code, not that a bait was touched. The answer only decides between alerting and freezing. Limits: with no network, a notarized command-line program this Mac hasn't checked before is frozen; and a program whose file was deleted or replaced after it started can't be checked, so it's alerted on, not frozen. Enforcing mode freezes both.

## Threats and mitigations

| # | Threat | Mitigation | Status |
|---|---|---|---|
| T1 | Stealer reads real secrets before it touches a bait | Bait placement favours locations stealers enumerate first; fast freeze. Residual risk is documented, not hidden | Design |
| T2 | Stealer fingerprints and skips baits | Per-install random content, varied back-dated timestamps, no markers, manifest is root `0600` | Design (M2) |
| T3 | A2 unfreezes a frozen sibling with `SIGCONT` | `pid_suspend` can't be undone with signals. `signal` and `proc_suspend_resume` events for a frozen process make Trapline freeze it again if needed, look once more 20 ms later (an event can arrive before its effect), and raise a `tamper` incident against the sender, which the policy judges like any other. Limits: (1) a process woken from the `SIGSTOP` fallback, or by root with `pid_resume`, runs until the event arrives, and siblings that keep sending `SIGCONT` can defeat the fallback until they are frozen too; (2) learning mode only alerts on `/bin/kill` or a shell, so malware that uses them isn't frozen for it; (3) a new sender per signal makes a new incident each time; (4) a restarted daemon forgets what it froze (M5) | Built (M4, #26, #28) |
| T4 | A2 kills the agent so alerts go unseen | launchd restarts it; daemon still freezes; tamper alert on restart; external sinks as a second channel | Design (M6) |
| T5 | A2 deletes or edits baits | Operations on baits are detections; `status` shows missing baits | Design (M3) |
| T6 | A3 replaces the daemon binary | Daemon runs from a `root:wheel` copy. `install` refuses if anyone but root can write to a folder on the way, and replaces links instead of following them (#32). `doctor` verifies ownership and modes (#34) | Built (M5) |
| T7 | A1/A2 plants a symlink so the root planter writes elsewhere | Every path component opened with `O_NOFOLLOW` relative to its parent (checked at plan time and again at write time); files created `O_EXCL`; existing directories must be the user's and not group- or world-writable; ownership set with `fchown` on the open descriptor. Tests plant through symlinks at each level, including one swapped in after planning, and prove nothing is written outside the home | Built (M2, #19) |
| T8 | A recycled PID gets frozen or killed | pidversion check before every action ([ADR 0003](adr/0003-freeze-with-pid-suspend.md)). Signals go through `proc_signal_with_audittoken`, where the kernel compares PID and pidversion itself. `pid_suspend` takes only a PID, so the pidversion is checked again after it, and a process that took over the PID in between is released at once. Limit: a program that replaces itself (`exec`) after touching a bait gets a new pidversion, so it is alerted on but not frozen | Built (M4, #26) |
| T9 | Malware masquerades as an allowed process, or as Trapline itself | Allowlist by code-signing identity, interpreters never broadly allowed ([ADR 0005](adr/0005-allowlist-by-code-signing-identity.md)). A rule needs `platform_binary` or a team ID next to the signing ID, or an exact cdhash; a path, a name or a bare signing ID (which any ad-hoc binary can claim) never matches. Trapline's own processes are recognised by PID with pidversion, team-signed identity, or exact cdhash, never by name. Shells and interpreters can't be allowed by any kind of rule, and a process whose signing fields are missing, or whose signature the kernel no longer reports as valid, is never allowed or taken for Trapline. Tests cover Spotlight's path and ID on a non-platform binary, and every process in the recorded fixtures. Limit: the kernel only notices changed code when it loads the page, so code injected without breaking the signature (a malicious plug-in, say) keeps the host program's identity | Built (M3, #23; M4, #25, #101) |
| T10 | A5 uses the CLI to freeze or kill another user's processes | Changes need the admin group, checked for every request with the uid the kernel reports; every change is logged with it. Actions only on processes tied to an open incident (#33) | Socket built (M5, #30) |
| T11 | Crafted eslogger output (or a parser bug) crashes the daemon | Decoder fuzzed; panics in the pipeline are recovered per event, logged and shown in the status (#31); launchd restarts on crash (#32) | Built (M5) |
| T12 | Trapline breaks legitimate tools or freezes a system process | Bait safety rules ([ADR 0007](adr/0007-bait-safety-rules.md)), learning mode, protected-process list (launchd, WindowServer, loginwindow and other Apple services the Mac needs, only if they are intact platform binaries). Limit: a shell that isn't Apple's (from Homebrew, say) counts as an untrusted ancestor and can be frozen with the program it started; resuming it undoes that. A program that wakes a frozen process for its own reasons (a shell's `fg`, for example) counts as tampering, and is frozen too if the policy says so | Built (M2–M4, #26, #28) |
| T13 | Audit log tampering by a user-level attacker | Root-owned `0600` in a root-owned directory; symlinks and looser permissions are refused; names an attacker chose are escaped. Limits: root can change the log, and a flood of touches can push old records out, because about 60 MB is kept. Forwarding to an external sink (M6) covers both | Built (#27), sink planned (M6) |
| T14 | Compromised dependency or release pipeline | Minimal dependencies, `go mod verify`, govulncheck, actions pinned to SHAs, zizmor, signed and notarized releases with checksums | M0 (CI), M7 (signing) |
| T15 | A2 edits the config to switch Trapline off (fewer baits, a softer mode) | The daemon loads the config only if it's a regular file (not a symlink) and both it and its directory are owned by root and not writable by group or others; otherwise it refuses to start with that file. The open file is checked, not the path ([docs/configuration.md](configuration.md)) | Built (M2, #13) |
| T16 | macOS hides an app-data decoy from a stealer, so Trapline never sees the attempt | Measured on macOS 27.2.1: TCC refuses a stealer without Full Disk Access, and eslogger still reports its open (NOTIFY_OPEN from the stealer's own process); a stealer with Full Disk Access reads the decoy and is reported. Repeated on real Macs each release, because CI runners don't enforce TCC ([ADR 0013](adr/0013-app-data-decoys-under-macos-app-data-protection.md)) | Measured (M2, #80) |
| T17 | A2, running as an admin user, asks the daemon to resume it or allow it | None yet: the socket knows which user is asking, not which program ([ADR 0004](adr/0004-privilege-separation.md)), and the first account on a Mac is an admin. Every change is logged. To be decided before the daemon accepts changes (#33): ask for `sudo`, or check the client's code signature | **Open** |
| T18 | A2 causes so much file activity that its touch of a bait is reported late or never | Lost events are noticed and mark Trapline degraded (#111). Limits: a lost touch can't be recovered, and nothing yet notices events that are only late. Measured: 32 of 1,000 opens had no event within 5 s at about 9,600 events/s (#109) | Partly built (M5) |
| T19 | The stealer is a shell script, and Apple's own tools open the decoys for it | Every touch is noticed, but usually nothing is stopped: `cp` has exited by the time its event arrives, and Trapline doesn't freeze Apple's `bash`, its parent. Measured with simulated stealers (#38, [performance.md](performance.md#simulated-stealers-m55-38)). To be decided in #126 | **Open** |

## Out of scope

- Root or kernel attackers (A4).
- Physical access attacks.
- Data the stealer obtains without reading files (keychain via phished password prompts, screen capture, clipboard). Trapline may catch the same process touching a bait, but doesn't watch these channels.
