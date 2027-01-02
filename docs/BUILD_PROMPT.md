# Build prompt: Trapline, decoy-file tripwires for macOS

> **How to use this file**
> Open Claude Code in the repo root and say: *"Read docs/BUILD_PROMPT.md and PROGRESS.md, then continue."*
> Work one milestone at a time. Each milestone ends with one or more PRs that are reviewed and merged.

---

## Project settings

```yaml
display_name: Trapline
binary: trapline
tagline: "Decoy credentials that catch infostealers in the act, on macOS."
github_repo: "git@github-personal:Mmolokii/trapline.git"   # public
go_module: github.com/Mmolokii/trapline
author: "Mmoloki Kgololosego"
license: MIT
go: "1.27"                     # pinned in go.mod (go + toolchain directives)
min_macos: "15.0"              # Sequoia; tested on the CI runner image and the author's macOS 27 machine
architectures: [arm64, amd64]  # one universal binary
apple_developer_account: "Not yet. Needed for signing and notarization in M7 (USD 99/yr). The user decides."
```

---

## 0. Decisions agreed in the first session (2026-11-29)

These override anything below that disagrees with them.

1. **Name: Trapline.** "Tripwire" is a registered trademark of Tripwire, Inc. (Fortra) and the name of a long-running open-source integrity checker. "Snare" collides with `mushorg/snare` (a honeypot) and a commercial log agent. A trapline is a line of traps a trapper sets and walks every day, which is the mental model of the tool: `trapline status`, `trapline baits`. The local folder was renamed from `Tripwire/` to `trapline/` on 2026-12-02 to match the repo.
2. **Build mode** for every milestone, as in Lockstep: a short plan, small conventional commits, a PR per milestone, `PROGRESS.md` and ADRs kept current, real measured numbers only. No learner tasks. Stop only for decisions that are genuinely the author's (money, accounts, external services, anything that's hard to undo).
3. **eslogger is the first event source, not the last.** Apple says eslogger "is NOT API in any sense" (`man eslogger`). We use it because the alternative, a native Endpoint Security client, needs an Apple-granted entitlement we don't have yet. It sits behind a `Source` interface with recorded fixtures per macOS version, so a schema change breaks a test, not a user. See [ADR 0002](adr/0002-eslogger-as-the-first-event-source.md).
4. **Detection is after the fact.** eslogger only carries NOTIFY events, so Trapline can't block an open; it reacts to one. The pitch is "caught and frozen after touching a decoy" (how fast: [performance.md](performance.md#freeze-latency-m4-29)), never "blocked". Blocking (`AUTH_OPEN`) is a v2 goal that needs the native client.
5. **"Network restriction" is out of v1.** macOS has no supported way to cut one process off the network without a Network Extension (another entitlement and a system extension). A frozen process sends nothing, so Freeze covers the realistic need. The README says this plainly.

### Plan review (2026-11-29, before M1)

A critical pass over sections 1–10 found the problems below. Each amendment overrides the text it contradicts and is folded into the relevant section.

6. **The prefilter and inode matching contradicted each other.** A basename prefilter drops every line that doesn't mention a bait's name, but a hard link (or a clone or copy) of a bait has a *different* name, so the inode index would never see it. Fix: the prefilter's needle set is **dynamic**. `link`, `rename`, `clone`, `copyfile` and `exchangedata` events whose *source* is a bait are always caught (the source path contains a bait name), and their destination path is added to the needle set and the matcher's path index as a tracked derivative. The inode index stays as a second check on decoded events. Hard links created *before* Trapline started are found at plant time (`st_nlink > 1` on a fresh bait is impossible, so this only matters for re-plant and is checked then).
7. **Learning mode left new users unprotected for a week**, the week they're most likely to have installed Trapline because they're worried. Fix: Learning mode **alerts** (it never stays silent) and freezes nothing *except* processes that are unsigned, ad-hoc signed, or not notarized, which are frozen from day one. Signed software from known teams is only reported, so the user can allow it. The README and the M5.5 dogfood week change to match.
8. **Freezing only the offender misses the common stealer shape.** Many stealers run a payload through `osascript` or `curl` as a child of a malicious app; freezing the child leaves the parent running. Fix: the default freeze scope is the offender **plus its ancestors that are neither platform binaries nor allowlisted**, stopping at the first platform binary (Terminal, the user's shell, launchd). Freezing an unsigned, unallowlisted parent is low risk; freezing Terminal is never done. Configurable (`freeze_scope: process | untrusted-ancestors`).
9. **Unverified claim removed.** Section 7 implied `~/Library/Application Support` is skipped by Spotlight content indexing. That isn't established; M3 measures which processes actually touch each bait location before any placement is chosen for that reason.
10. **Two assumptions need a spike before M1's design is fixed:** (a) when the daemon (launchd job, root) spawns eslogger, is the daemon the TCC "responsible process", so that FDA on the `trapline` binary is enough? The man page only covers eslogger run directly as a daemon. (b) Can GitHub's macOS runners run `sudo eslogger`? If yes, live end-to-end tests run in CI rather than only locally. Both are issue #1 of M1.
11. **Coverage tiers.** One 80% total is too weak for code that runs as root. From M1: **90%** for `detect`, `policy`, `respond` and the bait planner's safety rules; 80% elsewhere; enforced per package by a script, like Lockstep's tiers. *Done in #11: `tools/covercheck` with `coverage-tiers.json`; the whole `internal/bait` tree is held to 90%.*
12. **Until M7 signing, every upgrade loses Full Disk Access.** TCC keys an unsigned or ad-hoc binary's grant to its cdhash, which changes on every build. `trapline doctor` must detect "granted to an older build" and say so; `docs/troubleshooting.md` explains it. This raises the value of the Apple Developer account decision.
13. **External alert sinks leak usernames.** File paths contain the home directory. Sinks send paths with `$HOME` replaced by `~` and the user name redacted unless `sinks.redact_paths: false`.
14. **Start the prefilter simple.** With tens of baits, a loop of `bytes.Contains` over the needles may be fast enough; Aho–Corasick (a dependency or ~150 lines) only if M1's benchmark shows the loop costs too much CPU. *Outcome (#8): the loop cost more than decoding at 50 names; replaced by a single pass over name fields with a hash lookup ([ADR 0011](adr/0011-prefilter-single-pass-name-field-scan.md)).*
15. **Ancestry is looked up, not tracked, in v0.1.** Subscribing to `fork`/`exec`/`exit` to keep a process tree adds a second high-volume stream. v0.1 walks parents at detection time (`sysctl KERN_PROC_PID`), accepting that a parent that already exited shows as "exited". Revisit in M3 if the dogfood week shows lost ancestry matters.
16. **Browser-profile decoys need SQLite files** (`Login Data`, `Cookies`). That's a dependency decision (pure-Go `modernc.org/sqlite` vs cgo `mattn/go-sqlite3` vs committed template files patched at plant time) with an ADR in M2. *Outcome (#12): `mattn/go-sqlite3`. Trapline needs cgo anyway, it adds 1.7 MB against modernc's 4.0 MB, and macOS's own `sqlite3` was ruled out because it reserves 12 bytes per page, which a browser's SQLite doesn't ([ADR 0012](adr/0012-write-browser-decoy-databases-with-mattn-go-sqlite3.md)).*

---

## 1. Name and tagline

**Trapline**: *Decoy credentials that catch infostealers in the act, on macOS.*

---

## 2. High-level architecture

```
   any process ──open()/read/clone/rename──▶ bait file  (e.g. ~/Library/Application Support/Exodus/exodus.wallet/seed.seco)
                                                │
 kernel ── Endpoint Security ── eslogger (root, JSON lines on stdout)
                                                │
 ┌──────────────────────────── trapline daemon (root, LaunchDaemon) ────────────────────────────┐
 │                                                                                               │
 │  Source ─▶ prefilter ─▶ decode ─▶ Matcher ─▶ Enricher ─▶ Policy ─▶ Responder ─▶ Audit log      │
 │  (eslogger │ replay)   (bytes)   (path +    (ancestry,   (mode,     (pid_suspend │ (JSONL,       │
 │                                   dev/inode)  signing)    allowlist,  SIGSTOP │     rotated,    │
 │                                                          severity)   SIGKILL)      0600 root)  │
 │                                   ▲                                       │                    │
 │                         Bait manifest (root 0600)                         ▼                    │
 │                                                              IPC server (Unix socket, peer-cred checked)
 └──────────────────────────────────────────────────────────────────────┬────────────────────────┘
                                                                        │
                 ┌──────────────────────────────────────┬───────────────┴───────────────┐
                 ▼                                      ▼                               ▼
   trapline agent (per user, LaunchAgent)      trapline CLI (user)              external sinks (opt-in)
   native notification + alert window         status, baits, allow,            ntfy, Discord, generic
   [Resume] [Kill] [Always allow]             logs, resume, kill, test          webhook
```

**Components**

| Component | Runs as | Responsibility |
|---|---|---|
| **Source** | daemon | Spawns `eslogger open rename unlink link clone copyfile exchangedata truncate signal proc_suspend_resume` (not `close`, [ADR 0014](adr/0014-do-not-subscribe-to-close-events.md)), reads JSON lines, restarts it with backoff if it dies, and reports health. A `replay` source feeds recorded fixtures for tests and demos. |
| **Prefilter** | daemon | System-wide `open` is thousands of events per second. Before any JSON decode, a byte scan drops every line that can't mention a bait. Only survivors are decoded. This is the main performance lever until native muting is available. |
| **Matcher** | daemon | Is this event about a bait? Matches on canonical path **and** on `(device, inode)` from the event's stat, so hard links, renames and Finder copies of a bait are still caught. |
| **Enricher** | daemon | Builds the forensic record: PID, pidversion, executable path, code-signing ID, team ID, platform-binary flag, cdhash, parent and responsible process, process ancestry, user, TTY, and the exact operation. Nearly all of it comes from the event itself, so no racy lookups. |
| **Policy** | daemon | Decides severity from mode (**Learning**, then **Enforcing**), the allowlist (by signing identity, never by path), and the operation (open-for-read vs write vs rename vs delete). Output: Observe, Alert, Freeze or Kill. |
| **Responder** | daemon | Freezes with `pid_suspend` (falls back to `SIGSTOP`), kills with `SIGKILL`, verifies the pidversion before acting so a recycled PID is never hit, refuses to touch launchd, the kernel, its own process or other critical system processes. |
| **Audit log** | daemon | Append-only JSON Lines, one record per detection and per action, root-owned 0600, rotated by size. |
| **IPC** | daemon | Unix socket at `/var/run/trapline.sock`. Every connection's peer UID is checked with `getpeereid`; read-only queries need the console user, changes need root ([ADR 0015](adr/0015-only-root-may-change-anything.md)). |
| **Agent** | each logged-in user | A root daemon can't post notifications into a user session, so a LaunchAgent subscribes to alerts over IPC and shows them. MVP: `osascript`. v1.0: a small signed Swift helper app with a detailed alert window and action buttons ([ADR 0008](adr/0008-alert-ui-osascript-first-then-a-swift-helper.md)). |
| **CLI** | user | Cobra. Talks to the daemon over IPC. `install` and `uninstall` need `sudo`. |
| **Bait engine** | daemon (on plant/refresh) | Generators per category, a placement planner, installed-app detection, safety rules and the manifest. |

**Why this shape:** the root daemon is the only thing with Full Disk Access and the power to freeze processes, and it holds no UI code. Everything users touch runs unprivileged and talks to it through one narrow, authenticated socket. Every stage behind the Source is pure Go operating on a platform-neutral `Event`, so it's unit-testable on fixtures, and a Linux (fanotify) or Windows (ETW/minifilter) source could slot in later without touching detection or policy.

---

## 3. Feature breakdown

### MVP (v0.1): "it catches a real stealer on my machine"

- **Baits:** 5 categories, each generated fresh per install with randomised realistic content: crypto wallets (Exodus, Electrum), browser profile (a Chromium-family profile for a browser that isn't installed: `Login Data`, `Cookies`, `Local State`), cloud keys (AWS credentials file in a non-default location), SSH key (decoy-named), `.env` files in plausible project folders.
- **Placement:** fixed rules per category; skip any category whose real app is installed; never write into a real app's data directory; never into paths real tools read on their own (see §7).
- **Manifest:** what was planted where, with hash, inode and timestamps; `trapline baits plant|list|remove`.
- **Detection:** eslogger source, prefilter, matcher (path and inode), enrichment from event data.
- **Response:** Learning mode for the first 7 days (alerts on everything, freezes only unsigned, ad-hoc or un-notarized processes; §0.7), then Alert or Freeze per category. Freeze scope: the offender plus untrusted ancestors (§0.8). `pid_suspend` with `SIGSTOP` fallback. `trapline resume <pid>` and `trapline kill <pid>`.
- **Allowlist:** by signing ID plus team ID (or cdhash for unsigned binaries). Built-in defaults for Apple platform services that read every file (Spotlight, Time Machine, QuickLook, iCloud file provider).
- **UX:** daemon plus LaunchAgent, `osascript` notification, CLI (`status`, `baits`, `allow`, `logs`, `resume`, `kill`, `test`, `doctor`, `install`, `uninstall`).
- **`trapline test`**: opens a bait from a throwaway child process and checks, end to end, that it was detected, frozen and logged. Users get a real "am I protected?" answer, and the project gets an honest end-to-end test.
- **Audit log:** JSONL, rotated.
- Distribution: build from source, plus an unsigned universal tarball on GitHub Releases.

### v1.0: production-ready

- All categories: passwords (`passwords.xlsx`-style decoys, Apple Notes export look-alikes), wallets (MetaMask vault in a non-installed browser, Exodus, Electrum, Atomic, Ledger Live), browser profiles (Chrome, Brave, Edge, Firefox), Discord and Telegram session data, AWS / GCP / Azure keys, SSH keys, `.env` files, 2FA backup codes, KeePass `.kdbx`.
- `trapline baits refresh`: regenerate content and timestamps on a schedule so baits age like real files.
- Kill severity; per-category severity in config; `freeze_scope` option (`process` or `untrusted-ancestors`).
- Detection of tampering: someone sending `SIGCONT` to a frozen process, `pid_resume`, killing the agent, deleting or editing baits, stopping eslogger.
- Signed and notarized `.pkg` (Developer ID), a Homebrew tap, a clean one-command uninstall that removes every bait and verifies it did.
- Swift alert helper: native notification with actions, and a detail window (process tree, signing, file, time, recommended action).
- External alerts: ntfy, Discord, generic webhook, with retry and no secrets in logs.
- `trapline doctor`: Full Disk Access check with exact steps (and a deep link to the right Settings pane), eslogger health, socket permissions, bait integrity.
- Learning-mode report: "these 3 apps touched baits this week; allow them?"
- Measured, published latency and overhead numbers ([docs/performance.md](#8-documentation-plan)).
- Support matrix: the last three macOS majors, tested on CI images and on real hardware.

### Future ideas

- **Native Endpoint Security client** (Swift or cgo, entitlement required): inverted path muting so the kernel only sends bait events (no prefilter needed), and `AUTH_OPEN` to **deny** the open before a byte is read.
- Network Extension content filter for true per-process network cut-off.
- Menu bar app showing protected or not protected status at a glance.
- Canary content that phones home when used elsewhere (e.g. an AWS key that alerts when someone calls the API with it). This needs a server, so it's out of scope for a local tool.
- Fleet mode: MDM profile (PPPC grants Full Disk Access), central alert collection, configuration by profile.
- Linux (fanotify) and Windows (ETW or a minifilter) sources behind the same interface.
- Process memory or binary capture of the offender for later analysis.

---

## 4. Project structure

```
/
├─ cmd/trapline/              # main: wires the CLI; the daemon and agent are subcommands
├─ internal/
│  ├─ cli/                    # Cobra commands; thin, calls into the packages below
│  ├─ version/                # build metadata (set with -ldflags)
│  ├─ event/                  # platform-neutral Event, Process, File, Operation types
│  ├─ source/                 # Source interface
│  │  ├─ eslogger/            # darwin: spawn, supervise, prefilter, decode
│  │  └─ replay/              # fixtures → events, for tests and demos
│  ├─ detect/                 # Matcher (path + dev/inode index), dedupe
│  ├─ policy/                 # modes, severities, allowlist rules
│  ├─ respond/                # Responder interface; darwin pid_suspend/SIGSTOP/SIGKILL
│  ├─ bait/                   # catalog, generators per category, planner, manifest, safety rules
│  ├─ audit/                  # JSONL writer, rotation, reader for `trapline logs`
│  ├─ ipc/                    # socket server and client, request/response types, peer-cred auth
│  ├─ notify/                 # sinks: macOS (agent), ntfy, discord, webhook
│  ├─ config/                 # YAML config, defaults, validation
│  ├─ daemon/                 # wires source → … → responder; lifecycle; health
│  ├─ agent/                  # shows the daemon's alerts to the logged-in user
│  ├─ install/                # install and uninstall; writes the launchd jobs
│  ├─ doctor/                 # finds out why this Mac isn't protected
│  ├─ learning/               # the learning report
│  ├─ logfile/                # rotation of the daemon's own log
│  ├─ measure/                # the numbers in docs/performance.md
│  └─ platform/darwin/        # launchd, TCC/FDA probe, installed-app discovery, console user
├─ helper/                    # v1.0: Swift alert helper app (its own Xcode-free SwiftPM build)
├─ packaging/                 # M7
│  ├─ pkg/                    # pkgbuild/productbuild scripts, pre/postinstall
│  └─ homebrew/               # formula template (the tap is a separate repo)
├─ testdata/eslogger/<macos>/ # recorded eslogger output per macOS version, scrubbed
├─ scripts/                   # ci-local and other pipeline scripts
├─ docs/
│  ├─ adr/                    # decisions
│  ├─ threat-model.md
│  ├─ install.md, troubleshooting.md, configuration.md, performance.md (as features land)
│  └─ process/                # how work is run
├─ .github/                   # workflows, templates, CODEOWNERS, dependabot, labels
├─ AGENTS.md  DESIGN.md  PROGRESS.md  README.md  SECURITY.md  CONTRIBUTING.md
├─ Makefile  .golangci.yml  .goreleaser.yaml  go.mod
```

Rules: everything is `internal/` (Trapline is a tool, not a library, and this keeps the API surface zero). Platform code lives behind interfaces and `_darwin.go` build constraints; the matcher, policy, bait generators and audit code have no OS dependency and build anywhere. One binary: `trapline daemon` and `trapline agent` are subcommands, so there is one thing to sign, notarize and grant Full Disk Access to.

---

## 5. Tech stack justification

| Choice | Why | Alternative considered |
|---|---|---|
| **Go** | One static binary with no runtime to install; easy concurrency for a pipeline of stages; first-class fuzzing, race detector and coverage in the standard toolchain; cgo when we need a C call (`pid_suspend`); readable to reviewers. | **Swift**: the native choice for Endpoint Security and notifications, but a weaker CLI/testing/CI story and a harder sell as a portable architecture. **Rust**: excellent, but slower to build and nothing here needs its guarantees more than Go's. ([ADR 0001](adr/0001-go-single-binary.md)) |
| **eslogger** | Ships with macOS 13+, needs only root and Full Disk Access, emits the same data as the Endpoint Security API. Lets us ship without an Apple entitlement. | Native ES client (needs entitlement; v2). FSEvents (no process identity: useless here). `fs_usage`/DTrace (DTrace is blocked by SIP). ([ADR 0002](adr/0002-eslogger-as-the-first-event-source.md)) |
| **`pid_suspend`** | Increments the task's suspend count. Unlike `SIGSTOP`, a sibling process of the attacker can't undo it with `SIGCONT`. Exported by libSystem; we call it via cgo. | `SIGSTOP` (public, POSIX, but reversible by any same-user process; kept as fallback). ([ADR 0003](adr/0003-freeze-with-pid-suspend.md)) |
| **launchd** | The only supported way to run a root daemon and per-user agents on macOS; handles restart and login. | `SMAppService` (needs an app bundle; revisit with the Swift helper). |
| **Cobra** | De facto Go CLI framework: subcommands, help, shell completion, man pages. | `flag` + hand-rolled dispatch (fine for 3 commands, not for 15). |
| **YAML config, JSON state, JSONL logs** | YAML is for people (comments, readable diffs). JSON is for machines (manifest, IPC). JSONL is append-only and greppable with `jq`. | TOML (fine too, less familiar), SQLite (overkill for an append-only log; revisit if `logs` queries get slow). ([ADR 0006](adr/0006-yaml-config-json-state-jsonl-audit.md)) |
| **`log/slog`** | Structured logging in the standard library. | zap, zerolog (no need for the dependency). |
| **GoReleaser** | Universal binary, checksums, SBOM, Homebrew formula, and later signing and notarization, from one file. | Hand-written release scripts. |
| **golangci-lint, govulncheck, CodeQL, zizmor, actionlint** | Lint and security gates that run the same locally and in CI. | — |

Runtime dependencies are kept to Cobra, a YAML parser, `mattn/go-sqlite3` for the browser decoys ([ADR 0012](adr/0012-write-browser-decoy-databases-with-mattn-go-sqlite3.md)) and `golang.org/x/sys` for system calls. Every new one needs a one-line justification in its PR.

---

## 6. Implementation plan

Each milestone is one or more PRs and ends with "done when". Estimates are rough.

**Cut line:** the demoable core is **M0 to M5.5**: a daemon that runs on the author's Mac for a week, catches a simulated stealer, freezes it and tells you about it. Everything after that is polish and distribution.

### M0 · Foundations (~6 h)
- Repo, Go module, Makefile, golangci-lint, GoReleaser (unsigned), CI on macOS runners, security workflows, PR hygiene, Dependabot, templates, labels
- `AGENTS.md`, `README.md` (honest pre-alpha), `DESIGN.md` v1, `PROGRESS.md`, `SECURITY.md`, `CONTRIBUTING.md`, ADRs 0001–0007, threat model v1
- A `trapline version` command so the pipeline builds and tests something real
- **Done when:** `make ci` passes locally and CI is green on the M0 PR.

### M1 · Event source (~10 h)
- `internal/event` types; `source/eslogger` (spawn, supervise with backoff, stderr capture, prefilter, decode); `source/replay`
- Record and scrub eslogger fixtures on macOS 27 (and the CI image's macOS); a decoder fuzz test; `trapline debug events --path <p>` to watch live events for one file
- Measure: events per second system-wide on an idle and a busy machine, daemon CPU with and without the prefilter, open-to-delivery latency
- **Done when:** opening a watched file prints the event with PID, signing ID and operation, and the numbers are in `docs/performance.md` with the machine spec.

### M2 · Bait engine (~15 h)
- Catalog, generators (5 MVP categories), placement planner, installed-app detection, safety rules, manifest, plant/list/remove
- Property tests: generated content parses as its real format (SQLite for browser DBs, valid PEM shape for keys, valid INI for AWS); no two installs produce the same bait; no bait contains the string "trapline"
- **Done when:** `sudo trapline baits plant` plants 5 categories on a real Mac, `remove` leaves nothing behind (checked by listing every planted path), and a re-run is idempotent.

### M3 · Detection (~10 h)
- Matcher (path and dev/inode), dedupe window, own-process filter, default allowlist of platform services, enrichment
- Tests for hard links, rename-then-open, Finder copy (`clone`/`copyfile`), `cat`, Python `open()`, `ditto`/zip of the parent folder, QuickLook preview
- **Done when:** every case above is detected from replayed fixtures **and** live, and Spotlight indexing a fresh bait produces no alert.

### M4 · Response (~10 h)
- Policy engine (modes, severities, allowlist), responder (`pid_suspend`, `SIGSTOP` fallback, `SIGKILL`, pidversion check, protected-process list), `resume`, audit log
- **Done when:** a test process that opens a bait is frozen (state `T` or suspended, verified with `ps` and `proc_pidinfo`) and resumable; a process sending `SIGCONT` to it is itself detected; the open-to-frozen time is measured and published.

### M5 · Daemon, IPC and CLI (~15 h)
- Daemon wiring and lifecycle, IPC with peer-cred checks, LaunchDaemon and LaunchAgent plists, `install`/`uninstall` (binary copied to a root-owned path), `status`, `baits`, `allow`, `logs`, `resume`, `kill`, `doctor`, `test`
- **Done when:** `sudo trapline install` on a clean Mac leads to a working, auto-starting daemon; `trapline test` passes; `sudo trapline uninstall` removes every file it created.

### M5.5 · Dogfood week (~2 h of work, 7 days elapsed)
- Run in Learning mode on the author's Mac for 7 days (alerts on, freezes only untrusted code); then switch to Enforcing
- **Done when:** a false-positive report (real counts, which processes, which baits) is in `docs/performance.md`, defaults are tuned from it, and a simulated stealer (a script that walks wallet and browser paths and zips them) is frozen before it reaches the zip step.

### M6 · Alerts and UX (~15 h)
- Agent with notifications; Swift alert helper (ADR 0008) with Resume, Kill and Always allow; learning-mode report; external sinks (ntfy, Discord, webhook)
- **Done when:** a detection produces a native notification within a second, the alert window shows the full forensic record, and each action works.

### M7 · Packaging and release (~12 h)
- Signed and notarized `.pkg` (needs the Apple Developer account; decision for the author), Homebrew tap, release workflow on tags, uninstall script inside the pkg
- **Done when:** a clean macOS VM goes from `brew install` (or the `.pkg`) to protected in under 5 minutes following `docs/install.md`, with no Gatekeeper warning.

### M8 · Hardening and v1.0 (~15 h)
- Remaining bait categories, refresh, tamper detection, threat-model review, security self-review against `docs/threat-model.md`, `docs/troubleshooting.md`, README demo recording
- **Done when:** v1.0.0 is tagged, every claim in the README links to a test or a measurement, and the security review's findings are fixed or tracked.

**Total:** about 110–130 hours. M2 and M3 are the most likely to run over (realistic content and macOS edge cases).

---

## 7. Key technical challenges and mitigations

| Challenge | Why it's hard | Mitigation |
|---|---|---|
| **eslogger isn't an API** | Apple can change the JSON on any release. | Decode only the fields we need, tolerate unknown ones, fail loudly (health status "degraded") on missing required fields; fixtures per macOS version in `testdata/`; a CI job that runs the decoder against every fixture set. Native ES client as the long-term answer. |
| **Event volume** | Subscribing to `open` system-wide means thousands of events a second; decoding all of them costs real CPU. | Byte-level prefilter before decode, with a dynamic needle set so derivatives of baits stay visible (§0.6); measure in M1 and set a CPU budget. With a native client, inverted muting removes the problem. |
| **False positives** | Spotlight, Time Machine, QuickLook, iCloud Drive sync, backup tools and antivirus read every file. | Allowlist platform services by signing identity; Learning mode for 7 days; warn when Desktop and Documents sync to iCloud; choose bait locations from M3's measurements of which processes actually touch each location (§0.9). |
| **Baits that break real tools** | A fake `~/.ssh/id_ed25519` makes `ssh` offer it; a fake `~/.aws/credentials` breaks the AWS CLI; a fake profile inside a real browser's folder can corrupt it. | Hard safety rules, enforced in code and tested: never overwrite an existing file; never plant in a path a real tool reads automatically; never write inside the data directory of an installed app; plant app data only for apps that aren't installed. |
| **Bait fingerprinting** | If baits share a marker, stealers will learn to skip them. | Content is randomised per install; no "trapline" string, xattr or common timestamp; the manifest is root-only 0600 so an unprivileged process can't list baits; timestamps are back-dated and varied. |
| **Detection is after the fact** | NOTIFY events arrive after the open; the stealer may already have read real files before it reached a bait. | Freeze as fast as the event arrives ([measured](performance.md#freeze-latency-m4-29): often a quarter of a second on a quiet Mac); place baits where stealers look first (wallet and browser paths they enumerate); be honest in the README that Trapline limits damage and gives you evidence, it doesn't prevent the first read. |
| **PID reuse** | Between the event and the freeze, the process could exit and its PID be recycled. | Compare the event's audit-token pidversion with the live process's before acting; never act on a mismatch. |
| **Freezing the wrong thing** | Freezing `launchd`, `WindowServer`, or the user's shell would hurt the user. | Protected-process list (PID 1, kernel, our own processes, a short list of system-critical signing IDs); Freeze scope stops at the first platform binary, so Terminal, shells and launchd are never frozen (§0.8). |
| **Full Disk Access** | The daemon binary needs FDA; users find TCC confusing, and grants break when the binary's code signature changes. | `trapline doctor` detects the exact eslogger error, opens the right Settings pane and says which binary to add; a stable install path and a stable signing identity (M7); MDM profile documented for fleets. |
| **Root daemon running a user-writable binary** | Homebrew's prefix is writable by admin users; a LaunchDaemon pointing there is a privilege-escalation path. | `install` copies the binary to a root-owned directory (`/Library/Application Support/Trapline/bin`, `root:wheel 0755`) and the plist points there. Tested in M5. |
| **Self-protection** | A user-level attacker can kill the agent or delete baits; a root attacker can do anything. | The daemon is root, launchd restarts it; tampering with baits, the agent or frozen processes raises its own alert (v1.0). Root attackers are explicitly out of scope ([threat model](threat-model.md)). |
| **Testing kernel-dependent code in CI** | GitHub's macOS runners can't grant Full Disk Access to our binary. | Most logic runs on replayed fixtures with no OS dependency; darwin-specific code is behind interfaces with fakes; a live end-to-end suite (`make e2e`, needs sudo and FDA) runs locally before each release, and its output goes in the PR. |

---

## 8. Documentation plan

| Document | Contents | Lands in |
|---|---|---|
| `README.md` | Problem (macOS infostealers like AMOS steal wallets, browser data and keys within seconds), how Trapline works (diagram), install, quick start, `trapline test`, configuration, architecture summary, **limitations**, security considerations, status badge, demo recording | M0 (pre-alpha), rewritten in M8 |
| `DESIGN.md` | Components, the life of a detection from `open()` to alert, data formats (event, manifest, audit record, IPC), failure modes and recovery, platform abstraction | M0, kept current |
| `docs/threat-model.md` | Assets, attackers (unprivileged malware, user-level persistent malware, root), what Trapline defends against and what it doesn't, trust boundaries, abuse cases (could an attacker use Trapline against the user?) | M0, reviewed in M8 |
| `docs/adr/` | One ADR per decision an interviewer could ask "why?" about | Ongoing |
| `docs/install.md` | pkg, Homebrew, source; Full Disk Access with screenshots; MDM | M7 |
| `docs/configuration.md` | Every config key, default, and example | M5 |
| `docs/troubleshooting.md` | FDA problems, eslogger errors, false positives, "frozen my app by mistake" recovery | M5, M8 |
| `docs/performance.md` | Measured latency, CPU, memory, event rates, false-positive counts, with machine spec and method | M1 onwards |
| `docs/runbook.md` | Release, rollback, rotating the signing identity, responding to a vulnerability report | M7 |
| `CONTRIBUTING.md` | Setup, `make ci`, branch and commit rules, how to add a bait category or a fixture set | M0 |
| `SECURITY.md` | Supported versions, private reporting, scope, response times | M0 |
| `AGENTS.md` | Instructions for agents and humans: commands, rules enforced by tooling, never-do list | M0 |

---

## 9. Resume and portfolio positioning

- **One line:** "Built Trapline, a macOS deception tool in Go that plants decoy credentials and freezes any process that touches them, using Apple's Endpoint Security events; measured detection-to-freeze in X ms." Fill X from `docs/performance.md`; never estimate it.
- **Lead with the systems problems, not the feature list:** a root daemon with privilege separation; a hot-path prefilter over thousands of kernel events per second; handling PID reuse with audit tokens; inode-based matching for hard links; macOS TCC and launchd done properly.
- **Show the engineering discipline:** ADRs, a threat model, fuzzed decoder, fixtures per OS version, CI that runs the same as local, signed and notarized releases.
- **Be honest about limits.** Saying "it reacts after the open, here's the measured window, and here's the path to blocking with a native ES client" is far stronger in a security interview than over-claiming.
- **Demo:** a 60-second recording: a simulated stealer script runs, the notification fires, `ps` shows it frozen, the alert window shows the process tree. Put it at the top of the README.
- **Talking points to prepare:** why not FSEvents; why `pid_suspend` over `SIGSTOP`; why allowlist by signing identity; how you'd block instead of detect; how you'd ship this to 1,000 Macs (MDM, PPPC).

---

## 10. First concrete steps

1. Merge M0 (this PR): repo, CI, docs, ADRs.
2. Turn on branch protection for `main` (ruleset in `docs/branch-protection.ruleset.json`), private vulnerability reporting and secret scanning.
3. Grant Full Disk Access to your terminal app and run `sudo eslogger open | head` to see real events on your machine. That's the raw material for M1.
4. Start M1: `internal/event` types and the eslogger source, with recorded fixtures.
5. Decide on the Apple Developer account before M7 (needed for a notarized `.pkg`; Homebrew from source works without it).

---

## 11. Working agreement

- **Never fabricate numbers.** Latency, CPU, memory, event rates and false-positive counts come from commands actually run, with output and machine spec.
- **Ask before adding a runtime dependency** (one-line justification and an alternative considered).
- **Record decisions** as ADRs. An accepted ADR's decision is never edited; a new one supersedes it.
- **Run things.** `make ci` before every PR; show the result.
- **Git:** one branch per milestone or smaller (`feat/m1-eslogger-source`); conventional commits; PRs with what, why, how it was tested (real output), and risk. **No AI attribution in commits or PRs** (no `Co-Authored-By`, no "Generated with"). `main` is protected.
- **Keep `PROGRESS.md` current.**
