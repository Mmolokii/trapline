# Progress

_Last updated: 2027-01-02_ · **Build mode** (no learner tasks)

> Narrative status. The [Trapline board](https://github.com/users/Mmolokii/projects/6) and its issues are the system of record for individual pieces of work. The plan is [docs/BUILD_PROMPT.md](docs/BUILD_PROMPT.md).

## Milestones

| Milestone | Status |
|---|---|
| M0 · Foundations | ✅ Done ([#2](https://github.com/Mmolokii/trapline/pull/2)) |
| M1 · Event source | ✅ Done (#10 closes it) |
| M2 · Bait engine | ✅ Done (closing real-Mac run, 2026-12-01) |
| M3 · Detection | ✅ Done |
| M4 · Response | ✅ Done |
| M5 · Daemon, IPC and CLI | 🟡 In progress |
| M5.5 · Dogfood week | 🟡 In progress (the week itself, #37, hasn't started) |
| M6 · Alerts and UX | 🟡 In progress |
| M7 · Packaging and release | ⚪ Not started |
| M8 · Hardening and v1.0 | 🟡 In progress |

## M0 status (done)

**Done**
- Name chosen: **Trapline** (BUILD_PROMPT §0.1 explains why not Tripwire or Snare)
- Plan written: `docs/BUILD_PROMPT.md` (architecture, features by version, structure, stack, milestones, challenges, docs plan, positioning)
- Go 1.27.5 module `github.com/Mmolokii/trapline`, Cobra CLI with `trapline version` (100% covered)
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

## M1 status

**#3 spike, done** ([#55](https://github.com/Mmolokii/trapline/pull/55), [ADR 0010](docs/adr/0010-eslogger-process-group-and-ci-runners.md))
- eslogger's process-group suppression hides the starter *and its children*; the daemon must use a new process group (confirmed on macOS 15 and 26 runners)
- A LaunchDaemon can spawn eslogger; GitHub's runners can run it as root (SIP is off there), so live tests go into CI (#54)
- Delivery delay on runners is noisy (p50 11–598 ms across runs); no latency claim until #10 measures real hardware
- On a real Mac (M4, macOS 27.2.1, SIP on): FDA on the daemon binary alone is enough; eslogger needs no grant of its own
- eslogger delivers events in batches: on a quiet Mac, delay from kernel timestamp to read was p50 90 ms, max 252 ms over 100 opens. That sets a floor under detection latency while eslogger is the source (ADR 0010, decision 5)
- The spike code and workflow were removed once the findings were recorded; ADR 0010 describes them

**Done since**
- **#4** ([#56](https://github.com/Mmolokii/trapline/pull/56)): platform-neutral `event` types and the `Source` interface; `make portable` keeps them building on Linux and Windows
- **#6** ([#57](https://github.com/Mmolokii/trapline/pull/57)): eslogger decoder for all 11 operations; fixtures for macOS 15.8.2, 26.7.2 (runners) and 27.2.1 (author's Mac); scrubbing enforced by a test; 12M fuzz executions without a failure. Recordings showed escaped slashes, signed `st_dev`, `create` instead of `open` for new files, and that a copied Apple binary is killed at launch with SIP on
- **#5** ([#58](https://github.com/Mmolokii/trapline/pull/58)): replay source
- **#7** ([#59](https://github.com/Mmolokii/trapline/pull/59)): eslogger run and supervised as a child process (own process group, backoff to 30 s, stderr classified into health, SIGTERM then SIGKILL)
- **#8** ([#60](https://github.com/Mmolokii/trapline/pull/60)): prefilter. The planned `bytes.Contains` loop cost more than decoding at 50 names; replaced by one pass over name fields with a hash lookup: 1.8–2.0 µs per line at any name count, pipeline 5.2× cheaper ([performance](docs/performance.md#prefilter-m1-8), [ADR 0011](docs/adr/0011-prefilter-single-pass-name-field-scan.md))
- **#9** ([#61](https://github.com/Mmolokii/trapline/pull/61)): `trapline debug events`, verified live on the author's Mac (cat/bat, `cp -c`, append). The Full Disk Access hint names the app by walking parent processes, because sudo clears `$TERM_PROGRAM`
- **#11** ([#62](https://github.com/Mmolokii/trapline/pull/62)): per-package coverage tiers (`tools/covercheck`, `coverage-tiers.json`): 90% for `detect`, `policy`, `respond`, `bait`; 80% elsewhere; untested packages fail unless exempted with a reason
- **#54** ([#63](https://github.com/Mmolokii/trapline/pull/63)): live tests against the real eslogger on the macOS 15 and 26 runners (`e2e.yml`, now required checks): the daemon's own opens and its children's are seen, and the source recovers after eslogger is killed. Proven able to fail: with `Setpgid` removed, all three fail. That proof also found a hang in shutdown when the process group can't be signalled, now fixed
- **#10**: measured on the author's Mac (Apple M4, macOS 27.2.1, SIP on) with the new `trapline debug measure`. Idle: 80–323 lines/s system-wide, Trapline 0.29% of a core with the prefilter, eslogger 1.4%. At 2,000 background opens/s (4,200 lines/s): Trapline 7.5% with the prefilter (14.9% without), **eslogger 40% of a core either way**. Delivery latency: **p50 252 ms idle, 6.8 ms busy**, because eslogger flushes on a ~250 ms timer when traffic is light. README and DESIGN now say so instead of "within milliseconds". Follow-ups: #65 (shorten the idle delay), #66 (live vs benchmark CPU gap) ([performance](docs/performance.md#live-measurements-on-a-real-mac-m1-10))

## M2 status

**Plan:** one PR per issue, in order: #12 SQLite ADR, #13 config, #14 catalog and generator contract, #18 installed-app detection, #19 planner and safe writer, #20 manifest and `baits` commands (now also `--dry-run`, a post-plant self-check and a residue check after `remove`), #17 AWS/SSH/.env, #15 wallets, #16 Chromium profile, then the real-Mac plant/remove run that closes M2.

**Done**
- **#12**: [ADR 0012](docs/adr/0012-write-browser-decoy-databases-with-mattn-go-sqlite3.md): browser-decoy databases are written with `mattn/go-sqlite3`. Measured on the author's Mac: +1.7 MB binary and +11 s cold build, against modernc's +4.0 MB and five modules. macOS's `/usr/bin/sqlite3` was ruled out because it reserves 12 bytes per page, which marks a file as not written by a browser. The dependency lands with #16
- **#13**: `internal/config`: strict YAML (`go.yaml.in/yaml/v3`): unknown keys, duplicate keys and extra documents are errors, and every key is defaulted and validated. The root daemon refuses a config that isn't a root-owned regular file in a root-owned directory, writable only by root (threat model T15). [docs/configuration.md](docs/configuration.md) lists every key, and a test fails if a key is undocumented or the example stops matching the defaults. Held to the 90% coverage tier (95.2%)
- **#70** ([#71](https://github.com/Mmolokii/trapline/pull/71)): found by the live runner test on #69. The decoder rejected `proc_suspend_resume` type 3 (shutdown sockets), because it assumed 2 against `ESTypes.h`. The source went degraded, and the events tamper detection needs were dropped. Unknown types are now delivered as `SuspendUnknown`
- **#14**: `internal/bait` catalog and generator contract. Five categories and nine decoys, with bundle IDs and data folders taken from Homebrew casks (Exodus's bundle ID is left empty until #18 verifies it). `.env` defaults to alert, not freeze, because Homebrew's ad-hoc-signed `rg` would otherwise be frozen in learning mode. `TestEveryGeneratorMeetsTheContract` runs every generator as 50 pairs of crypto-random installs; a meta-test proves each of its 22 checks fires on a broken generator. Coverage 100%
- **#18**: installed-app detection. Any of five signals means "installed": the bundle in `/Applications`, one folder down, or in `~/Applications`; Launch Services by bundle ID (cgo); or the data directory existing. A check that fails other than with not-found is an error, so the decoy is skipped. Measured on the author's Mac: Launch Services run as root finds the same apps as the user, including `~/Applications`, so `sudo` planting needn't switch users. `trapline debug apps` (as the user and under sudo) found a leftover `~/Library/Application Support/Chromium` with no Chromium installed, and correctly marks that decoy skipped. Exodus's bundle ID is still unverified (no install available); detection falls back to its bundle name and data directory
- **#19**: planner and safe writer. The planner turns the catalog into a plan, and every decoy not planted gets a reason. The writer re-checks everything at write time: `O_NOFOLLOW` on every component, `O_EXCL` files, ownership and mode set through the descriptor, rollback on failure. `Remove` deletes only entries whose dev/inode match, and directories only if empty. Each ADR 0007 rule and each symlink attack (including a symlink swapped in after planning) has a test; eight mutations of the safety checks (no `O_NOFOLLOW`, no `O_EXCL`, inode check, owner check, mode check, rollback, deny list, existing app data directory) each made a test fail. The deny list names ssh's default identities exactly rather than `id_*`, so `~/.ssh/id_ed25519_github_old` is allowed, as ADR 0007's own example intends
- **#17**: credential decoys. **AWS**: a credentials backup (`credentials.bak`, `.old`, …) in valid INI, with `default` plus up to two profiles and keys shaped `AKIA` + 16 base32 / 40 base64. **SSH**: a real, freshly generated, unencrypted ed25519 key in OpenSSH format plus its `.pub`, named like `id_ed25519_work` (never a default name); `ssh-keygen -y` derives the same public key, and that check runs in CI. **.env**: a new project folder (`billing-api/.env`, …) with `DATABASE_URL` and 7–11 more plausible variables. File names are drawn per install, so no single name marks a bait. Known gap: decoy GitHub tokens don't carry GitHub's checksum (the algorithm wasn't verified). #20 is next, after this, so its real-Mac run plants real files
- **#20**: manifest and `sudo trapline baits plant | list | remove`. The manifest is root 0600, saved atomically after every decoy, and loaded only if root-owned and private. `plant` is idempotent (decoys in the manifest are skipped; a `PickOne` category never gains a second decoy) and ends with a self-check that re-reads every entry. `plant --dry-run` writes nothing and lists every skip with its reason. `remove` deletes only matching inodes and empty directories, then a residue check runs `lstat` on every recorded path (never following symlinks). Whatever remains stays in the manifest so remove can retry. **Verified on the author's Mac** (M4, macOS 27.2.1, run with sudo): plant created `~/.aws/`, `~/.aws/credentials.bak`, `~/.ssh/id_ed25519_deploy` and `.pub`; list showed all four intact; a second plant planted nothing; remove removed all four and the residue check found nothing; an independent `find` as the user found nothing left, and the existing `~/.ssh` was untouched. The `.env` decoy was skipped with its reason (no `~/Developer`-style folder on that Mac). `~/Desktop` and `~/Documents` are deliberately not candidates, because iCloud may sync them
- **#15**: wallet decoys, with formats taken from the apps' source (Exodus's secure-container; Electrum 4.8.4). **Exodus**: `exodus.wallet/seed.seco`, `info.seco` and `storage.seco`, each a valid secure container (`SECO` magic, `seco-v0-scrypt-aes`, scrypt 16384/8/1, `aes-256-gcm`, a correct SHA-256 checksum) around random ciphertext. Blob sizes are chosen ranges, not measured. **Electrum**: `~/.electrum/wallets/default_wallet` (0600, folders 0700), a standard segwit wallet with a password-encrypted keystore: seed version 74, derivation `m/0h`, a valid `zpub` whose key is on secp256k1 and whose parent fingerprint matches `root_fingerprint`, and `pw_encode`-shaped seed and xprv. It's written as Electrum writes it (sorted keys, four-space indent). Nothing decrypts to anything. Known gaps: the addresses are valid bech32 but not derived from the xpub; the Exodus header's app name and version are left empty (the library default), and `db_metadata` is omitted. Both need a comparison with real installs (#18).
- **#16**: Chromium-family profile decoy: `Local State` plus `Default/Login Data`, `Cookies` and `Web Data`, written with `mattn/go-sqlite3` (ADR 0012). **Compared against a real browser**: `browser-reference.yml` runs Google Chrome 158.0.8127.37 on a new profile on GitHub's macOS runner (never anyone's real profile) and recorded `testdata/chromium/chrome-158.0.8127.37.json` (replaced by Chrome 159's in #157). The decoy matches it in page size (2048 for Login Data and Web Data, 4096 for Cookies; SQLite's default would have been a tell), header bytes, schema text, table creation order and meta rows, and the workflow re-checks this against the current Chrome monthly. Measured findings: 0 reserved bytes (ADR 0012's assumption holds), and Chrome stamps SQLite 3.54.1, the version mattn embeds, so the version-stamp tell ADR 0012 recorded doesn't apply to Chrome 158. Chrome 158 prefixes secrets `v11` on macOS, with the login keychain and with the mock one, so the decoy does too. Rows: 4–12 saved logins on real sign-in forms plus "never save" entries, persistent cookies for common sites, Chrome's 11 built-in search engines; every secret is `v11` and random AES-sized bytes. Known gaps: no `-journal` files or other profile files (History, Preferences); `form_data` is NULL; Opera's layout (Default/ subfolder or not) is unverified; one Chrome version's schema is used for every browser in the category
- **M2 real-Mac run** (author's Mac, macOS 27.2.1, 2026-12-01, `sudo` from the Claude app's terminal, which has no Full Disk Access). `~/Developer` was created first so the `.env` decoy had a root. **Planted and verified**: Electrum, AWS, SSH and `.env` (4 decoys, 5 files, 4 directories). Every path was owned by the user with the expected modes and back-dated. `ssh-keygen` read the key; the Electrum wallet parsed. `list` showed all 9 paths intact, and `remove` removed all 9 with a clean residue check. Before and after snapshots of every affected folder were identical except folder mtimes (#81). **Failed**: Exodus and Brave. macOS refused to create their `~/Library/Application Support` folders (EPERM from TCC's app-data protection, which maps those folders to `com.electron.exodus` and `com.brave.Browser` even though neither app is installed; #80). The failure exposed a bug: the rollback left an empty `BraveSoftware/` folder and the CLI claimed nothing was left (#79, fixed). Not yet shown on a real Mac: the browser category and Exodus, pending #80
- **#91 (restart fix)**: macOS can give the data volume a new device number at each boot, so after a restart `remove` recognised nothing and orphaned the decoys. A planted file is now identified by inode plus birth time on whichever device holds its path; the recorded device number is only a record. Manifests from before the fix fall back to inode plus SHA-256, and anything that can't be confirmed is `unverified`: left on disk and kept in the manifest. **Verified across a restart** (Mac16,12, M4, macOS 27.2.1, 2026-12-23 to 2026-12-24, `scripts/restart-check.sh`): the device number went from 16777234 to 16777232, `list` showed all 20 planted paths intact, `remove` removed all 20, and none was left on disk
- **#80**: macOS 27 app-data protection, measured (ADR 0013). From Terminal.app with Full Disk Access, all five categories planted (Exodus and Edge included), listed intact, and were removed with a clean residue check. A process without Full Disk Access was refused on all 14 reads and listings of the Exodus and Edge decoys, yet `eslogger open` recorded the open from that process for every one. So app-data decoys still detect, and the stealer gets nothing. Spotlight (`mds`, `mdworker_shared`) opened every new decoy within ~2 s of planting, a measured false-positive source for M3. The CLI now explains EPERM ("run from a terminal with Full Disk Access"), and Exodus's bundle ID `com.electron.exodus` (named by `tccd`) is in the catalog
- **#81**: planting or removing no longer dates an existing folder. The writer records the access and modification times of every pre-existing folder before it first adds an entry (the home included, when it creates `~/.aws`) and puts them back, with nanoseconds, after planting and after a rollback. Remove does the same for folders it removes entries from. Times are set through the parent's descriptor without following symlinks, and a failure is reported. The change time (ctime) can't be set by anyone, so it still shows when Trapline touched a folder

**Closing run** (author's Mac, Apple M4, macOS 27.2.1, 2026-12-01). Everything ran in Terminal.app with Full Disk Access (ADR 0013), from `main` at `ccba16d`. Every step exited 0.
- **Plant**: all five categories, 6 decoys: Exodus (3 `.seco` files), Electrum, Vivaldi (picked at random from the browsers not installed; Chromium skipped as installed by its data folder), AWS credentials backup, SSH key and `.pub`, and `.env` in `~/Developer`. That's 12 files and 8 directories, and the self-check found all intact.
- **List**: every path intact. **Plant again**: planted nothing; every decoy was "already planted", and the other browsers were "not chosen, vivaldi is already planted".
- **Inspect** (as the user):
  - every file owned by the user, with the real apps' modes, and back-dated (Dec 2024 to Nov 2026)
  - the `.seco` files start with `SECO`
  - `file` identifies the Electrum wallet and Local State as JSON, and the SSH pair as an OpenSSH private key and an ED25519 public key
  - `/usr/bin/sqlite3` integrity check `ok` on all three browser databases, with page sizes 2048/4096/2048 as Chrome writes them. Login Data is 40960 bytes and Web Data 161792 bytes, the same sizes as Chrome 158's own files
- **Remove**: all 20 paths removed; the residue check found nothing.
- **Snapshots** of the home, `~/Library/Application Support`, and every folder the run could touch, taken before and after with access and modification times to the nanosecond: **identical**.

M2's definition of done is met: five categories planted on a real Mac, remove leaves nothing, re-running is idempotent, and the property tests pass (real formats, unique per install, no "trapline"). Known gaps carried forward are listed under each issue above (Electrum addresses not derived from the xpub, Chrome's other profile files, one Chrome version's schema for every browser, Opera's layout unverified).

**Passed on to M3**
- The measured inputs from M2: Spotlight's `mds` and `mdworker_shared` open every new decoy within ~2 s of planting and must be allowed by code-signing identity (ADR 0005, ADR 0013). The daemon must ignore its own opens. A stealer without Full Disk Access is still reported (#80)

## Decisions pending (the author's)

- Whether Trapline may freeze Apple's shells when they run a script (#126).
- Whether learning mode ends by itself or only suggests it (#171).
- Apple Developer Program membership (USD 99/yr): needed for a signed, notarized `.pkg` in M7, and for an Endpoint Security entitlement request later.

## Known issues

- Under heavy load, events arrive seconds late or not at all (#109).
- A stealer written as a shell script is noticed but usually not stopped (#126).
- On GitHub's small runners, freezes sometimes take over a second, because eslogger falls behind (#155).

## M4 status

**Plan:** #25 policy engine, #26 responder, #27 audit log, #28 unfreeze detection, #29 latency measurement, plus two found in #25: #100 notarization check and #101 invalidated signatures.

**Done**
- **#25**: `policy.Decide`, a pure function of the process, severity, notarization, mode and allowlist.
  - **Learning** alerts on everything not allowed and freezes unsigned, ad-hoc signed and not-notarized code. **Enforcing** freezes everything not allowed. A category with alert severity (`env`) never freezes in either mode.
  - **Interpreters.** Shells and interpreters can't be allowed, by signing ID or by cdhash, from any vendor or version.
  - **Fails closed** on a missing signing ID or cdhash, an all-zero cdhash, and an unknown mode or severity.
  - **Tests.** Table-driven, plus every process in the recorded fixtures. Coverage 98.8%, 19 deliberate bugs caught.
- **#101**: a process whose signature is no longer valid has no identity.
  - **Decoder** reads `codesigning_flags` (its absence is a decode error) and sets `signature_valid` from `CS_VALID`.
  - **Policy**: such a process matches no allowlist rule, is frozen in learning mode, and is never taken for one of Trapline's own, even if its PID is registered.
  - **Checked.** Every recorded process has the flag set, and so did all 862 processes readable on a Mac16,12 with macOS 27.2.1, so ordinary software isn't affected. 10 of 10 deliberate bugs caught.
  - **Not seen live.** A signed test program changed on disk was killed by macOS 27.2.1 before it could run on with the flag cleared, so that case rests on Apple's header and on tests
- **#100**: learning mode now freezes team-signed code that isn't notarized.
  - **`policy.DecideChecked`** asks only when the answer can change the action, for at most 2 s. A failure or timeout alerts, with the reason.
  - **The check** is on the running process (PID and pidversion) through Security.framework. `codesign -R` can't do this: on a running process it reports "requirement not met" for everything.
  - **App Store apps** count as notarized; they aren't, so Word's widget would have been frozen.
  - **Online lookup.** 35 of 43 team-signed command-line programs on the test Mac looked un-notarized offline. For 31 of them Apple had a ticket, so an offline "no" is followed by one online lookup.
  - **Cost.** About 2 ms offline, 0.3–0.4 s when Apple is asked ([performance.md](docs/performance.md))
- **#26**: the responder freezes, resumes and kills (`internal/respond`, `darwin.Control`). The daemon calls it (#31).
  - **Right process or nothing.** The PID and pidversion are checked before every action, and again after `pid_suspend`, which takes only a PID.
  - **Confirmed.** A freeze counts once the task's suspend count shows it (the state in `ps` doesn't change), a kill once the process is gone.
  - **Protected.** PID 0 and 1, Trapline's own processes and 29 critical Apple services are never frozen or killed.
  - **Freeze scope.** The offender, then its ancestors up to the first platform binary or allowed program, each judged by the policy.
  - **Live as root** (`make e2e-respond`) on macOS 27.2.1 with SIP enabled, and on the macOS 26 and 15 runners: `pid_suspend` froze the process, SIGCONT didn't wake it, resume did, and kill worked while frozen. Coverage 94.9%, 32 deliberate bugs caught
- **#27**: the audit log (`internal/audit`) and `trapline logs`. The daemon writes it (#31).
  - **One line per detection and per action**, each readable on its own and flushed to disk before `Append` returns: 3.8 ms per record on the M4 ([performance.md](docs/performance.md)), so the daemon must freeze before it logs.
  - **Crash test.** The writer is killed with SIGKILL, once halfway through a record and five times at other moments. Every record it had reported as written was read back, and the log could be continued.
  - **Rotation** at 10 MB with 5 older files. An interrupted or failed rotation loses nothing, and a log that was moved or deleted is started again.
  - **`trapline logs`** filters by time, decoy and process, and escapes hostile file names. `--json` prints the lines as they are, for `jq`.
  - 50 deliberate bugs caught; tests were added for the ones earlier runs missed.
  - **Review before the PR** found that a rotation whose directory flush kept failing wiped the whole log. Fixed, with a test that fails every flush
- **#28**: waking a process Trapline froze is an incident (threat model T3).
  - **What counts**: SIGCONT and `pid_resume` from anyone but Trapline, sent after the freeze. An unknown kind of `proc_suspend_resume` counts too.
  - **Frozen again** if the attempt worked, for every attempt and before deduplication, with a second look 20 ms later because an event can arrive before its effect.
  - **Watched until it's let go or gone**, also when a freeze or resume fails.
  - **Against the sender**: category `tamper`, tied to the first incident, then the normal policy and freeze. One incident per sender and frozen process within the dedupe window
  - **Review before the PR** found six problems, among them that one failed freeze ended the watch and that attempts during a freeze were missed. All fixed, with tests. 34 deliberate bugs caught
- **#29**: `trapline debug measure-freeze` measures from the kernel's timestamp on an open to the process being confirmed frozen, through the real pipeline.
  - **Measured** on the author's Mac ([performance.md](docs/performance.md#freeze-latency-m4-29)): on a quiet Mac, median 199.0 ms and at most 258.1 ms over 1,000 trials. Busier, the median falls (8.8 ms at 9,582 eslogger lines/s) and a tail of 1–4 s appears. Every frozen process had already read the file.
  - **Found:** in the busiest run 32 of 1,000 opens had no event within 5 s, and nothing reported it (#109).
  - **Took three tries** to find the Mac quiet: other software was busy in the first run, and System Settings was scanning the disk in the second. The line rate in the report gave both away

## M3 status

**Plan:** #21 matcher and dedupe, #23 default allowlist and own-process filter (Spotlight is a measured case, ADR 0013), #22 enrichment and ancestry, then #24, the edge-case matrix from fixtures and live (hard links, rename-then-open, Finder copy, `cat`, Python `open()`, `ditto`/zip of the parent folder, QuickLook). Done when every case is detected from replayed fixtures and live, and Spotlight indexing a fresh bait produces no alert.

**Done**
- **#21**: `internal/detect`, which is platform-neutral and in `make portable`.
  - **Matcher.** Path and `(dev, inode)` indexes are built from the manifest's files. Every operation maps to a kind (read, write, remove, move, copy, replace), from either side of a two-path operation. Copies, moves and swaps of a bait become tracked derivatives (capped at 4096), and their paths are returned for the prefilter.
  - **Deduper.** One incident per (pid, pidversion, planted bait) per window, timed by event timestamps; earlier-stamped events in a burst join it.
  - **Tests.** An end-to-end test uses a recorded macOS 27.2.1 `clone`: the prefilter drops an open of the copy until the matcher's output becomes a needle, and keeps it after. Coverage is 97.5%, and seven deliberate bugs were each caught
- **#23**: `internal/policy` allowlist and own-process filter, platform-neutral and in `make portable`.
  - **Rules.** `{signing_id, platform_binary}`, `{signing_id, team_id}` or `{cdhash}`, validated; a path, a name or a bare signing ID never matches (ADR 0005).
  - **Defaults.** Spotlight (5 processes), Time Machine (2), QuickLook thumbnails (2), iCloud Drive, File Provider and CloudKit. Each signing ID was read with `codesign -dv` on macOS 27.2.1, and all are platform binaries. QuickLook's spacebar preview is deliberately not allowed: it renders a decoy because someone asked, and M3 lists it as a case to detect.
  - **Self filter.** PID with pidversion, signing ID with team ID (from M7), or the exact cdhash for unsigned and ad-hoc builds.
  - **Tests.** Every process in the recorded fixtures (cat, cp, python3, Gatekeeper, ad-hoc test binaries) is checked to be not allowed. Coverage 97.8%, six deliberate bugs caught. Noted for #24: `syspolicyd` and XProtect open many files on macOS 27 and stay off the list unless the live matrix shows them touching baits
- **#22**: enrichment. `detect.Enricher` builds the incident (DESIGN §4): bait and origin, kind and operation, the process with its identity from the event, the responsible process, and the ancestry.
  - **Walk.** Parents are looked up at detection time and the walk stops at launchd, an exited parent (recorded as exited), or a reused PID: a "parent" that started after its child isn't blamed. Bounded and cycle-safe.
  - **macOS.** `darwin.ProcessTable` uses `sysctl` (no cgo).
  - **Live on the author's Mac.** The walk from the test binary reached launchd through 6 ancestors, each alive and older than its child, and an exited process reads as exited. Fake-table tests cover the stealer shape (osascript under an unsigned app), an exited dropper, PID reuse, cycles, depth and lookup errors. `internal/detect` coverage is 98%+
- **#24**: the edge-case matrix, recorded live and replayed in CI ([testdata/scenarios](testdata/scenarios/README.md)). `scripts/record-scenarios.sh` planted all five categories on the author's Mac (M4, macOS 27.2.1, Terminal.app with Full Disk Access) and touched them one way per case under eslogger. `TestEdgeCaseMatrixFromRecordings` replays the scrubbed recording through prefilter, decoder, matcher, own-process filter, default allowlist and dedupe.
  - **Cases.** Every case raises an alert of the right kind on the right decoy, from the right process: `cat`, Python `open()`, hard link then read, rename then read, `cp -c` clone, `copyfile(2)`, `ditto` and `zip` of the parent folder, QuickLook preview via `qlmanage`, truncate, unlink.
  - **Planting.** No alerts. Spotlight opened every new bait (14 opens, allowed) and Trapline's 24 opens were recognised as its own by cdhash.
  - **Found on the way.** Go's linker signs ad-hoc builds with the identifier `a.out`, so only the cdhash identifies a dev build. `codesign -dv` doesn't print the cdhash; `-dvvv` does. `cp -c` reads before cloning, so dedupe makes one incident.
  - **Not covered.** A Finder spacebar preview, which renders in `QuickLookUIService`, isn't recorded. The 24-hour measurement of who touches the bait folders moved to #89
- **#89**: 24 hours of ordinary use on the author's Mac. One program touched a decoy: a Chromium-family browser read two files of the Opera profile, once. Enforcing mode would have frozen it ([results](docs/performance.md#who-touches-the-decoys-in-a-day-m3-89))

## M8 status

- **#148** (part of #49): decoys for Google Cloud (a service account key in `~/.gcp`) and Azure (an old copy of the CLI's folder). They can't go where those tools read, so a program that looks only there won't touch them. Not yet planted on a real Mac, nor watched for a day for other programs touching them
- **#150** (part of #49): documents in `~/Downloads`: a Chrome password export, GitHub recovery codes and a KeePass database. They raise an alert and never freeze, because people open such files themselves. Not yet planted on a real Mac
- **#154** (part of #49): Discord and Telegram Desktop sessions, each only if that app isn't installed. Not yet planted on a real Mac
- **#163** (part of #49): a MetaMask vault in the browser decoy, in the layout MetaMask used at the decoy's date. Not checked against a real MetaMask, nor planted on a real Mac
- **#165** (part of #49): a Firefox profile with saved logins and cookies, only if Firefox isn't installed. Built from a recording of Firefox 162 on a GitHub runner. Not yet planted on a real Mac

## M6 status

**Done**
- **#43**: alerts can also go to ntfy, Discord or any JSON webhook (`internal/notify`), with user names removed. Tested against local TLS servers, not yet against the real services
- **#141** (part of #42): `trapline learning report` lists the programs that touched decoys, by code signature, with advice on each. Not yet run on a real week of learning mode. Allowing from the report waits for #33
- **#39**: [ADR 0008](docs/adr/0008-alert-ui-osascript-first-then-a-swift-helper.md): alerts through osascript first, then a small Swift helper app that only draws
- **#40**: `trapline agent` shows alerts as notifications; `install` starts it and `uninstall` removes it.
  - **Live on GitHub's runners** (`scripts/e2e-install.sh`): the agent starts, five touched decoys each give a notification in under a second, killing the agent is recorded and launchd starts a new one. Seen on the screen of a real Mac on 2026-12-31
- **#146**: the agent says on the screen when Trapline has stopped protecting this Mac for a minute (no Full Disk Access, no file events, no decoys, no daemon), and when it's back. Not yet seen on a real screen

## M5.5 status

- **#161** (part of #155): Trapline no longer asks eslogger for `close` events, more than half of its output (ADR 0014)
- **#38**: two simulated stealers, one compiled and one a shell script, run on GitHub's runners without Trapline and then with it enforcing (`test/e2e`, `scripts/e2e-stealer.sh`). Every one was noticed.
  - **Compiled**: frozen before the zip in all 15 trials with 200 documents to copy, but in only 6 of 15 in an almost empty home. The other nine uploaded everything within 62 ms.
  - **Shell script**: stopped in 2 of 30 trials, because Trapline doesn't freeze Apple's `bash`. To be decided (#126).
  - **Found on the way**: a process that was exiting was recorded as a failed freeze (#127, own PR).

## M5 status

**Done**
- **#180**: a decoy that is swapped with another file is watched under its new name, and the copies of decoys stay watched after the daemon restarts (`copies.json`, which only root can read)
- **#178**: moving or cloning a folder with decoys in it is a touch of those decoys. Before, macOS's one event about the folder went unnoticed. A decoy that was moved is found again when the daemon starts, by its inode and birth time. The rest of tamper detection is #51
- **#117**: the daemon's own log is limited like the audit log, 10 MB with 5 older files (`internal/logfile`). The daemon points its standard error at the new file, so a panic still ends up in the log
- **#121**: `trapline status` says PROTECTED or NOT PROTECTED and why, without root; `--json` for scripts
- **#34**: `trapline doctor` says why Trapline isn't protecting the Mac and how to fix it, including Full Disk Access that was granted to an older build
- **#32**: `sudo trapline install` and `uninstall` (`internal/install`).
  - **Only root can change what runs as root**: every folder on the way is checked, and the program is a copy.
  - **Says what is missing** after installing: Full Disk Access, or decoys.
  - **Uninstall** removes the decoys first, checks every path, and keeps the manifest if a decoy is left.
  - **Live on GitHub's runners** (`scripts/e2e-install.sh`): install, kill the daemon, update, uninstall, then a scan for leftovers. On a real Mac on 2026-12-30: it started by itself after a restart, and uninstalling left nothing
- **#113**: a restarted daemon remembers which processes it froze, from the audit log, so waking one is still noticed
- **#33, first part**: `sudo trapline resume <incident>` and `sudo trapline kill <incident>`.
  - **They take an incident, not a PID**, and reach only the process that touched the decoy and those frozen for it. PID and pidversion are checked again.
  - **Only root may ask**, and the daemon checks it. `status` still works without `sudo`.
  - **In the audit log** with `requested: true`, so a restarted daemon knows that the process was let go.
  - **Live**: the daemon's live test now resumes and ends the process it froze. Not run on a real Mac yet
  - **Still to come**: `trapline allow`
- **#31**: `trapline daemon` (`internal/daemon`) connects everything: a touched decoy is now noticed, its process frozen, and both recorded.
  - **Freeze first**, then the log. Eight workers, so one slow check with Apple delays nobody else.
  - **Found while connecting it**: a decoy copied and then opened within one eslogger batch went unseen, because lines were filtered ahead of the matching. Each event is now matched before the next line is read.
  - **New decoys** are watched within about 2 s, without a restart.
  - **Tests**: the attacks recorded on macOS 27.2.1 run through every stage into a real audit log; a full queue, a panic, a failing log and a slow shutdown each have one. `make e2e-daemon` runs the real thing as root
- **#30**: the daemon's socket (`internal/ipc`). Served by the daemon (#31).
  - **Who is asking** comes from the kernel, and what they may do is looked up for every request, so a user who loses admin rights or the console loses access at once.
  - **Fails closed**: a method that doesn't say what it needs is a change, and a failed lookup is no access.
  - **Tests**: the real socket on macOS, every refusal, and a fuzz test (627,044 inputs in 40 s, no failure). Coverage 94.2%, 32 deliberate bugs caught.
  - **Changes need root** since #33 ([ADR 0015](docs/adr/0015-only-root-may-change-anything.md)): most Mac users are admins, so malware running as one could have asked for a change (threat T17)
