# Performance

Every number here comes from a command that was run, with its output, the machine and the method (AGENTS.md never-do #7). Sections are added as milestones land; nothing is estimated.

## Live measurements on a real Mac (M1, #10)

### Method

- **Machine:** Mac16,12, Apple M4 (10 cores), 16 GB, macOS 27.2.1 (26B131), **SIP enabled**. Trapline c230c10, Go 1.27.4. Measured 2026-11-29, about 23:00 local time, with the usual desktop apps open.
- **Tool:** `trapline debug measure` (`internal/measure`), run as root from a terminal with Full Disk Access. For each run it:
  1. runs the live eslogger source for 30 s with every line decoded (`decode-all`), counting eslogger's lines and sampling CPU before and after: Trapline's own with `getrusage(RUSAGE_SELF)` (user + system), eslogger's with `ps -o cputime`;
  2. repeats that for 30 s with the prefilter, as Trapline runs;
  3. opens a probe file 1,000 times from its own process, about 20 ms apart (jittered ±50%), waiting for each open's event before the next. Each delay is measured from the event's kernel timestamp to the decoded event arriving in Trapline.
- **Load:** the busy run adds a separate process opening and reading system files at 2,000 opens/s (`--load-rate 2000`), so its CPU isn't counted as Trapline's.
- **Raw reports:** [`measurements/2026-11-29-m4-idle.json`](measurements/2026-11-29-m4-idle.json) and [`measurements/2026-11-29-m4-load2000.json`](measurements/2026-11-29-m4-load2000.json).
- **One run each.** The two idle 30-second windows, back to back, saw 323 and 80 lines/s, so treat idle rates as an order of magnitude. Repeated runs come with the dogfood week (M5.5).

```bash
sudo ./bin/trapline debug measure --out idle.json
```

```bash
sudo ./bin/trapline debug measure --load-rate 2000 --out busy.json
```

### Event rate and CPU

CPU is per cent of one core over the 30 s window.

| Run | Lines/s (system-wide) | Lines decoded | Trapline CPU | eslogger CPU |
|---|---|---|---|---|
| Idle, decode every line | 323 (9,693 in 30 s) | 100% | 1.89% (566 ms) | 4.27% (1,280 ms) |
| Idle, prefilter | 80 (2,413 in 30 s) | 2.98% | 0.29% (88 ms) | 1.43% (430 ms) |
| Busy, decode every line | 4,203 (126,092 in 30 s) | 100% | 14.85% (4,456 ms) | 40.67% (12,200 ms) |
| Busy, prefilter | 4,187 (125,617 in 30 s) | 0.09% | **7.50%** (2,250 ms) | **40.37%** (12,110 ms) |

- **The prefilter halves Trapline's CPU under load** (14.85% → 7.50%) by decoding 0.09% of lines instead of all of them. At idle the share kept is higher (2.98%), because the always-kept process events are a larger part of a small total.
- **eslogger is the dominant cost: about 40% of a core at 4,200 lines/s**, the same with or without the prefilter, because it serialises every open and close on the system to JSON before Trapline sees anything. Trapline can't reduce that; a native Endpoint Security client with kernel-side path muting would (ADR 0002, ADR 0011).
- **Unexplained gap:** live, Trapline costs about 18 µs per line with the prefilter (2,250 ms / 125,617 lines), where the replay benchmark below measured 2.2 µs. The benchmark reads from memory on whatever core the scheduler picks; the live source reads a pipe in a root process. Pipe reads, scheduling on efficiency cores and Go runtime overhead are all plausible; none is proven. To be profiled in M5, when the daemon exists (#66).

### Delivery latency

From the kernel's timestamp on an open to the decoded event arriving in Trapline, 1,000 opens per run, none missed:

| Run | min | p50 | p90 | p95 | p99 | max |
|---|---|---|---|---|---|---|
| Idle | 2.3 ms | **252.1 ms** | 252.2 ms | 252.2 ms | 252.4 ms | 265.0 ms |
| Busy (2,000 opens/s) | 0.6 ms | **6.8 ms** | 11.0 ms | 11.6 ms | 12.7 ms | 25.2 ms |

**On an idle Mac almost every event waits about 252 ms; under load, about 7 ms.** That fits eslogger flushing its output 250 ms after the first unflushed write, or sooner when its buffer fills: when traffic is light, each event waits the full timer; when it's heavy, the buffer fills in milliseconds. The #3 spike saw the same ceiling (max 252 ms). Consequences:

- Detection is *slowest* on a quiet machine. A stealer that touches many files generates the traffic that speeds its own detection.
- Every freeze happens at least this long after the open, before Trapline does anything itself. For the whole time from open to frozen, see [Freeze latency](#freeze-latency-m4-29).
- Running eslogger under a pty didn't help in the spike (ADR 0010). Ideas for shortening the idle delay without the native client are tracked in #65.

## Freeze latency (M4, #29)

**On a quiet Mac, half the processes were frozen within 200 ms of the open and all 1,000 within 260 ms.** On a busy one it's often faster, but the slowest took seconds, and in the busiest run 32 of 1,000 weren't frozen at all.

### Method

`trapline debug measure-freeze` measures from the kernel's timestamp on an open to the moment the process that made it is confirmed frozen. It runs its trials (1,000 by default) one after another. In each one:

1. The tool starts a shell process, which waits. It records the process's PID and pidversion, then pauses for 300 ms on average (jittered ±50%).
2. The process opens and reads a probe file in a temporary directory the tool made. The file isn't a decoy and isn't in a decoy's location. The process then reports what it read and waits.
3. The event takes the path a detection takes: eslogger, the prefilter, the decoder, the matcher, the enricher (with its parent-process lookups), the policy in enforcing mode, and the responder, which freezes the process and confirms that it stopped. The latency is the responder's confirmation time minus the event's kernel time.
4. The tool kills the process and waits for it to go.

- **Every trial is reported.** The report counts the processes frozen (by `pid_suspend` or by `SIGSTOP`), those that exited before the freeze, those whose event didn't arrive within 5 s, and failures with their reasons. The percentiles cover the frozen ones only, so read them together with those counts.
- **Reading before the freeze.** The report counts how many processes had already reported the file's content when they were frozen. Endpoint Security's NOTIFY events can't hold an open back, so a freeze comes after the open. A process that had read the content but not yet reported it isn't counted, so the true number can be higher.
- **Why the pause.** eslogger delivers in batches (see [Delivery latency](#delivery-latency)). Starting, freezing and killing a process causes events too, and an open right after them could go out with their batch and look faster than it is. The pause makes a run long: the pauses alone add up to five minutes for 1,000 trials.
- **Load.** `--load-rate 2000` adds the same separate process as above. The report includes eslogger's line rate during the run, which shows whether the load was really there.
- **Not covered:**
  - Learning mode's [notarization check](#notarization-check-m4-100), which runs before the freeze for some programs.
  - The daemon, which runs the same stages with a queue between detecting and freezing.
  - Freezing the offender's ancestors, which happens after the offender itself is frozen.
  - Processes that are busy, or that exit straight after reading. The test process waits after its read.

```bash
sudo ./bin/trapline debug measure-freeze --trials 1000 --out freeze-idle.json
```

```bash
sudo ./bin/trapline debug measure-freeze --trials 1000 --load-rate 2000 --out freeze-busy.json
```

### Results

Mac16,12 (Apple M4, 10 cores, 16 GB), macOS 27.2.1 (26B131), SIP enabled, on 2026-12-26 and 2026-12-28. Every freeze was done by `pid_suspend`; none failed, and no process exited first.

| Run | eslogger lines/s | Frozen | min | p50 | p90 | p95 | p99 | max |
|---|---|---|---|---|---|---|---|---|
| **Quiet Mac** | 241 | 1,000 of 1,000 | 2.8 ms | **199.0 ms** | 254.2 ms | 254.4 ms | 254.8 ms | 258.1 ms |
| Quiet Mac, trial run | 155 | 20 of 20 | 10.5 ms | **171.6 ms** | 253.9 ms | 254.2 ms | 254.2 ms | 254.2 ms |
| No added load, but other software busy | 3,121 | 1,000 of 1,000 | 2.3 ms | **82.9 ms** | 254.2 ms | 254.6 ms | 983.7 ms | 1,761.6 ms |
| No added load, but macOS scanning the disk for System Settings' Storage page | 5,773 | 1,000 of 1,000 | 2.4 ms | **55.0 ms** | 242.4 ms | 254.1 ms | 774.7 ms | 1,008.1 ms |
| 2,000 added opens/s, and other software busy | 9,582 | **968 of 1,000** | 1.3 ms | **8.8 ms** | 22.4 ms | 200.6 ms | 1,900.3 ms | 4,109.0 ms |

- **Every frozen process had already read the file** (3,988 of 3,988). A freeze limits what a process does next; it doesn't stop it from reading the decoy.
- **eslogger's delay is most of it.** On a quiet Mac 409 of 1,000 freezes took between 250 and 260 ms, which is its 250 ms buffer timer plus a few milliseconds ([Delivery latency](#delivery-latency)).
- **32 of 1,000 processes weren't frozen in the busiest run**, because their event didn't arrive within 5 s. The run can't say whether those events came later or never. The tool has since learned to tell (`late_ns`). Tracked in #109.
- **The slow tail** (p99 of 0.8–1.9 s) appeared in all three busy runs and not on the quiet Mac, where nothing took longer than 259 ms. In the run during the disk scan, the 39 freezes over 260 ms came in three bursts. Falling behind with a backlog would explain that, but it isn't proven.
- **Not a controlled comparison.** The other software (parallel builds and tests of another project) changed during the runs of 2026-12-26, so the difference between the rows isn't due to `--load-rate` alone.

## Prefilter (M1, #8)

The prefilter decides from an eslogger line's raw bytes whether it can concern a bait, so only those lines are decoded. The decision it records is in [ADR 0011](adr/0011-prefilter-single-pass-name-field-scan.md).

### Method

- **Traffic:** 10 s of unfiltered, system-wide eslogger output for all 11 subscribed events, recorded on GitHub's runners by the **Record eslogger fixtures** workflow (`scripts/record-traffic.sh`), run [46276157499](https://github.com/Mmolokii/trapline/actions/runs/46276157499), 2026-11-29. The recordings are artifacts, not committed (large, and full of runner paths).

  | Recording | Lines | Mean line | Lines/s | Composition |
  |---|---|---|---|---|
  | macOS 26.7.2 runner | 14,470 | 1,965 bytes | 1,447 | 8,140 close, 6,149 open, 133 signal, 30 proc_suspend_resume, … |
  | macOS 15.8.2 runner | 23,949 | 1,997 bytes | 2,395 | 13,985 close, 9,880 open, 71 signal, … |

- **Names watched:** 10, 50 or 200 plausible bait names (`baitNames` in the benchmark: real decoy names such as `seed.seco`, `Login Data`, `credentials.bak`, then generated ones). None occur in the traffic, as for real baits.
- **Machine:** Apple M4 (10 cores), 16 GB, macOS 27.2.1, Go 1.27.4.
- **Runs:** `go test -bench`, 5 repetitions each (`-count=5`); the median is reported, with the range across the 5 in brackets. `PrefilterKeep` and `DecodeEveryLine` are per line (`-benchtime=1s`); `ReplayPipeline` replays the whole recording through `source/replay` (read, prefilter, decode, deliver) and reports ns per line (`-benchtime=3x`).

```bash
TRAPLINE_TRAFFIC=/path/to/traffic.jsonl.gz go test -run '^$' -bench 'PrefilterKeep|DecodeEveryLine' -benchtime=1s -count=5 ./internal/source/eslogger/
```

```bash
TRAPLINE_TRAFFIC=/path/to/traffic.jsonl.gz go test -run '^$' -bench ReplayPipeline -benchtime=3x -count=5 ./internal/source/eslogger/
```

### First version: `bytes.Contains` per name

As planned (BUILD_PROMPT §0.14), the first prefilter ran `bytes.Contains(line, name)` for each watched name.

| ns per line | macOS 26 traffic | macOS 15 traffic |
|---|---|---|
| Decode every line (no prefilter) | 8,500 [8,474–8,527] | 8,619 [8,533–9,437] |
| Loop, 10 names | 4,811 [4,786–4,842] | 4,833 [4,791–4,894] |
| Loop, 50 names | **9,715** [9,645–9,829] | **9,337** [9,307–9,430] |
| Loop, 200 names | 27,460 [27,220–27,640] | 25,470 [25,400–25,610] |
| Pipeline, no prefilter | 11,230 [11,200–11,280] | 11,290 [11,250–11,400] |
| Pipeline, loop with 50 names | 10,740 [10,680–11,360] | 10,020 [10,000–10,040] |

Each `bytes.Contains` scans the whole ~2 KB line, so the cost grows with the number of names: at 50 it costs more than decoding every line, and the pipeline barely improves. Rejected.

### Chosen: one pass over name fields, hash lookup

One pass finds every JSON string value whose key can hold a file name (`path`, `filename`, `target_filename`, `target_name`), takes the text after its last `/`, and looks it up in a hash set. Process events are recognised by their `event_type` number.

| ns per line | macOS 26 traffic | macOS 15 traffic |
|---|---|---|
| Decode every line (no prefilter) | 8,525 [8,500–8,571] | 8,503 [8,461–8,558] |
| Single pass, 10 names | 1,741 [1,724–1,754] | 1,946 [1,940–1,960] |
| Single pass, 50 names | 1,779 [1,761–1,822] | 1,954 [1,952–1,971] |
| Single pass, 200 names | 1,776 [1,764–1,801] | 1,952 [1,943–1,959] |
| Single pass, ASCII case folding, 50 names | 1,792 [1,789–1,807] | 1,967 [1,961–1,975] |
| **Pipeline, no prefilter** | **11,280** [11,170–11,300] | **11,290** [11,190–11,300] |
| **Pipeline, single pass, 50 names** | **2,178** [2,155–2,188] | **2,164** [2,149–2,178] |
| Pipeline, single pass with folding, 50 names | 2,175 [2,168–2,185] | 2,155 [2,148–2,216] |

| Lines kept (any configuration) | macOS 26 traffic | macOS 15 traffic |
|---|---|---|
| Share of lines decoded | 1.13% | 0.30% |
| Events delivered from the whole recording | 133 | 71 |

What this shows:
- **Cost doesn't depend on the number of names** (10 → 200: within 2%).
- **The whole pipeline is 5.2× cheaper per line** with the prefilter, on both recordings.
- **Case folding costs about 1%**, so it's on by default: it closes the case-variant question below at no real cost.
- **Kept lines are the always-kept process events** (`signal`, `proc_suspend_resume`), which is why the share differs between the recordings.
- **Derived, not measured:** at the recorded rates (1,447 and 2,395 lines/s), 2.2 µs per line is about 0.3–0.5% of one M4 core. Real daemon CPU on a real Mac is measured in #10 and the dogfood week (M5.5).

### Correctness checks

- Property tests (`prefilter_test.go`): random names containing every character eslogger escapes (`"`, `\`, control characters), mixed case and multi-byte UTF-8, in eslogger's escaped-slash form and plain JSON. A line that decodes to an event on a watched name is never dropped (8,000 cases per run).
- The same property over all three committed fixture sets, and over both traffic recordings (`TestPropertyOnRecordedTraffic`, run with `TRAPLINE_TRAFFIC`): 200 names drawn uniformly from the recording's distinct names; no event on a watched name was dropped. On the macOS 15 recording, 6,277 lines had to be kept and 6,353 were. The extras are lines where a process's own executable path also matched, which costs a decode, never a detection.

### Case variants

APFS is usually case-insensitive. On both runners, a file created as `Mixed-Case.dat` and opened as `mixed-case.dat` was reported with the on-disk spelling `Mixed-Case.dat` (fixtures from run 46276157499). That was a warm lookup (the file had just been created); whether a cold lookup through a different spelling reports the same isn't proven. Folding costs about 1%, so the prefilter folds ASCII case by default rather than rely on it.

## Who touches the decoys in a day (M3, #89)

- **Machine:** the author's Mac16,12, Apple M4, macOS 27.2.1, in ordinary use, with Terminal.app holding Full Disk Access. From 2026-12-26 19:48 to 2026-12-27 19:48 UTC: awake for 19.7 of the 24 hours.
- **Method:** `scripts/measure-bait-touches.sh` plants all five categories (12 files), waits until a test read has been captured, then records every event on those files with `trapline debug events`. The raw capture is deleted after it is summed up.

| Decoy | Files | Touched by | Opens |
|---|---|---|---|
| Opera profile | `Local State`, `Web Data` | a Chromium-family browser (signed by its developer's team and notarized) | 1 each, for reading, within 1 ms, at 08:18 UTC |
| Opera profile | `Login Data`, `Cookies` | nobody | 0 |
| Exodus, Electrum, AWS, SSH and `.env` | all 8 | nobody | 0 |

- **The default allowlist** matched nothing in this window. Spotlight opens new decoys within about 2 s of planting (#80), before the window starts, and didn't come back to them.
- **What would have alerted:** that browser, once. In learning mode Trapline alerts on it and leaves it running, because it is notarized. In enforcing mode it would have **frozen the browser**.
- **Not known:** why it read them. It opened neither the saved logins nor the cookies. Browsers look for other browsers' profiles to offer an import, which fits, but wasn't confirmed.
- **No change to the default allowlist.** Reading another browser's profile is what a stealer does, so it isn't something to allow for everyone.
- **Limits:** one Mac, one day, and one browser decoy of the five that Trapline picks from. No Time Machine or other backup run was confirmed in the window, and other people's apps will differ.

```bash
scripts/measure-bait-touches.sh 24
```

## Notarization check (M4, #100)

In learning mode, a team-signed program that touches a bait is checked for notarization before Trapline decides between alerting and freezing. The program keeps running meanwhile. Measured 2026-12-26 on the machine above (Mac16,12, Apple M4, macOS 27.2.1, 26B131), Go 1.27.5, with the usual desktop apps open.

| Case | Time | Sample |
|---|---|---|
| Offline check | p50 1.5 ms, p95 2.0 ms, max 4.2 ms | 532 running processes, once each |
| Notarized, ticket not on this Mac yet (asks Apple) | 331 and 326 ms | `vbc` and `createdump`, first check |
| The same, checked again | 3.3 and 3.3 ms | |
| Not notarized (asks Apple every time) | 64 and 311 ms, then 30 and 44 ms | `vsdbg` and `vsdbg-ui`, twice each |

- The online lookup alone, `codesign --verify --check-notarization` on 25 notarized command-line programs, took 0.30 to 0.42 s, median 0.32 s. It depends on the network; `policy.NotarizationTimeout` stops waiting after 2 s.
- The offline row comes from a test that checks every process of the current user:

```bash
go test ./internal/platform/darwin -v -run TestCheckRunningApps
```

## Audit log append (M4, #27)

- **Machine:** Mac16,12, Apple M4, macOS 27.2.1, internal SSD. Measured 2026-12-26 with the 24-hour bait-touch recording (#89) running.
- **Method:** appends one detection record at a time, 500 per run, 5 runs. Each `Append` checks that the log is still at its path, encodes the record, writes it and flushes it with `F_FULLFSYNC` (Go's `File.Sync` on macOS), which waits for the drive itself.

```bash
go test -run '^$' -bench Append -benchtime 500x -count 5 ./internal/audit
```

| | Mean per record, 5 runs |
|---|---|
| `Append` | 3.74–3.80 ms |

A freeze must therefore not wait for the log: the daemon (M5) freezes first and records the detection afterwards.

## Simulated stealers (M5.5, #38)

Two harmless stealers copy browser profiles, wallets, keys, `.env` files and documents, in that order, then zip the copies and upload the zip to the same machine. One is a compiled program (`test/e2e/stealer`), the other a shell script that uses `cp`, `ditto` and `nc` (`test/e2e/stealer.sh`). Neither pauses on purpose.

### Method

- **Machines:** GitHub's `macos-15` (15.8.3, 24H241) and `macos-26` (26.7.3, 25G342) runners, with SIP disabled. Measured 2026-12-27 in three runs: [1](https://github.com/Mmolokii/trapline/actions/runs/52030485041) (`macos-26` only), [2](https://github.com/Mmolokii/trapline/actions/runs/52031368853) and [3](https://github.com/Mmolokii/trapline/actions/runs/52034995925).
- **Setup:** `scripts/e2e-stealer.sh` plants the decoys and runs both stealers with nothing watching: both upload everything. Then it installs Trapline, sets it to enforcing, and runs each three times in the runner's almost empty home and three times with 200 documents of 1 MB to copy as well.
- **Times** are from the stealer's first step. A stealer counts as stopped if it never started to zip.
- **A fault in the first run:** the test's own listener hung up early, so most of the script's upload was lost. How far each stealer got isn't affected.
- **Not a real Mac.** This hasn't been repeated on one.

### Results

Stopped before the zip:

| Stealer | Home | macOS 26, run 1 | macOS 15, run 2 | macOS 26, run 2 | macOS 15, run 3 | macOS 26, run 3 | Total |
|---|---|---|---|---|---|---|---|
| Compiled | 200 documents | 3 of 3 | 3 of 3 | 3 of 3 | 3 of 3 | 3 of 3 | **15 of 15** |
| Compiled | almost empty | 3 of 3 | 3 of 3 | 0 of 3 | 0 of 3 | 0 of 3 | **6 of 15** |
| Shell script | 200 documents | 1 of 3 | 1 of 3 | 0 of 3 | 0 of 3 | 0 of 3 | **2 of 15** |
| Shell script | almost empty | 0 of 3 | 0 of 3 | 0 of 3 | 0 of 3 | 0 of 3 | **0 of 15** |

Every stealer was noticed: 60 of 60.

- **It is a race.** Trapline froze the compiled stealer 20 to 164 ms after it touched its first decoy. The nine that got away started to zip after 35 to 55 ms and had uploaded everything after 40 to 62 ms. The freeze never undoes what was already copied: up to 119 files in the trials that were stopped.
- **There are two groups.** In the first two columns the stealer touched a decoy 2 to 6 ms after starting and was frozen 20 to 32 ms after that. In the other three it touched its first decoy after 10 to 30 ms and, where it was stopped, was frozen 118 to 164 ms after that. The browser decoy is picked at random: it was Opera's and Chromium's in the first two columns, and Brave's, one folder deeper, in the other three. Why the freeze is slower in the second group isn't known.
- **A shell script is usually not stopped.** Each `cp` has exited by the time its event arrives, and Trapline never freezes Apple's `bash`. In the two trials that stopped, a `cp` was still running and was frozen, so the script waited for it (#126).

**Sometimes much slower (#155):** on 2027-01-01 a compiled stealer with 200 documents was usually frozen 15 to 240 ms after it started, but now and then only after 270 to 1,371 ms, on both macOS versions. Two runs on `main` failed for that reason: in [one](https://github.com/Mmolokii/trapline/actions/runs/53101651497) the zip was finished but not uploaded (1,371 ms), in [the other](https://github.com/Mmolokii/trapline/actions/runs/53106682059) it had been started (573 ms). In [a third run](https://github.com/Mmolokii/trapline/actions/runs/53102041303), records reached the log more than a second after three stealers had finished (#152). Why isn't known. The test now reports how much of each freeze was spent on delivering the event, on deciding and on the freeze itself.

CI fails if a stealer goes unnoticed for 10 s after it ends, or if the compiled one starts to zip when it has documents to copy. The other results are only reported.

## Without close events (M5.5, #161)

**Without `close` events, eslogger wrote 34 to 74% fewer lines, and the 99th percentile of its delay on `open` events was lower in all six pairs of rounds.** This led to [ADR 0014](adr/0014-do-not-subscribe-to-close-events.md).

### Method

- **Machines:** GitHub's `macos-15` and `macos-26` runners (3 cores), 2027-01-01, [run 53122617715](https://github.com/Mmolokii/trapline/actions/runs/53122617715). Trapline wasn't installed.
- **Six rounds of 24 s on each,** alternating between all 11 events and the same without `close`. In each, the compiled stealer ran 8 times over 200 documents of 1 MB. A small script read eslogger's output as fast as it came and noted when.
- **The delay** is from the kernel's timestamp to that read. Only `open` events are counted in the delays, so that both setups are compared on the same kind of event.
- **Not a controlled load.** The runners had just started and were busy with their own work, which changed from round to round.

### Results

| Runner | Round | Events | Lines/s | eslogger CPU | p50 | p90 | p99 | max |
|---|---|---|---|---|---|---|---|---|
| macos-15 | 1 | all | 1,801 | 8.3 s | 82 ms | 260 ms | 378 ms | 468 ms |
| macos-15 | 2 | no `close` | 1,188 | 5.5 s | 23 ms | 93 ms | 162 ms | 680 ms |
| macos-15 | 3 | all | 2,660 | 11.4 s | 37 ms | 258 ms | 437 ms | 510 ms |
| macos-15 | 4 | no `close` | 1,028 | 5.1 s | 33 ms | 212 ms | 331 ms | 787 ms |
| macos-15 | 5 | all | 2,581 | 12.6 s | 64 ms | 533 ms | 800 ms | 816 ms |
| macos-15 | 6 | no `close` | 1,132 | 6.1 s | 23 ms | 81 ms | 164 ms | 303 ms |
| macos-26 | 1 | all | 2,907 | 12.8 s | 54 ms | 348 ms | 624 ms | 658 ms |
| macos-26 | 2 | no `close` | 758 | 3.5 s | 21 ms | 81 ms | 354 ms | 772 ms |
| macos-26 | 3 | all | 2,602 | 10.4 s | 18 ms | 242 ms | 342 ms | 682 ms |
| macos-26 | 4 | no `close` | 1,309 | 5.3 s | 17 ms | 60 ms | 150 ms | 420 ms |
| macos-26 | 5 | all | 2,741 | 10.9 s | 80 ms | 603 ms | 1,046 ms | 1,087 ms |
| macos-26 | 6 | no `close` | 880 | 3.9 s | 19 ms | 70 ms | 272 ms | 849 ms |

- **eslogger spends about 0.2 ms of CPU per line,** at `utility` priority here. At 2,500 to 3,000 lines a second that is about half a core, on a machine whose three cores were all busy.
- **The slowest event didn't get reliably faster.** It was 300 to 850 ms old without `close` and 470 to 1,090 ms with it.
- **Trapline's own reading isn't needed for the delay:** here it wasn't running.
