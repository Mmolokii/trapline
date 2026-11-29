# Performance

Every number here comes from a command that was run, with its output, the machine and the method (AGENTS.md never-do #7). Sections are added as milestones land; nothing is estimated.

## Event delivery from eslogger (M1, #3)

From the eslogger spike ([ADR 0010](adr/0010-eslogger-process-group-and-ci-runners.md)), Apple M4, macOS 27.2.1, SIP enabled, 100 probe opens on an otherwise quiet machine: delay from the kernel's event timestamp to the line being read was **p50 90 ms, p90 225 ms, max 251 ms**. eslogger delivers events in batches, so this delay applies to every detection while eslogger is the source. Issue #10 measures it properly (idle and busy, ≥1,000 opens); until then, no latency figure is claimed.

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
