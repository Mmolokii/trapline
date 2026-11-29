# 0010. Run eslogger in its own process group; run live tests on GitHub's macOS runners

- **Status:** Accepted
- **Date:** 2026-11-29
- **Milestone:** M1 (spike, issue #3)

## Context

[ADR 0002](0002-eslogger-as-the-first-event-source.md) chose eslogger, supervised by the daemon. BUILD_PROMPT §0.10 left three questions open before M1's design is fixed:

1. eslogger "suppresses events for all processes that are part of its process group" (`man eslogger`). What exactly does that hide when the daemon starts it?
2. When a LaunchDaemon (root) spawns eslogger, is Full Disk Access on the daemon's own binary enough?
3. Can GitHub's macOS runners run eslogger, so live end-to-end tests run in CI?

## What the spike did

`spikes/eslogger/` (removed once this ADR was written; see the history of PR #55) was a small Go program that starts `eslogger open`, opens a probe file itself and runs `/bin/cat` on a second probe from a child, 20 rounds each. It records whether eslogger started, which probe opens arrived, the system-wide `open` rate, and the delay from each event's ES timestamp to the moment the program read the line. `runner.sh` runs it on GitHub's `macos-15` and `macos-26` runners: as root directly (same process group, new process group, under a pty), and as a LaunchDaemon (with and without a pty). `local.sh` runs the TCC experiment on a real Mac.

## Results on GitHub runners

Runs [46258119873](https://github.com/Mmolokii/trapline/actions/runs/46258119873) and [46258287974](https://github.com/Mmolokii/trapline/actions/runs/46258287974), 2026-11-29. Both runner images: Apple silicon VMs, runner user is an admin with passwordless `sudo`, **System Integrity Protection disabled**, and root can read the system TCC database.

| Run | macOS 15 | macOS 26 |
|---|---|---|
| Root, eslogger in the **same** process group | started; **self and child probes both unseen** | same |
| Root, eslogger in a **new** process group | both probes seen | both probes seen |
| LaunchDaemon, new process group, no FDA grant step | started, both seen | started, both seen |
| System-wide `open` rate across runs | 494–1,486 events/s | 525–1,615 events/s |
| Delay, ES timestamp → read (p50 / max per run) | 11–117 ms / 48–433 ms | 12–598 ms / 81–1,039 ms |

1. **The process-group suppression covers children too.** In the same process group, the spike's own opens *and* its child `cat`'s opens were invisible. In a new process group (`Setpgid`), both appeared.
2. **A LaunchDaemon can spawn eslogger** and receive events on both macOS versions.
3. **Runners can run eslogger as root**, at realistic event rates. But with SIP off, they don't enforce TCC the way a normal Mac does, so they say nothing about Full Disk Access.
4. **Delay is noisy and unexplained.** Run 1 suggested delay rises as event volume falls (block-buffered stdout into a pipe would do that). Run 2 didn't repeat it, and running eslogger under a pty (which usually makes output line-buffered) was 18 ms in one run and 598 ms in another. Shared VMs can't settle this.

## Decisions

1. **The daemon starts eslogger in a new process group** (`SysProcAttr.Setpgid`). Otherwise the daemon *and every process it spawns*, including `trapline test`'s probe child, are invisible. The daemon filters its own PIDs explicitly instead.
2. **Live end-to-end tests run in CI** on GitHub's macOS runners (new issue under M1). The CI job must say plainly that runners have SIP off, so TCC behaviour (Full Disk Access) is tested only on real Macs.
3. **Full Disk Access goes to the `trapline` binary only.** When the daemon spawns eslogger, the daemon is TCC's responsible process; eslogger needs no grant of its own (result B below). `doctor` matches the exact `ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED` text to report missing FDA.
4. **eslogger is started directly, not under a pty.** The pty made no reliable difference on runners or on real hardware, and it adds a process.
5. **eslogger's delivery delay is part of Trapline's latency budget, and it's large.** On a quiet real Mac, eslogger hands events over in batches, up to about 250 ms after the kernel timestamped them (result C). No latency target tighter than that can be promised while eslogger is the source. This is the strongest argument yet for the native ES client (BUILD_PROMPT §3, future ideas), and #10 measures it properly before any number is published.

## Results on a real Mac

`spikes/eslogger/local.sh`, 2026-11-29, on the author's MacBook (Apple M4, macOS 27.2.1 build 26B131, **SIP enabled**). Each run: 50 rounds, so 100 probe opens.

| Run | Result |
|---|---|
| A. LaunchDaemon, no FDA granted | eslogger exits 1: `Failed to create ES client: Not permitted to create an ES Client, responsible process needs TCC Full Disk Access authorization (ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED)` |
| B. LaunchDaemon, FDA granted to the spike binary only | Started; 100/100 probe opens seen, self and child; 325 `open` events/s system-wide |
| C1. Same as B, delay | min 5.5 ms, p50 90.0 ms, p90 224.9 ms, max 251.4 ms |
| C2. Same as B under a pty, delay | min 9.4 ms, p50 65.0 ms, p90 219.8 ms, max 252.0 ms; 448 `open` events/s |
| D. `sudo spike` from Terminal | Same error as A: the responsible process is the terminal app, which had no FDA |

**Batched delivery.** In every round the spike opens its own probe, then runs `cat` on the other one roughly 4 ms later. The median difference between the two delays in a round is 3–4 ms (B: 4.0, C2: 3.1), so both lines were read at the same instant: eslogger delivered them together. Delays cluster at 0–50 ms and 100–150 ms and never exceed about 252 ms. A pty doesn't change that, so it isn't plain stdio buffering. The cause (eslogger's own batching or ES delivery to it) can't be told apart from outside, and doesn't need to be: either way the native client is the fix.

**Two side findings:**
- An unsigned Go binary on Apple silicon carries an ad-hoc linker signature with signing ID `a.out` and no team ID. Until M7 signs Trapline, the daemon must filter its own events by PID, never by signing identity, and learning mode's "freeze ad-hoc code" rule (BUILD_PROMPT §0.7) must exempt Trapline's own PIDs.
- `sudo trapline debug events` (#9) run from a terminal needs that terminal app to have FDA. The command must say so when it hits error D.

## Consequences

- `source/eslogger` must set `Setpgid` and must have a test proving a child of the daemon is visible (the M1 supervision issue).
- CI gains a live job that exercises the real eslogger, at the cost of a few macOS runner minutes per PR (free for public repos).
- Users grant FDA to one thing, the installed `trapline` binary, as planned. Because the grant is tied to the binary's code signature, unsigned builds lose it on every upgrade (BUILD_PROMPT §0.12) until M7.
- The user's original latency target (200–300 ms from open to freeze) is at risk with eslogger: delivery alone reached 252 ms here. Freeze time is measured end to end in M4 (#29), and the README will state the measured figure, not the target.
