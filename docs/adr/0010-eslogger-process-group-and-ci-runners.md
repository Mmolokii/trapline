# 0010. Run eslogger in its own process group; run live tests on GitHub's macOS runners

- **Status:** Accepted (decisions 1 and 2). The Full Disk Access question stays open until the local run in issue #3 is recorded below
- **Date:** 2026-11-29
- **Milestone:** M1 (spike, issue #3)

## Context

[ADR 0002](0002-eslogger-as-the-first-event-source.md) chose eslogger, supervised by the daemon. BUILD_PROMPT §0.10 left three questions open before M1's design is fixed:

1. eslogger "suppresses events for all processes that are part of its process group" (`man eslogger`). What exactly does that hide when the daemon starts it?
2. When a LaunchDaemon (root) spawns eslogger, is Full Disk Access on the daemon's own binary enough?
3. Can GitHub's macOS runners run eslogger, so live end-to-end tests run in CI?

## What the spike did

`spikes/eslogger/` is a small Go program that starts `eslogger open`, opens a probe file itself and runs `/bin/cat` on a second probe from a child, 20 rounds each. It records whether eslogger started, which probe opens arrived, the system-wide `open` rate, and the delay from each event's ES timestamp to the moment the program read the line. `runner.sh` runs it on GitHub's `macos-15` and `macos-26` runners: as root directly (same process group, new process group, under a pty), and as a LaunchDaemon (with and without a pty). `local.sh` runs the TCC experiment on a real Mac.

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
3. **No latency claim and no pty decision yet.** Issue #11 measures delivery delay on real hardware, idle and busy. If it shows output buffering at low volume, a pty wrapper (or the native ES client) gets its own ADR.

## Open: Full Disk Access for a daemon-spawned eslogger

To be filled in from `spikes/eslogger/local.sh` on the author's Mac (SIP enabled) before issue #3 closes:

- A. LaunchDaemon, no FDA: _pending_
- B. LaunchDaemon, FDA on the spike binary only: _pending_
- C. Real-hardware delay (launchd with pty, direct root): _pending_

## Consequences

- `source/eslogger` must set `Setpgid` and must have a test proving a child of the daemon is visible (the M1 supervision issue).
- CI gains a live job that exercises the real eslogger, at the cost of a few macOS runner minutes per PR (free for public repos).
- If B fails (eslogger itself needs FDA as well), `install` and `doctor` must guide the user through granting FDA to `/usr/bin/eslogger` too, and the README's install steps change. That would be a worse experience and strengthens the case for the native ES client.
