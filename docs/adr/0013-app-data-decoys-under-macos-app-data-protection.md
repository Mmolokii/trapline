# 0013. Keep app-data decoys under macOS's app-data protection

- **Status:** Accepted
- **Date:** 2026-12-01
- **Milestone:** M2 (#80)

## Context

The wallet (Exodus) and browser decoys live where the real apps keep their data, in `~/Library/Application Support/<app>`, because that's where stealers look.

On the M2 real-Mac run (#79, #80), macOS 27 refused to create `~/Library/Application Support/Exodus` and `…/BraveSoftware/Brave-Browser`, even as root. The unified log showed why:
- The kernel's sandbox System Policy denied the `mkdir`.
- At the same moment, `tccd` resolved the app identities `com.electron.exodus` and `com.brave.Browser`. Neither app is installed, so macOS guards these folders by app identity whether the app is present or not.
- The responsible process, the terminal's host app, had no Full Disk Access. Root doesn't bypass TCC.

This raised three questions:
1. Can Trapline plant there at all?
2. Can a stealer read the decoys?
3. If macOS refuses the stealer's read, does Trapline still see the attempt? It detects through eslogger's NOTIFY_OPEN events.

## Measurements

Taken on the author's Mac (Apple M4, macOS 27.2.1) on 2026-12-01; recorded in #80.

Setup:
- Terminal.app was given Full Disk Access.
- A script run there planted every decoy, ran `sudo eslogger open` to a file, read one decoy itself as a control, and then removed everything.
- Meanwhile, a process **without** Full Disk Access tried to `ls` and `head` every app-data decoy, as a stealer running as the user would.

| Question | Result |
|---|---|
| Plant with Full Disk Access | All five categories planted, including Exodus and the browser profile (Edge was picked). The self-check found everything intact, and remove left nothing |
| Plant without Full Disk Access | EPERM on the app's data folder; the other categories plant normally |
| Stealer without Full Disk Access reads a decoy | Refused: all 14 attempts failed with `Operation not permitted` |
| Does eslogger report the refused attempt? | **Yes.** It recorded a NOTIFY_OPEN from the stealer's own `head` and `ls` processes for every decoy, in the same second, although every read was refused |
| Anything else that opens a new decoy | Spotlight: `mds` and `mdworker_shared` opened every new decoy within about 2 s of planting |
| System log | `tccd` logs `AUTHREQ_ATTRIBUTION` with the reader's responsible app and the protected identity |

## Options considered

### Keep the decoys where the apps keep their data (chosen)

- **For:**
  - They stay where stealers look.
  - The measurements show detection still works: a stealer without Full Disk Access is both refused by macOS and reported to Trapline.
  - A stealer that has Full Disk Access, or tricks the user into granting it, reads the decoy and is reported too.
- **Against:**
  - Planting needs Full Disk Access. The daemon has it (ADR 0010), but `sudo trapline baits plant` from an ordinary terminal fails for these decoys.
  - Detection depends on Endpoint Security keeping its current behaviour of reporting opens that TCC refuses. Apple doesn't document that.

### Move app-data decoys to unprotected folders

- **For:** planting needs no Full Disk Access.
- **Against:** stealers read the real apps' paths. A wallet anywhere else isn't a bait. Rejected.

### Drop the wallet-in-Application-Support and browser categories on macOS 27

- **For:** avoids the dependency on undocumented behaviour.
- **Against:** throws away decoys that, as measured, detect both kinds of stealer. Rejected.

## Decision

**Keep app-data decoys in the real apps' data folders, and plant them only from a process with Full Disk Access.** The daemon plants them; the CLI plants them when its terminal has Full Disk Access. When macOS refuses with EPERM, the CLI says so and names the fix instead of printing a bare error. Detection keeps relying on NOTIFY_OPEN, which macOS 27 delivers for TCC-refused opens.

## Consequences

- **CLI.** A failed app-data decoy explains Full Disk Access. The other categories plant regardless, as before.
- **Bundle IDs.** `com.electron.exodus` (seen in `tccd`'s log) is now in the catalog, closing the gap left by #18. Brave's and Edge's IDs match what macOS named.
- **Detection (M3).**
  - Spotlight's indexer opens every new decoy right after planting. It must be allowed by code-signing identity (ADR 0005), never by path or by a time window after planting.
  - The daemon must ignore its own opens during plant and remove.
- **What can't be tested in CI.** GitHub's macOS runners have SIP disabled, so TCC isn't enforced there (ADR 0010). These results are checked on real Macs only, and the M2 real-Mac run and each later release's real-Mac check repeat the stealer test.
- **A second signal.** `tccd`'s log records the attempt with the reader's responsible app. It isn't used now, and could become a second source of evidence later.
- **How we'd know this was wrong:**
  - eslogger stops reporting TCC-refused opens on a new macOS. The real-Mac stealer test would show it.
  - Planting from the daemon with Full Disk Access is refused.

  Either would mean revisiting the decision: watching the `tccd` signal, or decoys outside protected folders.
