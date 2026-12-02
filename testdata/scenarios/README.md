# Detection scenarios

The edge-case matrix (#24): real baits planted by `trapline baits plant` on a real Mac, touched one way per case, recorded with eslogger and scrubbed. `internal/detect`'s `TestEdgeCaseMatrixFromRecordings` replays each recording through the whole detection path (prefilter, decode, matcher with derivatives, own-process filter, default allowlist, dedupe) and checks every case raises the right alert, and that planting raises none.

| File | What |
|---|---|
| `<version>/events.jsonl` | eslogger lines that touch a bait or a file the cases made, scrubbed |
| `<version>/scenario.json` | macOS version and build, Trapline's cdhash for that run, the planted baits (path, dev, inode, decoy), and each case's time window |

## Cases

| Case | What it does | Seen on 27.2.1 as |
|---|---|---|
| `plant` | `trapline baits plant`, then 30 s for Spotlight | Spotlight (`mds`, `mdworker_shared`) opened every new bait and was allowed; Trapline's own opens were recognised by cdhash; no alerts |
| `cat` | `cat` a wallet file | read by `com.apple.cat` |
| `python-open` | Python `open()` of `Login Data` | read by `com.apple.python3` |
| `hardlink-then-open` | `ln` the Electrum wallet, `cat` the link | copy by `com.apple.link`, read of the link (a tracked derivative) by `cat` |
| `rename-then-open` | `mv` the AWS credentials, `cat`, move back | move by `com.apple.mv`, read of the new name by `cat` |
| `clone` | `cp -c` the SSH key | read then clone by `com.apple.cp`, one incident (dedupe) |
| `copyfile` | `copyfile(2)` on the `.pub` | copy by an ad-hoc test binary (APFS rejects the call; eslogger reports it) |
| `ditto-parent` | `ditto -c -k` the Exodus folder | reads of all three `.seco` files by `com.apple.ditto` |
| `zip-parent` | `zip -r` the browser profile | reads of all four databases by `com.apple.zip` |
| `quicklook-preview` | `qlmanage -p` the `.env` | read by `com.apple.quicklook.qlmanage`, which renders in-process; the thumbnail agent and Spotlight also looked (allowed). A Finder spacebar preview renders in `QuickLookUIService` instead, which isn't recorded here |
| `truncate` | `os.truncate` the `.env` | write by `com.apple.python3` |
| `unlink` | `rm` the `.pub` | remove by `com.apple.unlink` (that's `/bin/rm`'s signing ID) |

## Recording a new version

On a real Mac, from Terminal.app with Full Disk Access (ADR 0013) and no baits planted:

```bash
make build && scripts/record-scenarios.sh
```

It asks for your password through sudo, opens a QuickLook window for a few seconds, removes every decoy at the end, and refuses to write a recording that still contains your user, home or host name (`scripts/scrub-fixtures`). `TestScenariosAreScrubbed` checks again on every test run. Review the diff before committing (AGENTS.md never-do #6).
