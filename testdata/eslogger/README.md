# eslogger fixtures

Recorded output of Apple's `eslogger`, one folder per macOS version, used by the decoder tests in `internal/source/eslogger`. eslogger's JSON is not a stable API (ADR 0002), so every supported macOS version needs its own recording before Trapline claims support for it.

| File | What |
|---|---|
| `<version>/events.jsonl` | One eslogger event per line: each of the 11 operations Trapline subscribes to, performed on files in a throwaway folder |
| `<version>/metadata.json` | macOS version, build, architecture, subscribed events, recording date |

## Recording a new version

On a real Mac whose terminal app has Full Disk Access:

```bash
scripts/record-fixtures.sh
```

On GitHub's runners: run the **Record eslogger fixtures** workflow (Actions tab → Run workflow) and download its artifacts. Runners have SIP disabled (ADR 0010), which doesn't change eslogger's output.

Either way the recording is scrubbed by `scripts/scrub-fixtures`: user name, home directory and host names are replaced in both plain and JSON-escaped (`\/`) form, and the script refuses to write the fixture if any survive. `TestFixturesAreScrubbed` checks again on every test run. Review the diff before committing; never commit an unscrubbed recording (AGENTS.md never-do #6).

## What the recordings showed

- eslogger escapes `/` as `\/` in its JSON.
- `st_dev` is a signed 32-bit `dev_t` and can be negative.
- Creating a file emits `create`, not `open`; only opening an existing file emits `open`.
- `exchangedata` and `copyfile(2)` are reported even though APFS rejects both calls.
- eslogger ignores `SIGINT`; `SIGTERM` stops it and flushes its output.
- With SIP enabled (a real Mac, unlike GitHub's runners), macOS kills a copy of an Apple binary such as `/bin/sleep` run from outside its system location (`SIGKILL` at launch, most likely launch constraints), so the recorder compiles its own signal target.
- On a real Mac, Gatekeeper (`com.apple.syspolicyd`) and XProtect (`com.apple.XprotectFramework.AnalysisService`) open every newly created executable and its parent folders, but in the macOS 27.2.1 recording they opened no data files. Both are platform binaries, so the default allowlist can cover them by signing identity (#23).
