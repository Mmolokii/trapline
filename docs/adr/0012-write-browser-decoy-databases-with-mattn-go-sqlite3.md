# 0012. Write browser-decoy databases with mattn/go-sqlite3

- **Status:** Accepted
- **Date:** 2026-11-30
- **Milestone:** M2 (#12)

## Context

A Chromium-family browser profile decoy (#16) needs `Login Data`, `Cookies` and `Web Data`, which are SQLite databases. A stealer opens them with SQLite, so the decoys must be real SQLite files with the browser's schema. Rows must also differ on every install, because two installs must never produce the same bait (#14).

Constraints:
- **Runtime dependencies are kept to Cobra and a YAML parser** (BUILD_PROMPT §5). Anything else needs a justification.
- **The binary already needs cgo** from M4 on (`pid_suspend`, ADR 0003). GoReleaser builds both architectures on macOS with `CGO_ENABLED=1`.
- **Baits must not be fingerprintable** (AGENTS.md, never-do 5). A file that a browser could not have written is a tell.
- **`make portable` vets platform-neutral packages** on Linux and Windows with `CGO_ENABLED=0`.

## Measurements

All measured on 2026-11-30 on an Apple M4 (10 cores) running macOS 27.2.1 with Go 1.27.4.

**Binary size and build time.** For each option, `cmd/trapline` was built with a probe that creates a two-table `Login Data`-shaped database. Builds used `-trimpath -ldflags='-s -w'` and `CGO_ENABLED=1`, as in `.goreleaser.yaml`, on a single architecture (arm64). Each build started from an empty `GOCACHE` with the module cache already populated, so download time is not included.

| Option | Binary (bytes) | vs. today | Cold build | New modules |
|---|---|---|---|---|
| Today (no SQLite) | 3,739,618 | — | 2 s | — |
| `github.com/mattn/go-sqlite3` v1.14.53 | 5,443,154 | +1.7 MB (+46%) | 13 s | 1 |
| `modernc.org/sqlite` v1.63.0 | 7,735,698 | +4.0 MB (+107%) | 6 s | 5 (sqlite, libc, mathutil, memory, bigfft) |
| `/usr/bin/sqlite3` (exec) | 3,739,618 | 0 | 2 s | 0 |

Both libraries embed SQLite 3.54.1. Their source in the module cache takes up 11 MB for mattn and 246 MB for modernc (152 MB for `sqlite`, 94 MB for `libc`).

**What each writer puts in the file header.** Byte 20 of the header holds the bytes reserved at the end of every page.
- The databases written through both Go libraries reserve **0 bytes**, which is SQLite's default.
- The databases written by macOS's `/usr/bin/sqlite3` (3.54.0, Apple's build, signing ID `com.apple.sqlite3`) reserve **12 bytes** per page. Neither `.filectrl reserve_bytes 0` nor `VACUUM` nor `VACUUM INTO` changed that.
- Bytes 96–99 record the version of the SQLite that last wrote the file. Every option stamps its own version there.

## Options considered

### `/usr/bin/sqlite3`, run at plant time

The bait generator writes SQL; Apple's own `sqlite3` binary turns it into a file.
- **For:**
  - No dependency and no binary growth.
  - The writer is a platform binary.
  - Every Mac has it, and tests can use the same tool to check the result.
- **Against:**
  - The 12 reserved bytes mark the file as written by Apple's SQLite, not by a browser's bundled copy. Patching the header doesn't fix that, because the reserved space changes the layout of every page.
  - Depends on a system binary at a fixed path that Apple could change.
  - Spawns a process for each database.

Rejected for realism.

### Template databases committed to the repo and patched at plant time

- **For:** no dependency at runtime.
- **Against:**
  - Varying rows per install means rewriting B-tree pages and cells in the file without a SQLite engine. That is fragile, and a mistake produces a corrupt file a stealer might skip.
  - Committed binary blobs are opaque to review in a security tool's repo.
  - The templates still have to be produced by some SQLite, which brings back the same choice.

Rejected.

### `modernc.org/sqlite` (pure Go)

SQLite's C source machine-translated to Go.
- **For:**
  - Real SQLite, no cgo, so it builds anywhere.
  - Default header (0 reserved bytes).
- **Against:**
  - The biggest binary of the four (+4.0 MB).
  - Five new modules, including a translated C library, `modernc.org/libc`.
  - 246 MB of generated Go source that nobody can realistically review.
  - The main benefit, avoiding cgo, is worth nothing here because Trapline needs cgo anyway.

### `github.com/mattn/go-sqlite3` (cgo)

A Go `database/sql` driver around SQLite's official C amalgamation, compiled with clang.
- **For:**
  - One module (MIT), with the C source taken verbatim from SQLite (public domain), the most widely reviewed C code in use.
  - +1.7 MB.
  - Default header, like a browser's bundled SQLite.
  - With `CGO_ENABLED=0` it still compiles and type-checks (checked with `go vet` for linux/amd64 and windows/amd64) and returns an error only when used, so `make portable` is unaffected.
- **Against:**
  - A cold build takes 11 s longer, because clang compiles the amalgamation. After that it's cached.
  - Tests that write SQLite need cgo (they run on macOS in CI, where it's on already).

## Decision

**Use `github.com/mattn/go-sqlite3` to write browser-decoy databases.** It writes standard SQLite files with no tells, from the official C source, for one module and 1.7 MB; and since Trapline already needs cgo, the pure-Go option's main benefit doesn't apply. The alternative considered was `modernc.org/sqlite`: also realistic, but 2.3 MB larger, with five modules of machine-generated code.

## Consequences

- **Where it's used.** The dependency is added in #16, not before. The PR repeats the one-line justification (AGENTS.md, never-do 12). Only the bait generator imports it, and only to write files at plant time. The daemon never opens a decoy database.
- **Build and toolchain.** Release builds stay `CGO_ENABLED=1`. A future `CGO_ENABLED=0` build would compile but fail to plant browser decoys, and the error must say why.
- **What #16's tests check.** They open each generated database and verify the schema and `PRAGMA integrity_check`. They also check that header byte 20 is 0, so realism doesn't regress if the writer changes.
- **Still to verify in #16.** The 0-reserved-bytes header is SQLite's default, and Chromium is not known to change it. This hasn't been checked against a database written by a real Chromium-family browser. #16 compares the generated header and `PRAGMA` values (page size, journal mode, `user_version`, the `meta` table) against a profile created by a freshly installed Chromium-family browser on a test machine, never the author's real profile.
- **Version stamp.** Bytes 96–99 will say 3.54.1, the version mattn embeds, not the version the imitated browser ships. A stealer would have to compare the stamp against the browser's own SQLite version to notice. Recorded here as a known, low-value tell.
- **How we'd know this was wrong.** Signs would include:
  - a stealer family seen to check the writer;
  - mattn going unmaintained, or a vulnerability in it that `govulncheck` reports;
  - the cgo build becoming a problem in M7 packaging.

  Any of these would mean revisiting the decision; modernc remains a drop-in `database/sql` replacement.
