# Contributing to Trapline

Thanks for your interest. Trapline runs as root on people's Macs, so the bar for changes is high: small, tested, explained.

## Before you start

- Read [AGENTS.md](AGENTS.md) (commands, rules, never-do list), [DESIGN.md](DESIGN.md) and the [threat model](docs/threat-model.md).
- Open or pick an issue first for anything over half an hour, so we agree on the approach before you write code.
- **Security problems go through [SECURITY.md](SECURITY.md)**, never a public issue.

## Setup

```bash
brew install go golangci-lint goreleaser zizmor
```

```bash
make ci
```

`make ci` runs every CI step locally, in the same order as CI. It must pass before you open a PR.

## Making a change

1. Branch from `main`: `feat/<issue>-short-slug`, `fix/…`, `docs/…`, `ci/…`, `chore/…`, `refactor/…`, `test/…`.
2. Commit in small steps using [Conventional Commits](https://www.conventionalcommits.org/): `feat(bait): generate Electrum wallet decoys`. Scopes match package or area names (`source`, `detect`, `policy`, `respond`, `bait`, `audit`, `ipc`, `cli`, `daemon`, `docs`, `ci`).
3. Add tests. Logic that doesn't need the OS gets unit tests that run anywhere. macOS-specific code sits behind an interface with a fake. A bug fix includes a test that failed before the fix.
4. Update the docs the change affects (DESIGN, configuration, troubleshooting) and write an ADR for any decision someone might later ask "why?" about.
5. Open a PR with the template filled in. From a clone of this repository, `scripts/open-pr.sh <branch>` opens it once `make ci` has passed for that commit. The title is a conventional commit; it becomes the squash-merge message.

## Adding a bait category (from M2)

Categories and their decoys live in `internal/bait/catalog.go`; the category name must also be added to `internal/config` (a test checks the two lists match). A new decoy needs:

- **A `Generator`** (`internal/bait`). It returns files (relative path, content, mode, back-dated `ModTime` from `bait.Backdate`) from the random source it's given, and never touches the filesystem. Add a test that parses the output as its real format: SQLite, PEM, INI, JSON.
- **To meet the anti-fingerprinting contract.** `TestEveryGeneratorMeetsTheContract` runs every generator in the catalog as 50 pairs of independent installs. It fails if two installs share a file's content or timestamp, if any path or content contains "trapline", or if any timestamp is recent, whole-second or shared within an install. It also checks that paths are relative and modes are safe.
- **Its file names in `TestDecoyFileNames`** (`internal/bait/names_test.go`), which lists every file each decoy plants.
- **For an imitated app, its `App` metadata:** the `.app` names, plus bundle IDs taken from a source you can cite (the catalog cites Homebrew casks). Leave a bundle ID out rather than guess it. Installed-app detection uses this, so the decoy is planted only when the app isn't installed.
- **Roots that pass the [safety rules](docs/adr/0007-bait-safety-rules.md)**, and a default severity. Use `alert` where legitimate tools commonly read the location.

Generated content must be random per install and contain nothing identifying.

## Adding an eslogger fixture set (from M1)

Record on the macOS version you're adding, scrub usernames, hostnames and home paths (the recording script does this), and commit under `testdata/eslogger/<macos-version>/`. The decoder tests run against every fixture set.

## Code style

`make fmt` formats; `make lint` checks. Prefer the standard library. A new runtime dependency needs a one-line justification and the alternative you considered, in the PR.
