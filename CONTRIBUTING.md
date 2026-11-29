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
5. Open a PR with the template filled in. The title is a conventional commit; it becomes the squash-merge message.

## Adding a bait category (from M2)

A category needs: a generator that produces content in the real format (with a test that parses it as that format), placement rules that pass the [safety rules](docs/adr/0007-bait-safety-rules.md), installed-app detection for the app it imitates, and an entry in the default severity table. Generated content must be random per install and contain nothing identifying.

## Adding an eslogger fixture set (from M1)

Record on the macOS version you're adding, scrub usernames, hostnames and home paths (the recording script does this), and commit under `testdata/eslogger/<macos-version>/`. The decoder tests run against every fixture set.

## Code style

`make fmt` formats; `make lint` checks. Prefer the standard library. A new runtime dependency needs a one-line justification and the alternative you considered, in the PR.
