# Trapline

**Decoy credentials that catch infostealers in the act, on macOS.**

[![CI](https://github.com/Mmolokii/trapline/actions/workflows/ci.yml/badge.svg)](https://github.com/Mmolokii/trapline/actions/workflows/ci.yml)
[![Security](https://github.com/Mmolokii/trapline/actions/workflows/security.yml/badge.svg)](https://github.com/Mmolokii/trapline/actions/workflows/security.yml)

> **Status: pre-alpha.** Built from source, Trapline plants decoys, notices what touches them, freezes processes and shows notifications. There is no signed release, you can't yet allow a program you trust, and it hasn't been through a week of daily use. Don't rely on it to protect your Mac. See [PROGRESS.md](PROGRESS.md).

## The problem

macOS infostealers (Atomic/AMOS, Poseidon, Banshee, Cuckoo and their many forks) are sold as a service and spread through cracked apps, fake installers and malicious ads. Once running, they spend a few seconds sweeping the places valuable data lives: crypto wallet folders, browser profiles (saved passwords, cookies, session tokens), Telegram and Discord sessions, SSH and cloud keys, `.env` files. Then they zip it all up and send it away. By the time anyone notices, the sessions have been hijacked and the wallets emptied.

Signature-based antivirus is always a step behind because the builders re-pack their binaries constantly. But every one of them has to *read the files it's after*. That's the one behaviour they can't change.

## How Trapline works

Trapline plants realistic decoy files exactly where stealers look: a wallet for an app you don't use, a browser profile for a browser you don't have, a backup SSH key, an old `credentials.bak`. Nothing legitimate on your Mac has any reason to open them.

When a process does:

1. **Detect.** Apple's Endpoint Security subsystem reports the file operation, with the process's identity.
2. **Identify.** Trapline records the PID, executable, code signature, team ID, parent and process ancestry, and exactly what was done to which decoy.
3. **Freeze.** The process is suspended. It's alive, so you can inspect it, but it can't read anything else or send anything. It has usually read the decoy by then. On a quiet Mac, half of 1,000 test processes were frozen within 200 ms of opening the file and all within 260 ms; a busy Mac is often faster but can take seconds or miss one: [measured freeze latency](docs/performance.md#freeze-latency-m4-29).
4. **Tell you.** A notification says which program touched which decoy and what Trapline did. The full record is in the log. `sudo trapline resume` or `kill` then deals with the program. Choosing that in the alert is planned ([#41](https://github.com/Mmolokii/trapline/issues/41)); [troubleshooting](docs/troubleshooting.md#a-program-i-trust-was-frozen) says what to do with a frozen program.
5. **Log.** Every detection and action goes to an append-only audit log you can query with `jq`.

Trapline starts in **learning mode**: it alerts when a program that isn't allowed touches a decoy, but only freezes code that is unsigned or not notarized. In **enforcing mode** it also freezes other programs that aren't allowed. Some decoys (`.env` files and documents) only ever raise an alert, and a stealer written as a shell script is usually noticed but not stopped ([#126](https://github.com/Mmolokii/trapline/issues/126)). `sudo trapline learning report` sums up the programs that have touched decoys so far, with advice on each. Trapline doesn't switch by itself: you set [`mode: enforcing`](docs/configuration.md#keys) when you're ready.

```
  stealer ──open()──▶ decoy wallet
                         │  Endpoint Security (eslogger)
                         ▼
  trapline daemon (root): match → identify → policy → freeze → audit log
                         │
                         ▼
  notification: Trapline froze “osascript” and 1 more
                “osascript” opened the decoy “seed.seco” (wallet).
```

## What Trapline is not

Honesty matters more in a security tool than anywhere else:

- **It reacts; it doesn't block.** Trapline sees the open after it happens. A stealer may already have read real files before it reached a decoy. Trapline limits the damage and gives you evidence; it doesn't prevent the first read. Blocking needs a native Endpoint Security client with an Apple-granted entitlement (see the [roadmap](docs/BUILD_PROMPT.md#3-feature-breakdown)).
- **It can't protect an app's real data with a decoy of that app.** If you use Exodus, your real wallet is the target. Trapline never plants decoys inside installed apps' folders ([ADR 0007](docs/adr/0007-bait-safety-rules.md)).
- **It doesn't cut network access per process.** macOS needs a Network Extension for that. A frozen process sends nothing, which covers the common case.
- **It doesn't stop an attacker who already has root.** See the [threat model](docs/threat-model.md).

## Install

No packages yet: a signed and notarized `.pkg` and a Homebrew tap are planned (M7). Trapline is pre-alpha: its alerts are plain notifications, without buttons. To build from source:

```bash
git clone https://github.com/Mmolokii/trapline.git
```

```bash
cd trapline && make build && ./bin/trapline version
```

Requires Go 1.27 and macOS 15 or later. `sudo ./bin/trapline install` then runs it in the background, and `sudo ./bin/trapline uninstall` removes it again, decoys included.

## Architecture

A root LaunchDaemon runs the pipeline (event source → matcher → enricher → policy → responder → audit log). A per-user LaunchAgent shows alerts. The CLI is unprivileged. They talk over one authenticated Unix socket. Details in [DESIGN.md](DESIGN.md); decisions in [docs/adr/](docs/adr/).

## Documentation

| Document | What's in it |
|---|---|
| [DESIGN.md](DESIGN.md) | Components, the life of a detection, data formats, failure modes |
| [docs/configuration.md](docs/configuration.md) | Every configuration key, its default and allowed values |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Not protected, a program frozen by mistake, eslogger errors |
| [docs/threat-model.md](docs/threat-model.md) | What Trapline defends against, and what it doesn't |
| [docs/adr/](docs/adr/) | Architecture decision records |
| [docs/BUILD_PROMPT.md](docs/BUILD_PROMPT.md) | The full plan: features, milestones, challenges |
| [PROGRESS.md](PROGRESS.md) | Where the build is |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Setup, checks, how changes are made |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability |

## License

[MIT](LICENSE)
