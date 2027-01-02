# Configuration

Trapline reads one file: `/Library/Application Support/Trapline/config.yaml` ([ADR 0006](adr/0006-yaml-config-json-state-jsonl-audit.md)). Without that file, Trapline uses the defaults below, and every key you leave out keeps its default.

> **Status:** started in M2 (#13). Only keys that have a decided meaning are listed. Keys are added here as the milestones that use them land, and a test fails if a key exists in the code without being documented.

## Rules

- **Strict.** An unknown key, a key given twice, or a second YAML document (`---`) is an error. A misspelt key never gets silently ignored.
- **Validated.** Every value is checked when the file is loaded. An error names the key or the line.
- **Root-owned.** The daemon runs as root and trusts this file, so it refuses to load it unless:
  - it's a regular file, not a symbolic link;
  - both the file and its directory are owned by root;
  - neither is writable by group or others;
  - it's 64 KiB or less;
  - only root can read it, if it sets up an alert sink (see [below](#alerts-outside-this-mac)).

  Otherwise a program running as you could switch Trapline off by editing it.

To edit it:

```bash
sudo nano "/Library/Application Support/Trapline/config.yaml"
```

The daemon reads the file only when it starts. After a change, restart it:

```bash
sudo launchctl kickstart -k system/io.github.mmolokii.trapline.daemon
```

A change to `baits.categories` also needs `sudo trapline baits remove` and then `sudo trapline baits plant`. If the daemon doesn't come back, the file has a mistake: `trapline doctor` shows it. See [troubleshooting.md](troubleshooting.md).

## Example

Every key, with its default value:

```yaml
version: 1
mode: learning
learning_days: 7
freeze_scope: untrusted-ancestors
baits:
  categories: [wallet, browser, firefox, messenger, aws, gcp, azure, ssh, env, documents]
sinks:
  redact_paths: true
  ntfy:
    url: ""
    token: ""
  discord:
    url: ""
  webhook:
    url: ""
    token: ""
```

## Keys

| Key | Default | Allowed values | Meaning |
|---|---|---|---|
| `version` | `1` | `1` | Version of the file format. |
| `mode` | `learning` | `learning`, `enforcing` | **learning** alerts when a program that isn't allowed touches a bait. It freezes only code that is unsigned, ad-hoc signed or not notarized, so you can allow your legitimate tools first. App Store apps count as notarized. If this Mac doesn't know a program to be notarized, Trapline asks Apple, which sends Apple the hash of the program's code, as Gatekeeper does. **enforcing** freezes anything not allowed. In both modes a category with severity `alert` (`env` and `documents`) never freezes anything. Used from M4. |
| `learning_days` | `7` | 1–90 | Meant for the end of learning mode, in days after install. Whether Trapline then switches or only suggests it isn't decided (#171). The value is checked, but nothing uses it yet: learning mode goes on until you set `mode: enforcing`. `sudo trapline learning report` sums up the programs that have touched decoys, in the last 7 days unless you say otherwise. |
| `freeze_scope` | `untrusted-ancestors` | `process`, `untrusted-ancestors` | **process** freezes only the process that touched the bait. **untrusted-ancestors** also freezes its parents that are neither Apple platform binaries nor allowlisted, stopping at the first platform binary (your shell or Terminal is never frozen; for the same reason a stealer written as a shell script is noticed but usually not stopped, #126). Used from M4. |
| `baits` | | | Settings for the bait engine. |
| `baits.categories` | all ten | `wallet`, `browser`, `firefox`, `messenger`, `aws`, `gcp`, `azure`, `ssh`, `env`, `documents`, each listed at most once and at least one in all | Which kinds of decoys to plant. Each category is still skipped wherever the safety rules forbid it ([ADR 0007](adr/0007-bait-safety-rules.md)): `wallet`, `browser`, `firefox` and `messenger` only for apps that aren't installed, and nothing ever overwrites a file. Used from M2. |
| `sinks` | | | Services outside this Mac that alerts also go to. All are off until you give them a `url`. |
| `sinks.redact_paths` | `true` | `true`, `false` | Replaces home folders with `~` and user names with `[user]` in what is sent. |
| `sinks.ntfy` | | | A topic on [ntfy](https://ntfy.sh), for notifications on your phone. |
| `sinks.ntfy.url` | empty | `https://<server>/<topic>` | On ntfy.sh, anyone who knows a topic's name can read it. Use a long random name, or a token. |
| `sinks.ntfy.token` | empty | an access token | Sent as `Authorization: Bearer`. |
| `sinks.discord` | | | A Discord channel. |
| `sinks.discord.url` | empty | `https://discord.com/api/webhooks/…` | In Discord: Edit Channel → Integrations → Webhooks → Copy Webhook URL. |
| `sinks.webhook` | | | Any service that accepts a JSON `POST`. |
| `sinks.webhook.url` | empty | `https://…` | |
| `sinks.webhook.token` | empty | any token | Sent as `Authorization: Bearer`. |

### Categories

| Category | What's planted |
|---|---|
| `wallet` | Exodus and Electrum wallet folders, each only if that app isn't installed |
| `browser` | A profile for a Chromium-family browser that isn't installed, with a made-up MetaMask wallet in it |
| `firefox` | A Firefox profile with made-up saved logins and cookies, only if Firefox isn't installed |
| `messenger` | Data folders of Discord and Telegram Desktop with a made-up session in each, each only if that app isn't installed. Any app named `Telegram.app` counts as Telegram Desktop, so with Telegram's other macOS app installed there's no Telegram decoy |
| `aws` | A credentials backup next to `~/.aws/credentials` (such as `credentials.bak`), never the file the AWS CLI reads |
| `gcp` | A Google Cloud service account key in `~/.gcp`, named as Google's console names it, never in `~/.config/gcloud`. The key is real but belongs to no account. A program that looks only in `~/.config/gcloud` won't touch it |
| `azure` | An old copy of the Azure CLI's folder with a service principal's secret, in `~/.azure.bak`, `~/.azure.old` or `~/.azure-backup`, never `~/.azure`. A program that looks only in `~/.azure` won't touch it |
| `ssh` | An ed25519 private key and its `.pub` with a non-default name in `~/.ssh` (such as `id_ed25519_work`), never one `ssh` offers automatically |
| `env` | A `.env` file in a new project folder inside an existing `~/Developer`, `~/Projects`, `~/code`, `~/src`, `~/dev`, `~/workspace`, `~/repos`, `~/git` or `~/GitHub` (never under `~/Desktop` or `~/Documents`, which iCloud may sync); skipped if none exists |
| `documents` | In `~/Downloads`, if it exists: `Chrome Passwords.csv`, `github-recovery-codes.txt` and `Passwords.kdbx`. All made up; the KeePass database opens with no password. You'll see these files yourself: opening one raises an alert, but nothing is frozen. A program that looks only in `~/Desktop` and `~/Documents` won't touch them |

## Alerts outside this Mac

With a sink set up, each touch of a decoy that isn't allowed also goes to that service, once Trapline has dealt with it. So does an attempt to wake a frozen program.

**The file must be private first.** A sink's `url` or token is a secret: anyone who has a Discord webhook's `url` can delete the webhook, and your alerts with it. Trapline refuses to load a file with a sink in it that others can read. Before you add one:

```bash
sudo chmod 600 "/Library/Application Support/Trapline/config.yaml"
```

**What is sent.** What was done to which decoy and when; the program, its signature, its parents; and what Trapline did about it. Never what is in a file. The service learns where that decoy is.

**What redaction covers.** Home folders, account names and full names of the users whose files or programs are in the alert, as whole words. It can't recognise a nickname, a computer's name or an email address in a path.

**When a service can't be reached.** Trapline tries again for up to 10 minutes, less and less often. After that, or if more than 64 alerts are waiting, the alert is only in the audit log (`sudo trapline logs`). The daemon's log and its status say which sink fails and why, without its `url`. Detecting and freezing never wait for a sink.

**Limits on where it goes.** Only `https://`, with a certificate macOS trusts. Redirects aren't followed and proxy settings aren't used.

### What a webhook gets

```json
{
  "v": 1,
  "id": "0123456789abcdef0123456789abcdef",
  "time": "2026-12-27T10:00:00Z",
  "category": "wallet",
  "decoy": "exodus",
  "kind": "read",
  "path": "~/Library/Application Support/Exodus/exodus.wallet/seed.seco",
  "action": "freeze",
  "mode": "enforcing",
  "reason": "enforcing mode, and no allowlist rule matches",
  "process": {"pid": 4242, "executable": "/private/tmp/x", "signing_id": "a.out", "signature_valid": true},
  "parents": [{"pid": 1, "executable": "/sbin/launchd"}],
  "results": [{"action": "freeze", "status": "done", "process": {"pid": 4242, "executable": "/private/tmp/x", "signing_id": "a.out", "signature_valid": true}}]
}
```

| Field | Meaning |
|---|---|
| `kind` | What was done to the decoy: `read`, `write`, `remove`, `move`, `copy`, `replace`. With `unfreeze`, no decoy was touched: `process` tried to wake `target`. |
| `action` | What Trapline decided: `alert` or `freeze`. |
| `results` | What came of it, one for each process: `done`, `already` (frozen before), `exited`, `protected` (never frozen) or `failed`. |
| `dest_path`, `responsible`, `target` | Only there when they apply. |
