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
  - it's 64 KiB or less.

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
  categories: [wallet, browser, aws, ssh, env]
```

## Keys

| Key | Default | Allowed values | Meaning |
|---|---|---|---|
| `version` | `1` | `1` | Version of the file format. |
| `mode` | `learning` | `learning`, `enforcing` | **learning** alerts on every touch of a bait. It freezes only code that is unsigned, ad-hoc signed or not notarized, so you can allow your legitimate tools first. App Store apps count as notarized. If this Mac doesn't know a program to be notarized, Trapline asks Apple, which sends Apple the hash of the program's code, as Gatekeeper does. **enforcing** freezes anything not allowed. In both modes a category with severity `alert` (only `env`) never freezes anything. Used from M4. |
| `learning_days` | `7` | 1–90 | How long after install learning mode lasts before Trapline suggests switching to enforcing. Used from M6. |
| `freeze_scope` | `untrusted-ancestors` | `process`, `untrusted-ancestors` | **process** freezes only the process that touched the bait. **untrusted-ancestors** also freezes its parents that are neither Apple platform binaries nor allowlisted, stopping at the first platform binary (your shell or Terminal is never frozen; for the same reason a stealer written as a shell script is noticed but usually not stopped, #126). Used from M4. |
| `baits` | | | Settings for the bait engine. |
| `baits.categories` | all five | `wallet`, `browser`, `aws`, `ssh`, `env`, each listed at most once and at least one in all | Which kinds of decoys to plant. Each category is still skipped wherever the safety rules forbid it ([ADR 0007](adr/0007-bait-safety-rules.md)): `wallet` and `browser` only for apps that aren't installed, and nothing ever overwrites a file. Used from M2. |

### Categories

| Category | What's planted |
|---|---|
| `wallet` | Exodus and Electrum wallet folders, each only if that app isn't installed |
| `browser` | A profile for a Chromium-family browser that isn't installed |
| `aws` | A credentials backup next to `~/.aws/credentials` (such as `credentials.bak`), never the file the AWS CLI reads |
| `ssh` | An ed25519 private key and its `.pub` with a non-default name in `~/.ssh` (such as `id_ed25519_work`), never one `ssh` offers automatically |
| `env` | A `.env` file in a new project folder inside an existing `~/Developer`, `~/Projects`, `~/code`, `~/src`, `~/dev`, `~/workspace`, `~/repos`, `~/git` or `~/GitHub` (never under `~/Desktop` or `~/Documents`, which iCloud may sync); skipped if none exists |
