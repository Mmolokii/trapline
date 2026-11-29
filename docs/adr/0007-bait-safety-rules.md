# 0007. Bait safety rules: never overwrite, never in auto-read paths, never inside installed apps

- **Status:** Accepted
- **Date:** 2026-11-29
- **Milestone:** M0 (enforced in M2)

## Context

Baits only work where infostealers look: wallet folders, browser profiles, `~/.ssh`, `~/.aws`, project `.env` files. Those are also places where real tools read files on their own. A bait in the wrong place breaks the user's tools, or worse, damages real data, and produces a stream of false alerts that teaches the user to ignore Trapline.

Examples of what goes wrong without rules:
- A fake `~/.ssh/id_ed25519` is offered by `ssh` on every connection: auth failures and an alert per `git push`.
- A fake `~/.aws/credentials` makes the AWS CLI use fake keys.
- A fake MetaMask vault written inside a real Chrome profile can corrupt the extension's storage.
- Overwriting an existing file destroys user data.

## Decision

The planner enforces these rules in code, and each has a test:

1. **Never overwrite.** If the target path exists, skip it (create with `O_EXCL`).
2. **Never plant in paths real tools read automatically.** A deny list per category (e.g. `~/.ssh/id_*`, `~/.ssh/config`, `~/.aws/credentials`, `~/.aws/config`, `~/.netrc`, `~/.npmrc`, `~/.docker/config.json`, `~/.kube/config`). Decoys use plausible names next to them instead (e.g. `~/.ssh/id_ed25519_github_old`, `~/.aws/credentials.bak`).
3. **Never write inside the data directory of an installed app.** App-data baits (wallets, browser profiles, Telegram, Discord) are planted only when that app isn't installed, at the path stealers probe for it.
4. **Only inside the user's home directory**, owned by the user, with permissions matching what the real app would create.
5. **Removable without residue.** Every created file *and directory* is recorded in the manifest; `remove` deletes only what's recorded, only if its inode still matches, and removes directories only if they're empty.

## Consequences

- Fewer bait locations than "plant everywhere stealers look", traded for zero breakage. If an app is installed, its real data is the target and Trapline can't protect it with a decoy; the README says so.
- Installed-app detection (M2) has to be reliable: `/Applications`, `~/Applications`, Launch Services lookup by bundle ID, and the app's data directory existing.
- The deny list needs maintaining as tools change; each entry carries a comment saying which tool reads it.
