# Branch protection for `main`

Repository settings can't be committed, so this file and [`branch-protection.ruleset.json`](branch-protection.ruleset.json) are their source of truth. Any change to the settings updates both files in the same PR, with the API output showing it.

`main` is protected by one repository ruleset named `main` (id 28333604). Classic branch protection stays off, so there's a single source of truth.

## Current settings (verified 2026-11-29, after #54 added the live eslogger checks)

```
$ gh api repos/Mmolokii/trapline/rulesets/28333604 --jq '...'
{"bypass_actors":[],"enforcement":"active","id":28333604,"name":"main","rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_linear_history"},{"approvals":0,"merge_methods":["squash"],"thread_resolution":true,"type":"pull_request"},{"checks":["Lint, test, build (macos-15)","Lint, test, build (macos-26)","Conventional title and linked issue","Analyze (go)","Analyze (actions)","Dependency review","Workflow security (zizmor)","Live eslogger (macos-15)","Live eslogger (macos-26)"],"strict":true,"type":"required_status_checks"}]}

$ gh api repos/Mmolokii/trapline --jq '{squash: .allow_squash_merge, merge: .allow_merge_commit, rebase: .allow_rebase_merge, delete_branch: .delete_branch_on_merge}'
{"delete_branch":true,"merge":false,"rebase":false,"squash":true}
```

Code security: secret scanning and push protection on (GitHub default for public repos), Dependabot alerts on (needed by the `Dependency review` check), private vulnerability reporting on (`SECURITY.md` relies on it).

## Rules and why

| Rule | Setting | Why |
|---|---|---|
| Require a pull request | On, **0 approvals** | No direct pushes. Zero approvals because GitHub never lets authors approve their own PR, so for a solo maintainer any non-zero count blocks every merge. Raise to 1 when a second maintainer joins |
| Resolve review threads | On | CodeQL alerts and review comments must be dealt with before merge |
| Merge methods | Squash only | One conventional commit per PR on `main` |
| Required status checks | The 9 below, branch up to date | A check that isn't required is decoration |
| Linear history, no force push, no deletion | On | `main` is append-only; reverts are clean |
| Bypass list | Empty | Applies to admins and the owner too |
| Delete head branch on merge | On (repo setting) | Tidy branches; GitHub retargets stacked PRs |

### Required checks

| Check | Workflow |
|---|---|
| `Lint, test, build (macos-15)`, `Lint, test, build (macos-26)` | ci.yml |
| `Conventional title and linked issue` | pr-hygiene.yml |
| `Analyze (go)`, `Analyze (actions)` | security.yml (CodeQL) |
| `Dependency review` | security.yml |
| `Workflow security (zizmor)` | security.yml |
| `Live eslogger (macos-15)`, `Live eslogger (macos-26)` | e2e.yml (real eslogger as root; runners have SIP off, so not Full Disk Access) |

Before adding a check here, confirm it has reported at least once. Requiring a check that never reports blocks every PR.

## Emergency procedure (no bypass)

There's no admin bypass. The emergency path is a revert through a normal PR: open the merged PR on GitHub → **Revert**, let checks run, merge, then fix forward. Note the incident in `PROGRESS.md`.

## Apply (fresh repo or fork)

```bash
gh api -X POST repos/Mmolokii/trapline/rulesets --input docs/branch-protection.ruleset.json
```

```bash
gh api -X PATCH repos/Mmolokii/trapline -f allow_squash_merge=true -f allow_merge_commit=false -f allow_rebase_merge=false -f delete_branch_on_merge=true
```

Also enable, under Settings → Code security: private vulnerability reporting, secret scanning and push protection, Dependabot alerts.
