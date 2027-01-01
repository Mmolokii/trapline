# How work is run

A solo project run the way a small team would run it, so the history is reviewable.

## 1. Units of work

- **Milestones** (M0–M8) come from [BUILD_PROMPT §6](../BUILD_PROMPT.md#6-implementation-plan); each has a "done when" exit test.
- **Issues** (from the Task template) are the unit of work: one goal, acceptance criteria that are observable and testable, a milestone label and an area label.
- **PRs** close exactly one issue (`Closes #N`), enforced by `pr-hygiene.yml`. Trivial fixes may use the `no-issue` label instead.

## 2. Flow

1. Write the issue with acceptance criteria before starting anything over 30 minutes.
2. Branch: `feat/<issue>-slug`.
3. Small conventional commits; `make ci` green before pushing.
4. PR with the template filled in, real test output, risk and rollback. `scripts/open-pr.sh` opens it, and refuses if `make ci` hasn't passed for that commit. This catches mistakes; the required checks on GitHub stay the real gate.
5. Merge when every check is green and `mergeStateStatus` is `CLEAN`. Squash only.
6. Update `PROGRESS.md` in the PR that changes the status of a milestone.

### While the author is away

An agent may work alone when the author says so ("continue overnight"). The rules are in [the `unattended` skill](../../.claude/skills/unattended/SKILL.md), and the limits and the merge policy in `scripts/unattended.sh`:

- It takes only issues that the author labelled `ready`. `hold` on an issue or PR stops work on it.
- A run ends after 8 hours, 3 new PRs or 2 merges.
- It merges nothing unless the author turned that on for the run. Then it may merge changes to the ordinary docs the script lists, and fixes inside an existing decoy's generator, with new tests at the end of its test file. Everything else waits for the author.

## 3. Definition of Done

A change is done when:
- Every acceptance criterion is demonstrated in the PR (test output, recording, or command output).
- `make ci` passes and all required checks are green.
- Safety checklist items hold for anything that runs as root, touches user files or acts on processes.
- Docs and ADRs are updated where behaviour or decisions changed.
- Any shortcut taken is logged as an issue.

## 4. Labels

Defined in [`.github/labels.json`](../../.github/labels.json) and synced by `labels.yml`. `security-sensitive` means the PR must tick the safety section of the template. `needs-adr` blocks merge until the ADR lands. Only the author puts `ready` on an issue or takes `hold` off.
