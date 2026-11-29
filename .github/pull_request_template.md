Closes #

## What

<!-- One or two sentences. -->

## Why

<!-- The problem, or the milestone item it delivers. Link the ADR or issue. -->

## How it was tested

<!-- Commands and their real output. Numbers need the machine spec (model, chip, macOS version). -->

## Risk and rollback

<!-- What could break on a user's Mac, who would notice, and how to undo it. -->

## Definition of Done

**Code and tests**
- [ ] Acceptance criteria met and covered by tests
- [ ] `make ci` passes locally
- [ ] Bug fix includes a test that failed before the fix
- [ ] Decoder or parser changes have fuzz coverage

**Safety** (anything that runs as root, touches the user's files, or acts on processes)
- [ ] Bait safety rules hold (ADR 0007): no overwrite, no auto-read paths, nothing inside installed apps
- [ ] pidversion checked before acting on a process (ADR 0003)
- [ ] No file contents, secrets or home-directory paths in logs or fixtures
- [ ] Threat model updated if a trust boundary changed

**Docs**
- [ ] DESIGN / configuration / troubleshooting updated where behaviour changed
- [ ] ADR for any decision someone might ask "why?" about
- [ ] PROGRESS.md updated

**Not applicable:** <!-- list items above that don't apply, so unticked boxes are explained -->
