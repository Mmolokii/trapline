# 0015. Only root may ask the daemon to change anything

- **Status:** Accepted
- **Date:** 2027-01-01
- **Milestone:** M5

Supersedes one part of [ADR 0004](0004-privilege-separation.md): that changes need admin group membership. The rest of it stands.

## Context

ADR 0004 lets any member of the admin group ask the daemon for changes: resume, kill, allow. The first account on a Mac is an admin, and most people never make another. Malware that runs as that user is then an admin too. It could touch a decoy, be frozen, and have a helper ask the daemon to resume it, or to allow it for good (threat T17). The socket says which user is asking, not which program.

## Options considered

### Keep the admin group

No password to type. But the daemon would undo a freeze for the program it was meant to stop.

### Check the client's code signature

Only Trapline's own program could ask, as with alerts. That isn't enough here: anyone can run `trapline resume`, so the question is who started it, which a signature doesn't answer. It also can't name Trapline reliably until releases are signed (#44).

### Ask for root

The user types `sudo trapline resume …`. An admin's malware can't do that without their password.

## Decision

The daemon accepts changes (`resume`, `kill`, and `allow` once it exists) only from uid 0. The daemon checks this for every request, not only the command line tool. Reading (`status`, and alerts for Trapline's own program) stays open to the user at the console and to admins.

## Consequences

- Resuming a program that was frozen by mistake takes a password.
- Buttons in an alert (#41) can't send the change themselves: the agent runs as the user. That part of [ADR 0008](0008-alert-ui-osascript-first-then-a-swift-helper.md) needs a way to ask for the password, or the alert shows the command to run.
- **Limit:** malware that has the user's password can use `sudo` too, and so can malware that runs in a terminal where `sudo` was used in the last few minutes, if macOS still remembers it there. That is an attacker with root, which is out of scope.
- To be looked at again once Trapline is signed, together with an alert app that can prove the user clicked.
