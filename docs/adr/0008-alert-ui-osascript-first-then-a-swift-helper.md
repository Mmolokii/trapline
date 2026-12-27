# 0008. Show alerts with osascript first, then with a small Swift helper app

- **Status:** Proposed
- **Date:** 2026-12-27
- **Milestone:** M6 (#39; built in #40 and #41)

## Context

When something touches a decoy, the user should see it within a second, with enough detail to decide, and buttons to resume, kill or always allow the program. The daemon runs as root and can't show anything in a user's session. `trapline agent`, a LaunchAgent of the logged-in user, gets the incidents over the socket ([ADR 0004](0004-privilege-separation.md)). This ADR decides what the agent draws with.

Constraints:
- `trapline` is one bare Go program, not an app bundle ([ADR 0001](0001-go-single-binary.md)).
- There is no signing identity until M7, so whatever we choose has to work ad-hoc signed.
- What is shown contains names an attacker chose.
- An alert can be missed: notifications need the user's permission, and Focus hides them.
- It must build with Apple's Command Line Tools, as the rest does, and on GitHub's runners.

## Measurements

On a Mac16,12 (Apple M4, macOS 27.2.1, Swift 6.4.2, Command Line Tools only, no Xcode):

| Question | Result |
|---|---|
| Can a bare program use `UNUserNotificationCenter`? | No. `current()` ends the program: `NSInternalInconsistencyException: bundleProxyForCurrentProcess is nil` |
| The same program in an ad-hoc signed `.app`? | Yes: it reads its notification settings, status 0 (the user hasn't been asked yet) |
| Does it build without Xcode? | Yes, with `swiftc`. The test program is 54 KB |
| What can AppleScript show? (`StandardAdditions.sdef`) | `display notification`: text, title, subtitle, sound; no buttons. `display alert` and `display dialog`: up to three buttons, and a time after which they close |

Not measured yet: that an ad-hoc signed helper's notification really appears, and how macOS treats its permission after an update changes its code hash. #41 has to show both before it relies on them.

## Options considered

### osascript

The agent runs `/usr/bin/osascript`. Nothing to build, sign or install. A notification has no buttons, and macOS shows it as coming from a script, not from Trapline. `display alert` has three buttons, but no room for the process tree, no fourth choice such as "decide later", and any program can show one that looks the same.

### A small Swift helper app

A `Trapline.app` with no Dock icon, which the agent starts. It gives notifications with buttons under Trapline's own name, and a real window with standard controls, which work with the keyboard and VoiceOver. It costs a second language, a second thing to sign and install, and a permission request.

### cgo with AppKit and UserNotifications in `trapline`

One binary, but as measured it can't post a notification unless `trapline` itself becomes an app bundle. That would move the program that holds Full Disk Access, and link AppKit into the root daemon. AppKit also needs the main thread, which Go's scheduler doesn't give up easily. Objective-C inside Go is harder to read and test than a separate Swift program.

## Decision

1. **#40 uses osascript**, for a notification without buttons that names the program, the decoy and what was done.
2. **#41 adds a Swift helper app** for notifications with buttons and the detail window. osascript stays as the fallback if the helper can't run.
3. **The helper only draws.** The agent keeps the connection to the daemon. It gives the helper one incident as JSON on standard input, and reads the chosen button from standard output. The helper opens no socket or file and starts no program.
4. **A freeze opens the window** instead of only posting a notification, because a notification can be switched off or hidden by Focus.
5. **The helper is installed next to the daemon**, in the folder only root can change, and is started from there.

This doesn't decide who may resume, kill or allow. That is T17 in the [threat model](../threat-model.md), decided in #33. A button is only a request, and the daemon applies the same rule to it as to the CLI.

## Consequences

- #40 can ship before any Swift exists, and people who never run the helper still get told.
- The build gets a Swift step, `helper/`, with its own tests, and M7 signs and notarizes two things.
- Names from an incident must never become code or markup. They go to osascript as arguments, never inside the script's text, and the helper shows them as plain text with invisible characters escaped.
- A program of the same user can kill the agent or the helper, or show a window that imitates it. So nothing depends on them: the daemon has frozen and recorded before anything is shown, and #40 makes the agent's death an incident.
- We'd know this was wrong if the helper needed the socket or its own state, or if macOS kept asking for notification permission after every update until M7.
