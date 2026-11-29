# Security policy

Trapline is a security tool that runs as root. Vulnerabilities in it matter more than in most software, and reports are very welcome.

## Supported versions

Trapline is pre-alpha. Until v1.0.0, only the latest commit on `main` is supported. From v1.0.0, the latest minor release receives security fixes.

## Reporting a vulnerability

**Please don't open a public issue.** Use GitHub's private vulnerability reporting: the **Report a vulnerability** button on the [Security tab](https://github.com/Mmolokii/trapline/security/advisories/new).

Include what you can: the affected version or commit, macOS version, steps to reproduce, and the impact you see.

## What to expect

- Acknowledgement within 3 working days.
- An assessment and a planned fix date within 10 working days.
- Credit in the advisory and release notes, unless you'd rather stay anonymous.
- Coordinated disclosure: we'll agree a date with you, normally within 90 days of the report.

## Scope

In scope, especially:
- Privilege escalation through the daemon, its socket, its install paths or its files.
- Ways to make the root daemon write, read, delete or follow symlinks outside the intended locations.
- Ways for an unprivileged process to freeze, kill or resume processes it shouldn't, or to change Trapline's configuration.
- Ways to fingerprint baits reliably, or to touch a bait without being detected (detection bypasses).
- Crashes of the daemon caused by crafted input.

Out of scope: attacks that already require root (see the [threat model](docs/threat-model.md)), and the documented limitations in the README (after-the-fact detection, no per-process network blocking).
