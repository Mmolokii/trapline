# 0006. YAML for configuration, JSON for state, JSON Lines for the audit log

- **Status:** Accepted
- **Date:** 2026-11-29
- **Milestone:** M0 (implemented in M2–M5)

## Context

Trapline stores three kinds of data: configuration people edit (mode, severities, sinks, allowlist), state the daemon owns (the bait manifest), and a forensic audit trail that must be append-only, survive crashes mid-write, and be easy to search.

## Options considered

- **YAML** for everything: comments and readable diffs, but parsing ambiguity (the "Norway problem") is a poor fit for machine-written state.
- **JSON** for everything: unambiguous, but no comments, so it's unfriendly for hand-edited config.
- **SQLite** for state and logs: queryable, but a cgo or large pure-Go dependency, and overkill for an append-only log of a few events a day.
- **TOML** for config: fine, less familiar to most users than YAML.

## Decision

- Config: YAML, at `/Library/Application Support/Trapline/config.yaml`. Strict decoding (unknown keys are errors), validated at load, with every key documented in `docs/configuration.md`.
- State (bait manifest, allowlist written by the CLI): JSON, written atomically (write a temp file, `fsync`, rename).
- Audit log: JSON Lines at `/Library/Logs/Trapline/audit.jsonl`, one self-contained record per line, `fsync`ed per record, rotated by size with a fixed number of kept files.

## Consequences

- A crash mid-write loses at most the last, partial line; the reader skips a truncated final line instead of failing.
- `jq` works on the audit log out of the box, which is what an incident responder will reach for.
- We take one YAML dependency (chosen in M2, with justification in the PR).
- If `trapline logs` queries over large histories become slow, SQLite can replace the reader without changing the on-disk JSONL (keep it as the source of truth).
