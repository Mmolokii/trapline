# 0011. Prefilter with one pass over name fields and a hash lookup

- **Status:** Accepted
- **Date:** 2026-11-29
- **Milestone:** M1 (#8)

## Context

eslogger delivers every `open` and `close` on the system: about 1,400–2,400 lines a second of ~2 KB JSON on GitHub's runners. Decoding a line costs about 8.5 µs on an Apple M4. Only lines about baits (a few names, tens at most) matter, plus the rare `signal` and `proc_suspend_resume` events. A prefilter must drop the rest from the raw bytes, cheaply, without ever dropping a line about a bait, including hard links, renames, clones and copies of one (BUILD_PROMPT §0.6). BUILD_PROMPT §0.14 said to start with a `bytes.Contains` loop and move to Aho–Corasick only if the benchmark required it.

Measurements are in [docs/performance.md](../performance.md#prefilter-m1-8).

## Options considered

### `bytes.Contains` per name

Simplest. Measured: 4.8 µs per line at 10 names, 9.7 µs at 50, 27 µs at 200, so at 50 names it costs more than decoding every line. Rejected.

### Aho–Corasick over the whole line

One pass, cost independent of the number of names. But it still walks every byte of every line through an automaton (byte by byte, without the vectorised search `bytes.Index` gets), needs a dependency or about 150 lines of our own, and matches names anywhere in the line: in signing IDs and timestamps as well as paths.

### One pass over name fields, hash lookup

JSON escapes every `"` inside a string, so the bytes `":"` only occur where a key meets a string value. One `bytes.Index` sweep therefore visits every string value. Only four keys can hold a file name (`path`, `filename`, `target_filename`, `target_name`, confirmed over every string-valued key in the fixtures). For those, the text after the last `/` is looked up in a hash set of JSON-escaped names. Process events are recognised by their `es_event_type_t` number (31, 93).

## Decision

One pass over name fields with a hash lookup, with ASCII case folding on by default. Measured: 1.74–1.97 µs per line, flat from 10 to 200 names, with folding adding about 1%; the replay pipeline is 5.2× cheaper per line than without a prefilter.

## Consequences

- The prefilter knows eslogger's JSON shape (the four key names, escaping, `event_type` numbers). If eslogger changes, the fixture and traffic property tests fail, as they do for the decoder (ADR 0002). Lines it can't classify (no readable `event_type`) are kept, never dropped.
- It matches whole names exactly, not substrings: `seed.seco.bak` doesn't match `seed.seco`. That fits the matcher, which also works on names and inodes.
- A process's own executable path is also a `path` field, so a watched name equal to a program's name keeps that program's lines. That costs decodes, never detections.
- Revisit with a native Endpoint Security client: inverted path muting would let the kernel do this filtering (BUILD_PROMPT §3, future ideas).
