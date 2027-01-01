# 0014. Don't subscribe to `close` events

- **Status:** Accepted
- **Date:** 2027-01-01
- **Milestone:** M5.5

## Context

eslogger writes every event it is asked for, on the whole system, as about 2 KB of JSON per line, and can't filter by path. When a Mac is busy it falls behind, and a touched decoy's event waits behind everything before it. On GitHub's runners, freezes that usually took 15 to 240 ms sometimes took over a second (#155). In the slow ones whose time was split, all but about 1 ms was spent before Trapline had read the event.

More than half of the lines are `close` events. Trapline acts on a `close` only if the file was changed while it was open, and drops all others.

## Options considered

### Keep `close`

Sees a decoy changed through a file that was already open when Trapline started, or whose `open` was lost. Costs more than half of eslogger's work.

### Drop `close`

A process must open a file before it can read or change it, and the `open` is already a detection. Measured in alternating rounds: 34 to 74% fewer lines, 34 to 72% less CPU time for eslogger, and events arrive sooner ([performance.md](../performance.md#without-close-events-m55-161)).

### Endpoint Security directly

It can mute paths, so only events that matter are delivered. It needs an entitlement from Apple ([ADR 0002](0002-eslogger-as-the-first-event-source.md)), so it's not an option yet.

## Decision

Trapline subscribes to every operation it decodes except `close`. The decoder and matcher still understand `close`, for recordings.

## Consequences

- Events on a busy Mac wait less. They can still be late: without `close` the slowest in each round was 300 to 850 ms old.
- **Given up:** a decoy changed through a file that was opened before Trapline started watching it, or whose `open` event was lost, is no longer noticed. Reading through such a file never was.
- A recorded attack that raises an alert only through its `close` event would show this decision was wrong. `TestAlertsDoNotNeedClose` checks the recordings we have.
