#!/usr/bin/env python3
"""Summarises a bait-touch capture (#89, BUILD_PROMPT §0.9).

    scripts/summarize-touches.py <baits.json> <touches.jsonl> <trapline-cdhash> <window.json>

baits.json lists the planted baits ({path, dev, inode, category, decoy});
touches.jsonl holds `trapline debug events --json` output, already limited to
events on those baits. window.json gives the capture's start, end and the
Mac's sleep periods. Trapline's own opens (its cdhash) are left out.

Prints a JSON summary: per bait location, each process that touched it
(signing ID, team ID, platform flag, executable name), how many events, which
operations, and the first and last time. Paths under the home folder are
shown as ~/...; nothing else about the machine is kept.
"""
import collections
import json
import os
import re
import sys
from datetime import datetime, timezone


def ts(s):
    """Parses RFC 3339 with up to nanoseconds and Z or an offset (Go's
    time.Time JSON), which Python 3.9's fromisoformat can't."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$", s or "")
    if not m:
        return None
    frac = (m.group(2) or "0")[:6].ljust(6, "0")
    tz = "+00:00" if m.group(3) == "Z" else m.group(3)
    return datetime.fromisoformat(m.group(1) + "." + frac + tz)


def main():
    baits = json.load(open(sys.argv[1]))
    cdhash = sys.argv[3].lower()
    window = json.load(open(sys.argv[4]))
    home = os.path.expanduser("~")
    by_path = {b["path"]: b for b in baits}
    by_inode = {(b["dev"], b["inode"]): b for b in baits}
    start = ts(window["start"])

    def tilde(p):
        return "~" + p[len(home):] if p.startswith(home + "/") else p

    groups = collections.defaultdict(lambda: {"events": 0, "ops": collections.Counter(), "first": None, "last": None})
    total = own = 0
    for line in open(sys.argv[2]):
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        f = e.get("file") or {}
        b = by_path.get(f.get("path")) or by_inode.get((f.get("dev"), f.get("inode"))) or by_path.get(e.get("dest_path"))
        t = ts(e.get("time"))
        if b is None or t is None or t < start:
            continue  # not a bait, or before the window (the smoke test)
        total += 1
        p = e.get("process") or {}
        if cdhash and (p.get("cdhash") or "").lower() == cdhash:
            own += 1
            continue
        key = (tilde(b["path"]), b["decoy"], p.get("signing_id", ""), p.get("team_id", ""), bool(p.get("platform_binary")), os.path.basename(p.get("executable", "")))
        g = groups[key]
        g["events"] += 1
        op = e.get("op", "")
        a = e.get("access")
        if isinstance(a, int) and a:  # event.Access: 1 read, 2 write
            op += "(" + ("read" if a & 1 else "") + ("+" if a & 3 == 3 else "") + ("write" if a & 2 else "") + ")"
        elif isinstance(a, str) and a:
            op += "(" + a + ")"
        g["ops"][op] += 1
        iso = t.astimezone(timezone.utc).isoformat()
        g["first"] = min(filter(None, [g["first"], iso]))
        g["last"] = max(filter(None, [g["last"], iso]))

    rows = []
    for (path, decoy, sid, team, platform, exe), g in sorted(groups.items(), key=lambda kv: (kv[0][0], -kv[1]["events"])):
        rows.append({"bait": path, "decoy": decoy, "signing_id": sid, "team_id": team, "platform_binary": platform,
                     "executable": exe, "events": g["events"], "ops": dict(g["ops"]), "first": g["first"], "last": g["last"]})
    json.dump({"window": window, "baits": len(baits), "events_on_baits": total, "trapline_own": own, "touches": rows},
              sys.stdout, indent=2)
    print()


main()
