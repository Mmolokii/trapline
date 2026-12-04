#!/usr/bin/env python3
"""Keeps the eslogger lines a scenario recording needs (#24).

    scripts/scenario-filter.py <baits.txt> <files-dir> < raw.jsonl > kept.jsonl

A line is kept if any path in its event is a bait (one absolute path per line
in baits.txt) or a file inside <files-dir>, where the cases put copies, links
and archives. Everything else, including opens of the folders themselves, is
the recorder's own noise.
"""
import json
import sys


def paths(v):
    if isinstance(v, dict):
        for k, x in v.items():
            if k == "path" and isinstance(x, str):
                yield x
            else:
                yield from paths(x)
    elif isinstance(v, list):
        for x in v:
            yield from paths(x)


def main():
    baits = {line.rstrip("\n") for line in open(sys.argv[1]) if line.strip()}
    inside = sys.argv[2].rstrip("/") + "/"
    for line in sys.stdin:
        try:
            ev = json.loads(line).get("event", {})
        except json.JSONDecodeError:
            continue
        ps = set(paths(ev))
        # clone and copyfile name their destination as target_dir + target_name.
        for op in ev.values():
            if isinstance(op, dict) and "target_name" in op and isinstance(op.get("target_dir"), dict):
                ps.add(op["target_dir"].get("path", "") + "/" + op["target_name"])
        if ps & baits or any(p.startswith(inside) for p in ps):
            sys.stdout.write(line)


main()
