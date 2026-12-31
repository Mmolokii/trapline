"""Says how far a simulated stealer got and what Trapline did about it (#38).

e2e_stealer_report.py <name> <pid> <trial folder>   prints one JSON line
e2e_stealer_report.py --check <results>             prints a table and
                                                    fails if a rule is broken
"""

import datetime
import json
import os
import re
import sys
import zipfile

STEPS = ["start", "browsers", "wallets", "keys", "env", "documents", "zip-start", "zip-done", "uploaded"]
# What the stealers can take of the 12 decoy files: all but the browser's
# Local State.
DECOYS = 11
TRIALS = 14


def when(text):
    """Seconds since 1970. Go writes up to nine decimals, Python reads six."""
    text = re.sub(r"(\.\d{1,6})\d*", r"\1", text).replace("Z", "+00:00")
    if "." in text:
        head, tail = text.split(".", 1)
        digits = re.match(r"\d+", tail).group()
        text = f"{head}.{digits:0<6}{tail[len(digits):]}"
    return datetime.datetime.fromisoformat(text).timestamp()


def trial(name, pid, folder):
    steps = {s: os.stat(p).st_mtime for s in STEPS if os.path.exists(p := os.path.join(folder, "steps", s))}
    start = steps["start"]
    ms = lambda t: round((t - start) * 1000, 1)
    records = []
    with open(os.path.join(folder, "audit.jsonl")) as f:
        for line in f:
            r = json.loads(line)
            if when(r["time"]) >= start:
                records.append(r)
    detections = [r for r in records if r["kind"] == "detection" and r["decision"]["action"] != "observe"]
    actions = [r for r in records if r["kind"] == "action"]
    own = [r for r in actions if r["process"]["pid"] == pid and r["action"]["status"] == "done"]
    stolen = 0
    archive = os.path.join(folder, "uploaded.zip")
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            stolen = sum(not i.is_dir() for i in z.infolist())
    copied = sum(len(files) for _, _, files in os.walk(os.path.join(folder, "out")))
    return {
        "trial": name,
        "reached": [s for s in STEPS if s in steps][-1],
        "steps_ms": {s: ms(t) for s, t in steps.items()},
        "first_touch_ms": ms(min(when(r["time"]) for r in detections)) if detections else None,
        "detections": len(detections),
        "by": sorted({r["process"]["signing_id"] for r in detections}),
        "actions": sorted({f'{r["action"]["type"]} {r["process"]["signing_id"]}: {r["action"]["status"]} {r["action"].get("reason", "")}'.strip() for r in actions}),
        "stealer_frozen_ms": ms(when(own[0]["time"])) if own else None,
        "files_copied": copied,
        "files_uploaded": stolen,
    }


def broken(r):
    """The rules this trial breaks."""
    name, out = r["trial"], []
    if name.startswith("control-"):
        if r["reached"] != "uploaded" or r["files_uploaded"] < DECOYS:
            out.append("it should get everything out when nothing is watching")
        return out
    if not r["detections"]:
        out.append("Trapline didn't notice it")
    if name.startswith("documents-program-"):
        if r["stealer_frozen_ms"] is None:
            out.append("it wasn't frozen")
        if "zip-start" in r["steps_ms"] or r["files_uploaded"]:
            out.append("it got as far as the zip")
    return out


def check(path):
    with open(path) as f:
        rows = [json.loads(line) for line in f]
    print(f'{"trial":24}{"reached":>11}{"zip at":>10}{"1st touch":>11}{"frozen":>9}{"copied":>8}{"uploaded":>10}  (times in ms since it started)')
    failures = [] if len(rows) == TRIALS else [f"{len(rows)} trials, not {TRIALS}"]
    for r in rows:
        cells = [r["steps_ms"].get("zip-start"), r["first_touch_ms"], r["stealer_frozen_ms"]]
        zip_at, touch, frozen = ("-" if c is None else c for c in cells)
        print(f'{r["trial"]:24}{r["reached"]:>11}{zip_at:>10}{touch:>11}{frozen:>9}{r["files_copied"]:>8}{r["files_uploaded"]:>10}')
        failures += [f'{r["trial"]}: {why}' for why in broken(r)]
    for f in failures:
        print("FAILED:", f)
    return 1 if failures else 0


if __name__ == "__main__":
    if sys.argv[1] == "--check":
        sys.exit(check(sys.argv[2]))
    else:
        print(json.dumps(trial(sys.argv[1], int(sys.argv[2]), sys.argv[3])))
