"""Says how far a simulated stealer got and what Trapline did about it (#38).

e2e_stealer_report.py <name> <pid> <trial folder>   prints one JSON line
e2e_stealer_report.py --check <results>             prints a table
"""

import datetime
import json
import os
import re
import sys
import zipfile

STEPS = ["start", "browsers", "wallets", "keys", "env", "documents", "zip-start", "zip-done", "uploaded"]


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
    return {
        "trial": name,
        "reached": [s for s in STEPS if s in steps][-1],
        "steps_ms": {s: ms(t) for s, t in steps.items()},
        "first_touch_ms": ms(min(when(r["time"]) for r in detections)) if detections else None,
        "detections": len(detections),
        "by": sorted({r["process"]["signing_id"] for r in detections}),
        "actions": sorted({f'{r["action"]["type"]} {r["process"]["signing_id"]}: {r["action"]["status"]}' for r in actions}),
        "stealer_frozen_ms": ms(when(own[0]["time"])) if own else None,
        "files_uploaded": stolen,
    }


def check(path):
    with open(path) as f:
        rows = [json.loads(line) for line in f]
    for r in rows:
        z = r["steps_ms"].get("zip-start")
        print(f'{r["trial"]:26} reached {r["reached"]:10} zip at {z} ms, first touch {r["first_touch_ms"]} ms, '
              f'frozen {r["stealer_frozen_ms"]} ms, {r["detections"]} detections, {r["files_uploaded"]} files uploaded')


if __name__ == "__main__":
    if sys.argv[1] == "--check":
        check(sys.argv[2])
    else:
        print(json.dumps(trial(sys.argv[1], int(sys.argv[2]), sys.argv[3])))
