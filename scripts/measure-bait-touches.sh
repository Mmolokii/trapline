#!/usr/bin/env bash
# Measures which processes touch each bait location over a day (#89,
# BUILD_PROMPT §0.9).
#
#   scripts/measure-bait-touches.sh [hours]     # default 24; decimals allowed
#   TRAPLINE_KEEP_AWAKE=1 scripts/measure-bait-touches.sh
#                                               # also stop idle sleep (caffeinate -i)
#
# A sleeping Mac runs nothing, so a day with normal sleep observes only the
# awake hours; the summary reports both.
#
# Run as your normal user, from a terminal app with Full Disk Access (the
# app-data decoys need it, ADR 0013), with no baits planted. It asks for your
# password through sudo once; keep the window open. Ctrl-C ends it early and
# still cleans up.
#
# What it does:
#   1. plants every decoy (`trapline baits plant`)
#   2. runs `trapline debug events --json` on the planted files (the real
#      eslogger source, prefilter and decoder) and keeps only events on the
#      exact bait paths or inodes. Same-named files of real apps (your
#      browser's own "Login Data") are never written down
#   3. after [hours], or Ctrl-C, removes every decoy
#   4. records the Mac's sleep periods in that window (`pmset -g log`), so
#      the summary says how much of the day was actually observed
#   5. writes the summary to ~/Library/Caches/trapline-measure/summary.json
#      and deletes the raw capture
set -euo pipefail

hours=${1:-24}
repo=$(cd "$(dirname "$0")/.." && pwd)
bin="$repo/bin/trapline"
# Not /private/tmp: macOS empties it on restart, and a restart during the
# run must not lose what was captured so far. Deleted after summarising.
store="$HOME/Library/Caches/trapline-measure"
mkdir -p "$store"
meta=$(mktemp -d "$store/run.XXXXXX")
summary="$store/summary.json"
manifest="/Library/Application Support/Trapline/manifest.json"

planted=''
events_pid=''
cleanup() {
  if [[ -n "${keepalive:-}" ]]; then kill "$keepalive" 2>/dev/null || true; fi
  if [[ -n "$events_pid" ]] && sudo kill -0 "$events_pid" 2>/dev/null; then sudo kill -TERM "$events_pid"; sleep 2; fi
  if [[ -n "$planted" ]]; then
    echo; echo "== removing the decoys"
    sudo "$bin" baits remove || echo "remove reported a problem: check with 'sudo trapline baits list'" >&2
  fi
  rm -rf "$meta"
}
trap cleanup EXIT
trap 'echo; echo "stopping early"; stop=1' INT TERM

[[ -x "$bin" ]] || { echo "build first: make build" >&2; exit 1; }
sudo -v
# Keep sudo's credentials fresh for the whole run: the cleanup a day later
# needs sudo, and the cached password expires after five minutes. (The first
# run of this script sat at a password prompt instead of removing the decoys.)
while sleep 60; do sudo -n -v 2>/dev/null || exit; kill -0 $$ 2>/dev/null || exit; done &
keepalive=$!
if sudo test -s "$manifest" && sudo grep -q '"decoy"' "$manifest"; then
  echo "baits are already planted; run 'sudo trapline baits remove' first" >&2
  exit 1
fi
cdhash=$(codesign -dvvv "$bin" 2>&1 | sed -n 's/^CDHash=//p')
[[ -n "$cdhash" ]] || { echo "couldn't read Trapline's cdhash" >&2; exit 1; }

# 1. Plant.
echo "== planting"
sudo "$bin" baits plant
planted=1
# shellcheck disable=SC2024 # the copy is written as you, on purpose
sudo cat "$manifest" >"$meta/manifest.json"
/usr/bin/python3 - "$meta/manifest.json" >"$meta/baits.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
baits = [{"path": m["home"] + "/" + e["path"], "dev": e["dev"], "inode": e["inode"],
          "category": b["category"], "decoy": b["decoy"]}
         for b in m["baits"] for e in b["entries"] if not e.get("dir")]
json.dump(baits, sys.stdout)
PY
paths=()
while IFS= read -r p; do paths+=(--path "$p"); done < <(/usr/bin/python3 -c 'import json,sys; [print(b["path"]) for b in json.load(open(sys.argv[1]))]' "$meta/baits.json")

# 2. Capture, keeping only events on the baits themselves.
# shellcheck disable=SC2024 # output is written as you, on purpose
sudo "$bin" debug events --json "${paths[@]}" 2>"$meta/events.stderr" \
  | /usr/bin/python3 -u -c '
import json, sys
baits = json.load(open(sys.argv[1]))
paths = {b["path"] for b in baits}
inodes = {(b["dev"], b["inode"]) for b in baits}
for line in sys.stdin:
    try:
        e = json.loads(line)
    except json.JSONDecodeError:
        continue
    f = e.get("file") or {}
    if f.get("path") in paths or (f.get("dev"), f.get("inode")) in inodes or e.get("dest_path") in paths:
        sys.stdout.write(line)
' "$meta/baits.json" >"$meta/touches.jsonl" &
sleep 3
events_pid=$(pgrep -f "trapline debug events --json" | head -1 || true)
if ! pgrep -f "trapline debug events --json" >/dev/null; then
  echo "the capture didn't start:" >&2
  cat "$meta/events.stderr" >&2
  exit 1
fi

# Smoke test: read one decoy and wait for its event, so a broken capture
# fails now rather than after a day. It happens before the window starts,
# and the summary ignores everything before the start.
probe=$(/usr/bin/python3 -c 'import json,sys; print(next(b["path"] for b in json.load(open(sys.argv[1])) if b["decoy"] == "dotenv" or b["category"] == "aws"))' "$meta/baits.json")
head -c 1 "$probe" >/dev/null
for _ in $(seq 1 30); do grep -qF "$(basename "$probe")" "$meta/touches.jsonl" && break; sleep 1; done
if ! grep -qF "$(basename "$probe")" "$meta/touches.jsonl"; then
  echo "smoke test failed: reading a decoy produced no event in 30 s" >&2
  cat "$meta/events.stderr" >&2
  exit 1
fi
echo "smoke test passed: a read of a decoy was captured"
sleep 2

if [[ "${TRAPLINE_KEEP_AWAKE:-}" == 1 ]]; then
  caffeinate -i -w $$ &
  echo "keeping the Mac awake (caffeinate -i) until this script ends"
fi
start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
secs=$(/usr/bin/python3 -c 'import sys; print(int(float(sys.argv[1]) * 3600))' "$hours")
echo "== capturing for $hours h from $start (Ctrl-C to stop early); keep this window open"
stop=
began=$(date +%s)
end_at=$(( began + secs ))
while [[ -z "$stop" && $(date +%s) -lt $end_at ]]; do
  sleep 60 || true
  if (( ( $(date +%s) - began ) % 3600 < 60 )); then
    echo "  $(date '+%H:%M'): $(wc -l <"$meta/touches.jsonl" | tr -d ' ') events on baits so far"
  fi
  if ! pgrep -f "trapline debug events --json" >/dev/null; then
    echo "the capture stopped by itself:" >&2
    tail -20 "$meta/events.stderr" >&2
    break
  fi
done
end=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# 3. Stop the capture and remove the decoys.
for p in $(pgrep -f "trapline debug events --json"); do sudo kill -TERM "$p" 2>/dev/null || true; done
sleep 2
events_pid=
echo; echo "== removing the decoys"
sudo "$bin" baits remove
planted=

# 4. Sleep periods in the window.
pmset -g log | /usr/bin/python3 -c '
import json, re, sys
from datetime import datetime, timezone
start = datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00"))
end = datetime.fromisoformat(sys.argv[2].replace("Z", "+00:00"))
# State lines pad the word ("Wake          "); "Wake Requests" lines are
# scheduled future wakes, not wakes, and have a single space.
pat = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{4}) (Sleep|Wake|DarkWake)\s{2,}")
asleep, since = 0.0, None
for line in sys.stdin:
    m = pat.match(line)
    if not m:
        continue
    t = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S %z")
    if t < start or t > end:
        continue
    if m.group(2) == "Sleep":
        since = t
    elif since is not None:
        asleep += (t - since).total_seconds()
        since = None
if since is not None:
    asleep += (end - since).total_seconds()
span = (end - start).total_seconds()
json.dump({"start": sys.argv[1], "end": sys.argv[2], "hours": round(span / 3600, 2),
           "asleep_hours": round(asleep / 3600, 2), "awake_hours": round((span - asleep) / 3600, 2)}, sys.stdout)
' "$start" "$end" >"$meta/window.json"

# 5. Summarise; the raw capture is deleted with $meta on exit.
/usr/bin/python3 -I "$repo/scripts/summarize-touches.py" "$meta/baits.json" "$meta/touches.jsonl" "$cdhash" "$meta/window.json" >"$summary"
echo
echo "== summary written to $summary"
/usr/bin/python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); print(json.dumps(s["window"])); print(s["events_on_baits"], "events on baits,", s["trapline_own"], "by Trapline itself,", len(s["touches"]), "(bait, process) pairs")' "$summary"
