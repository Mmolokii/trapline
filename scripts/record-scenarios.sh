#!/usr/bin/env bash
# Records the detection edge-case matrix (#24) against real planted baits.
#
#   scripts/record-scenarios.sh        # writes testdata/scenarios/<macOS version>/
#
# Run as your normal user, from a terminal app with Full Disk Access (the
# app-data decoys need it to be planted, ADR 0013, and eslogger needs it).
# It asks for your password through sudo. Your home must have no baits
# planted. A QuickLook preview window opens for a few seconds.
#
# What it does:
#   1. starts eslogger as root in its own process group (ADR 0010)
#   2. plants every decoy with `trapline baits plant` and waits for Spotlight
#      (the "plant" window: Trapline's self-check and Spotlight's indexing)
#   3. touches the decoys one way per case, timestamping each case
#   4. stops eslogger; keeps only lines about a decoy or the work folder
#   5. scrubs user, home and host names (scripts/scrub-fixtures), refusing
#      to write anything that still names them
#   6. removes every decoy (also on any error)
#
# The raw recording never enters the repository; it's deleted on exit.
#
# shellcheck disable=SC2016 # "$1" inside sh -c '...' belongs to the inner shell
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
bin="$repo/bin/trapline"
work=$(mktemp -d /private/tmp/trapline-scenarios.XXXXXX)
# The recorder's own bookkeeping lives outside $work, so its reads of the
# manifest copy and its compiler runs aren't recorded as part of a case.
meta=$(mktemp -d /private/tmp/trapline-meta.XXXXXX)
raw="$meta/raw.jsonl"
dir="$work/files"
version=$(sw_vers -productVersion)
out="$repo/testdata/scenarios/$version"
events=(open close rename unlink link clone copyfile exchangedata truncate)
manifest="/Library/Application Support/Trapline/manifest.json"

planted=
cleanup() {
  if [[ -n "${eslogger_pid:-}" ]] && sudo kill -0 "$eslogger_pid" 2>/dev/null; then sudo kill -KILL "$eslogger_pid"; fi
  if [[ -n "$planted" ]]; then
    echo; echo "== removing the decoys"
    # Put back a decoy the rename case moved, so remove finds it.
    if [[ -n "${moved_from:-}" && -e "$dir/stolen-credentials" && ! -e "$moved_from" ]]; then mv "$dir/stolen-credentials" "$moved_from"; fi
    sudo "$bin" baits remove || echo "remove reported a problem: check with 'sudo trapline baits list'" >&2
  fi
  rm -rf "$work" "$meta"
}
trap cleanup EXIT

now() { cd / && /usr/bin/python3 -c 'from datetime import datetime, timezone; print(datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"))'; }

[[ -x "$bin" ]] || { echo "build first: make build" >&2; exit 1; }
mkdir -p "$dir"
sudo -v
if sudo test -s "$manifest" && sudo grep -q '"decoy"' "$manifest"; then
  echo "baits are already planted; run 'sudo trapline baits remove' first" >&2
  exit 1
fi

# 1. eslogger, as in scripts/record-fixtures.sh.
pidfile="$meta/eslogger.pid"
# shellcheck disable=SC2024
sudo PIDFILE="$pidfile" perl -e 'setpgrp(0, 0); open(my $f, ">", $ENV{PIDFILE}) or die; print $f $$; close $f; exec @ARGV or die "exec: $!"' /usr/bin/eslogger "${events[@]}" >"$raw" 2>"$meta/eslogger.stderr" &
sudo_pid=$!
sleep 3
eslogger_pid=$(cat "$pidfile" 2>/dev/null)
if [[ -z "$eslogger_pid" ]] || ! sudo kill -0 "$eslogger_pid" 2>/dev/null; then
  echo "eslogger exited early:" >&2
  cat "$meta/eslogger.stderr" >&2
  exit 1
fi

cases="$meta/cases.tsv"
: >"$cases"
# run <case> <decoy> <bait> <command...>: one case, timestamped.
run() {
  local name=$1 decoy=$2 bait=$3
  shift 3
  local start end
  start=$(now)
  "$@" || echo "case $name: command failed ($?)" >&2
  sleep 1
  end=$(now)
  printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$decoy" "$bait" "$start" "$end" >>"$cases"
  echo "  $name"
}

# 2. Plant, then give Spotlight time to index the new files.
echo "== planting"
start=$(now)
sudo "$bin" baits plant
planted=1
sleep 30
printf 'plant\t\t\t%s\t%s\n' "$start" "$(now)" >>"$cases"
# shellcheck disable=SC2024 # the copy is written as you, on purpose
sudo cat "$manifest" >"$meta/manifest.json"

# Paths of one planted file per decoy, from the manifest.
bait() {
  /usr/bin/python3 - "$meta/manifest.json" "$1" "$2" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
for b in m["baits"]:
    if b["decoy"] == sys.argv[2] or (sys.argv[2] == "browser" and b["category"] == "browser"):
        for e in b["entries"]:
            if not e.get("dir") and e["path"].endswith(sys.argv[3]):
                print(m["home"] + "/" + e["path"]); sys.exit(0)
sys.exit(1)
PY
}
browser=$(/usr/bin/python3 -c 'import json,sys; print([b["decoy"] for b in json.load(open(sys.argv[1]))["baits"] if b["category"]=="browser"][0])' "$meta/manifest.json")
seed=$(bait exodus seed.seco)
login=$(bait browser "Login Data")
wallet=$(bait electrum default_wallet)
creds=$(bait aws-credentials "")
key=$(bait ssh-key "") && key=${key%.pub}
pub="$key.pub"
env=$(bait dotenv .env)

# 3. The cases. Each touches a planted bait the way a stealer (or a user)
#    might.
cd "$dir"
echo "== cases"
run cat exodus "$seed" sh -c 'cat "$1" >/dev/null' _ "$seed"
run python-open "$browser" "$login" /usr/bin/python3 -c 'import sys; open(sys.argv[1], "rb").read()' "$login"
run hardlink-then-open electrum "$wallet" sh -c 'ln "$1" "$2" && cat "$2" >/dev/null' _ "$wallet" "$dir/wallet-link"
moved_from=$creds
run rename-then-open aws-credentials "$creds" sh -c 'mv "$1" "$2" && cat "$2" >/dev/null && mv "$2" "$1"' _ "$creds" "$dir/stolen-credentials"
run clone ssh-key "$key" cp -c "$key" "$dir/key-clone"
cat >"$meta/sys_copyfile.c" <<'C'
#include <stdio.h>
#include <unistd.h>
#include <sys/syscall.h>
int main(int argc, char **argv) {
  if (syscall(SYS_copyfile, argv[1], argv[2], 0644, 0) != 0) { perror("copyfile(2)"); return 1; }
  return 0;
}
C
cc -Wno-deprecated-declarations -o "$meta/sys_copyfile" "$meta/sys_copyfile.c"
run copyfile ssh-key "$pub" "$meta/sys_copyfile" "$pub" "$dir/pub-copy"
run ditto-parent exodus "$seed" ditto -c -k --sequesterRsrc "$(dirname "$(dirname "$seed")")" "$dir/exodus.zip"
run zip-parent "$browser" "$login" sh -c 'cd "$1" && zip -qr "$2" .' _ "$(dirname "$(dirname "$login")")" "$dir/profile.zip"
run quicklook-preview dotenv "$env" sh -c 'qlmanage -p "$1" >/dev/null 2>&1 & p=$!; sleep 5; kill $p 2>/dev/null; wait $p 2>/dev/null; true' _ "$env"
run truncate dotenv "$env" /usr/bin/python3 -c 'import os, sys; os.truncate(sys.argv[1], 0)' "$env"
run unlink ssh-key "$pub" rm "$pub"
cd "$repo"

# Trapline's own build, so the replay can filter Trapline's reads (#23).
# codesign prints the CDHash only at -vvv; an empty value would make every
# Trapline open look like a stranger's.
cdhash=$(codesign -dvvv "$bin" 2>&1 | sed -n 's/^CDHash=//p')
[[ -n "$cdhash" ]] || { echo "couldn't read Trapline's cdhash" >&2; exit 1; }

# 4. Stop eslogger and keep only lines about the decoys or the work folder.
sleep 2
sudo kill -TERM "$eslogger_pid"
for _ in $(seq 1 20); do sudo kill -0 "$eslogger_pid" 2>/dev/null || break; sleep 0.5; done
if sudo kill -0 "$eslogger_pid" 2>/dev/null; then sudo kill -KILL "$eslogger_pid"; fi
wait "$sudo_pid" 2>/dev/null || [[ $? -ge 128 ]]
eslogger_pid=

/usr/bin/python3 - "$meta/manifest.json" >"$meta/baits.txt" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
for b in m["baits"]:
    for e in b["entries"]:
        if not e.get("dir"):
            print(m["home"] + "/" + e["path"])
PY
filtered="$meta/filtered.jsonl"
/usr/bin/python3 -I "$repo/scripts/scenario-filter.py" "$meta/baits.txt" "$dir" <"$raw" >"$filtered"
[[ -s "$filtered" ]] || { echo "no events touch the decoys" >&2; exit 1; }

# The baits and cases, as JSON.
/usr/bin/python3 - "$meta/manifest.json" "$cases" "$cdhash" "$version" "$(sw_vers -buildVersion)" >"$meta/scenario.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
baits = []
for b in m["baits"]:
    for e in b["entries"]:
        if not e.get("dir"):
            baits.append({"path": m["home"] + "/" + e["path"], "dev": e["dev"], "inode": e["inode"],
                          "category": b["category"], "decoy": b["decoy"], "severity": b["severity"]})
cases = []
for line in open(sys.argv[2]):
    name, decoy, bait, start, end = line.rstrip("\n").split("\t")
    cases.append({"case": name, "decoy": decoy, "bait": bait, "start": start, "end": end})
json.dump({"macos": sys.argv[4], "build": sys.argv[5], "trapline_cdhash": sys.argv[3],
           "baits": baits, "cases": cases}, sys.stdout, indent=2)
print()
PY

# 5. Scrub and write.
mkdir -p "$out"
"$repo/scripts/scrub-fixtures" "$filtered" "$out/events.jsonl" "$work"
"$repo/scripts/scrub-fixtures" "$meta/scenario.json" "$out/scenario.json" "$work"
echo
echo "== wrote $out: $(wc -l <"$out/events.jsonl" | tr -d ' ') events, $(grep -c '"case"' "$out/scenario.json") windows"
