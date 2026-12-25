#!/usr/bin/env bash
# restart-check.sh: verify on a real Mac that Trapline still recognises its
# planted files after a restart (#91), when macOS may give the data volume a
# new device number.
#
#   scripts/restart-check.sh before   # plants every decoy and records state
#   (restart the Mac)
#   scripts/restart-check.sh after    # lists, removes, checks nothing is left
#
# Run both from Terminal.app with Full Disk Access (the app-data decoys need
# it, ADR 0013), with no baits planted. It asks for your password for sudo.
# State is kept in ~/Library/Caches/trapline-restart-check, which a restart
# doesn't clear; the summary is written to summary.txt there.
set -euo pipefail

store="$HOME/Library/Caches/trapline-restart-check"
manifest="/Library/Application Support/Trapline/manifest.json"
# A new ID every boot; kern.boottime can shift when the clock is adjusted.
boot() { sysctl -n kern.bootsessionuuid; }
dev() { stat -f %d "$HOME"; }

case "${1:-}" in
before)
  repo="$(cd "$(dirname "$0")/.." && pwd)"
  [[ -x "$repo/bin/trapline" ]] || { echo "build first: make build" >&2; exit 1; }
  mkdir -p "$store"
  cp "$repo/bin/trapline" "$store/trapline"
  bin="$store/trapline"
  if ! sudo "$bin" baits list | grep -q '^No baits planted'; then
    echo "baits are already planted; run 'sudo trapline baits remove' first" >&2
    exit 1
  fi
  sudo "$bin" baits plant
  sudo "$bin" baits list | tee "$store/before-list.txt"
  sudo cat "$manifest" | python3 -c '
import json, sys
m = json.load(sys.stdin)
for b in m["baits"]:
    for e in b["entries"]:
        print(m["home"] + "/" + e["path"])' >"$store/planted.txt"
  printf 'boot=%s\ndev=%s\n' "$(boot)" "$(dev)" >"$store/before.txt"
  echo
  echo "Planted $(wc -l <"$store/planted.txt" | tr -d ' ') path(s); home volume device number $(dev)."
  echo "Now restart the Mac, then run: scripts/restart-check.sh after"
  ;;
after)
  bin="$store/trapline"
  [[ -f "$store/before.txt" ]] || { echo "run 'scripts/restart-check.sh before' first" >&2; exit 1; }
  boot_before="$(sed -n 's/^boot=//p' "$store/before.txt")"
  dev_before="$(sed -n 's/^dev=//p' "$store/before.txt")"
  if [[ "$(boot)" == "$boot_before" ]]; then
    echo "the Mac hasn't restarted since 'before'; restart it first" >&2
    exit 1
  fi
  {
    echo "device number before: $dev_before, after: $(dev)"
    echo
    echo "== trapline baits list"
    list=0
    sudo "$bin" baits list || list=$?
    echo "(exit $list)"
    echo
    echo "== trapline baits remove"
    remove=0
    sudo "$bin" baits remove || remove=$?
    echo "(exit $remove)"
    echo
    left=0
    while IFS= read -r p; do
      if [[ -e "$p" || -L "$p" ]]; then
        # A pre-existing folder Trapline only added to (e.g. ~/Library) isn't
        # in the manifest; anything listed here was created by Trapline.
        echo "still on disk: ${p/#$HOME/~}"
        left=$((left + 1))
      fi
    done <"$store/planted.txt"
    echo "planted paths still on disk: $left"
    if ((list == 0 && remove == 0 && left == 0)); then
      echo "RESULT: pass"
    else
      echo "RESULT: FAIL"
    fi
  } 2>&1 | tee "$store/summary.txt"
  grep -q '^RESULT: pass' "$store/summary.txt"
  ;;
*)
  echo "usage: $0 before|after" >&2
  exit 2
  ;;
esac
