#!/bin/bash
# #155, not for merging. Only for GitHub's throwaway runners.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] || { echo "only on GitHub's runners" >&2; exit 1; }
work=$(mktemp -d "$RUNNER_TEMP/diag.XXXXXX")
go build -tags e2e -o bin/stealer ./test/e2e/stealer
mkdir -p "$HOME/Documents/stealer-test"
for i in $(seq 200); do head -c 1000000 /dev/urandom >"$HOME/Documents/stealer-test/$i.pdf"; done
uptime
round=0
for which in all noclose all noclose all noclose; do
  round=$((round + 1))
  d="$work/r$round"; mkdir "$d"
  # Trapline's events.
  sudo env WHICH=$which python3 scripts/diag-compare.py record "$d" 24 $EVENTS &
  rec=$!
  sleep 2
  for i in $(seq 8); do
    mkdir -p "$work/$round-$i/steps"
    nc -d -l 127.0.0.1 8799 >/dev/null & nc=$!
    sleep 0.5
    ./bin/stealer -home "$HOME" -staging "$work/$round-$i/out" -steps "$work/$round-$i/steps" -addr 127.0.0.1:8799 || true
    kill $nc 2>/dev/null || true
    sleep 1
  done
  wait $rec
  sudo chmod -R a+rX "$d"
  echo "== round $round: $which"
  python3 scripts/diag-compare.py report "$d"
  uptime
done
