#!/bin/bash
# Sets simulated stealers loose on a home with Trapline's decoys in it, first
# without Trapline and then with it installed and enforcing, and reports how
# far each one got (#38). It fails unless
#   - both get everything out when nothing is watching;
#   - every stealer that meets Trapline is detected;
#   - the compiled one is frozen before it starts to zip, when there are
#     documents to copy too.
# How far the shell script gets, and the compiled one in an almost empty
# home, is only reported.
#
# Only for GitHub's throwaway runners: it installs Trapline for real and the
# stealers read the real home folder.
#
# usage: e2e-stealer.sh [results.json]
set -euo pipefail

if [ "${GITHUB_ACTIONS:-}" != true ]; then
  echo "This script changes the Mac it runs on, so it only runs on GitHub's runners." >&2
  exit 1
fi

support="/Library/Application Support/Trapline"
audit=/Library/Logs/Trapline/audit.jsonl
port=8799
watching= # set once Trapline is installed
work=$(mktemp -d "$RUNNER_TEMP/stealer.XXXXXX")
results="$work/results.jsonl"

fail() {
  echo "FAILED: $*" >&2
  sudo tail -n 20 /Library/Logs/Trapline/daemon.log >&2 || true
  exit 1
}
protected() {
  printf '{"v":1,"id":1,"method":"status"}\n' | nc -U -w 2 /var/run/trapline.sock | grep -q '"protected":true'
}

# trial <name> <program|script>: runs one stealer until it finishes, or until
# it has made no progress for 10 s, and adds what happened to the results.
trial() {
  local name=$1 kind=$2 dir="$work/$1" pid listener last="" now quiet=0
  # -d: without it nc hangs up its side at once, as a background job has no
  # input, and the sender gives up halfway.
  mkdir -p "$dir/steps"
  nc -d -l 127.0.0.1 "$port" >"$dir/uploaded.zip" &
  listener=$!
  sleep 0.5
  case $kind in
  program) ./bin/stealer -home "$HOME" -staging "$dir/out" -steps "$dir/steps" -addr "127.0.0.1:$port" & ;;
  script) ./test/e2e/stealer.sh "$HOME" "$dir/out" "$dir/steps" "$port" & ;;
  esac
  pid=$!
  while kill -0 "$pid" 2>/dev/null && [ "$quiet" -lt 20 ]; do
    now=$(ls "$dir/steps"; du -sk "$dir/out" "$dir"/out.zip 2>/dev/null || true)
    if [ "$now" = "$last" ]; then quiet=$((quiet + 1)); else quiet=0 last=$now; fi
    sleep 0.5
  done
  # Records can come seconds late on a slow runner (#152): wait for the first
  # one of this trial, and say how long that took.
  local waited=0
  sleep 1
  sudo cat "$audit" 2>/dev/null >"$dir/audit.jsonl" || true
  while [ -n "$watching" ] && [ "$waited" -lt 10 ] && ! python3 scripts/e2e_stealer_report.py --noticed "$dir"; do
    sleep 1
    waited=$((waited + 1))
    sudo cat "$audit" >"$dir/audit.jsonl"
  done
  if [ "$waited" -gt 0 ]; then
    sleep 1 # for the last records
    sudo cat "$audit" >"$dir/audit.jsonl"
  fi
  echo "$waited" >"$dir/waited"
  python3 scripts/e2e_stealer_report.py "$name" "$pid" "$dir" | tee -a "$results"
  # The trial is over. A frozen process is still there, so end it.
  sudo pkill -KILL -P "$pid" 2>/dev/null || true
  sudo kill -KILL "$pid" 2>/dev/null || true
  kill "$listener" 2>/dev/null || true
  wait "$listener" 2>/dev/null || true
}

make build
go build -tags e2e -o bin/stealer ./test/e2e/stealer
if [ -d "$HOME/.ssh" ]; then chmod 700 "$HOME/.ssh"; fi # see e2e-install.sh
mkdir -p "$HOME/Developer"
sudo mkdir -p "$support"
printf 'version: 1\nmode: enforcing\n' | sudo tee "$support/config.yaml" >/dev/null
sudo ./bin/trapline baits plant

echo "== nothing is watching"
trial control-program program
trial control-script script

echo "== Trapline is installed and enforcing"
sudo ./bin/trapline install
end=$((SECONDS + 20))
until protected; do
  [ "$SECONDS" -lt "$end" ] || fail "not protected in time"
  sleep 0.5
done
watching=yes
# #155: 200 documents of 1 MB, a second eslogger, and only the compiled one.
mkdir -p "$HOME/Documents/stealer-test"
for i in $(seq 200); do head -c 1000000 /dev/urandom >"$HOME/Documents/stealer-test/$i.pdf"; done
diag="$work/diag"
mkdir "$diag"
events=$(pgrep -fl '^/usr/bin/eslogger' | head -1 | cut -d' ' -f3-)
echo "events: $events"
# shellcheck disable=SC2086
sudo python3 scripts/diag-delivery.py record "$diag" $events &
sleep 4
dirs=()
for i in $(seq 12); do
  trial "documents-program-$i" program
  dirs+=("$work/documents-program-$i")
done
rm -r "$HOME/Documents/stealer-test"
sudo pkill -TERM -f "diag-delivery.py record" || true
sleep 2
sudo chmod -R a+rX "$diag"
echo "== diagnosis"
sysctl hw.ncpu hw.model
uptime
python3 scripts/diag-delivery.py report "$diag" "${dirs[@]}"
sudo ./bin/trapline uninstall --purge >/dev/null
