#!/bin/bash
# Installs Trapline for real, checks that it runs, survives a crash and an
# update, uninstalls it, and checks that nothing is left (#32).
#
# Only for GitHub's throwaway runners: it uses the real paths, plants decoys
# in the home folder and removes the logs. SIP is off there, so Full Disk
# Access isn't needed.
set -euo pipefail

if [ "${GITHUB_ACTIONS:-}" != true ]; then
  echo "This script changes the Mac it runs on, so it only runs on GitHub's runners." >&2
  exit 1
fi

label=io.github.mmolokii.trapline.daemon
agent=gui/$(id -u)/io.github.mmolokii.trapline.agent
support="/Library/Application Support/Trapline"
manifest="$support/manifest.json"

fail() {
  echo "FAILED: $*" >&2
  sudo tail -n 20 /Library/Logs/Trapline/daemon.log >&2 || true
  exit 1
}
# What Trapline leaves in the system's folders.
scan() {
  sudo find /Library /private/var/run /private/var/db /private/etc /usr/local/bin "$HOME/Library/LaunchAgents" \
    -iname '*trapline*' -not -path '/Library/Developer/*' 2>/dev/null || true
}
daemon_pid() { sudo launchctl print "system/$label" | awk '$1 == "pid" { print $3 }'; }
status() { printf '{"v":1,"id":1,"method":"status"}\n' | nc -U -w 2 /var/run/trapline.sock; }
within() { # within <seconds> <what> <command...>
  local end=$((SECONDS + $1)) what=$2
  shift 2
  until "$@"; do
    [ "$SECONDS" -lt "$end" ] || fail "not in time: $what"
    sleep 0.5
  done
}
protected() { status | grep -q '"protected":true'; }

[ -z "$(scan)" ] || fail "Trapline is already on this Mac: $(scan)"

echo "== install"
sudo ./bin/trapline install
[ "$(stat -f '%Su:%Sg %Lp' "$support/bin/trapline")" = "root:wheel 755" ] || fail "the program's owner or mode"
[ "$(stat -f '%Su:%Sg %Lp' "/Library/LaunchDaemons/$label.plist")" = "root:wheel 644" ] || fail "the job's owner or mode"
# The runners' ~/.ssh is open to everyone, and Trapline rightly plants nothing
# in such a folder.
if [ -d "$HOME/.ssh" ]; then chmod 700 "$HOME/.ssh"; fi
sudo ./bin/trapline baits plant
within 20 "protection" protected
status

echo "== doctor"
sudo "$support/bin/trapline" doctor
logs=$(sudo "$support/bin/trapline" logs)
if grep 'trapline (PID' <<<"$logs"; then fail "the daemon took doctor for a thief"; fi

echo "== the agent shows alerts"
watched() { status | grep -q '"agent":true'; }
agent_pid() { launchctl print "$agent" | awk '$1 == "pid" { print $3 }'; }
within 20 "the agent" watched
[ "$(ps -o uid= -p "$(agent_pid)" | tr -d ' ')" = "$(id -u)" ] || fail "the agent doesn't run as the user"
launchctl bootout "$agent"
unwatched() { ! watched; }
within 60 "noticing that the agent is gone" unwatched
"$support/bin/trapline" agent 2>"$RUNNER_TEMP/agent.log" &
by_hand=$!
within 20 "the agent started by hand" watched
# How long from the touch, as Endpoint Security dates it, to the notification.
decoys() {
  sudo cat "$manifest" | python3 -c '
import json, os, sys
m = json.load(sys.stdin)
paths = [os.path.join(m["home"], e["path"]) for b in m["baits"] for e in b["entries"]]
print("\n".join(p for p in paths if os.path.isfile(p)))'
}
touched=0
while IFS= read -r decoy; do
  cat "$decoy" >/dev/null
  touched=$((touched + 1))
  sleep 2
done < <(decoys | head -n 5)
shown() { [ "$(grep -c 'msg=shown' "$RUNNER_TEMP/agent.log")" -ge "$touched" ]; }
within 20 "$touched notifications" shown
cat "$RUNNER_TEMP/agent.log"
if grep -Eo 'after=.*' "$RUNNER_TEMP/agent.log" | grep -Ev '^after=[0-9.]+ms$'; then fail "a notification took a second or more"; fi

echo "== the agent says when protection stops, and when it's back"
said() { grep -q "protected=$1" "$RUNNER_TEMP/agent.log"; }
if grep "protected=" "$RUNNER_TEMP/agent.log"; then fail "a notice although nothing was wrong"; fi
sudo launchctl bootout "system/$label"
within 120 "the notice that protection has stopped" said false
grep 'protected=false' "$RUNNER_TEMP/agent.log" | grep -q "the daemon isn't running" || fail "the notice gives the wrong reason"
sudo launchctl bootstrap system "/Library/LaunchDaemons/$label.plist"
within 120 "the notice that protection is back" said true
grep 'protected=' "$RUNNER_TEMP/agent.log"
[ "$(grep -c 'protected=' "$RUNNER_TEMP/agent.log")" -eq 2 ] || fail "more than one notice each"
kill "$by_hand"
wait "$by_hand" || true

echo "== killing the agent"
launchctl bootstrap "gui/$(id -u)" "/Library/LaunchAgents/${agent##*/}.plist"
within 20 "the agent again" watched
old=$(agent_pid)
kill -9 "$old"
tampered() { sudo "$support/bin/trapline" logs | grep -q 'tampered (stop-agent)'; }
within 20 "the record of the attempt" tampered
back() { local p; p=$(agent_pid); [ -n "$p" ] && [ "$p" != "$old" ] && watched; }
within 40 "a new agent" back

echo "== a crash: launchd starts it again"
# Fill the daemon's own log, so that it has to start a new part (#117).
head -c 11000000 /dev/zero | sudo tee -a /Library/Logs/Trapline/daemon.log >/dev/null
old=$(daemon_pid)
sudo kill -9 "$old"
restarted() { local p; p=$(daemon_pid); [ -n "$p" ] && [ "$p" != "$old" ]; }
within 30 "a restart" restarted
within 20 "protection after the restart" protected
[ "$(sudo stat -f %z /Library/Logs/Trapline/daemon.log.1)" -ge 11000000 ] || fail "the full log wasn't moved aside"
[ "$(sudo stat -f %z /Library/Logs/Trapline/daemon.log)" -lt 100000 ] || fail "the daemon's log is still too large"
sudo grep -q 'configuration loaded' /Library/Logs/Trapline/daemon.log || fail "the daemon doesn't write to its new log"

echo "== install again, as an update"
sudo ./bin/trapline install
within 20 "protection after the update" protected
within 40 "the agent after the update" watched

echo "== uninstall"
sudo cat "$manifest" >"$RUNNER_TEMP/manifest.json"
sudo ./bin/trapline uninstall --purge
left=$(scan)
[ -z "$left" ] || fail "left behind: $left"
if sudo launchctl print "system/$label" >/dev/null 2>&1; then fail "launchd still has the job"; fi
if launchctl print "$agent" >/dev/null 2>&1; then fail "launchd still has the agent"; fi
python3 - "$RUNNER_TEMP/manifest.json" <<'PY' || fail "decoys left behind"
import json, os, sys
m = json.load(open(sys.argv[1]))
paths = [os.path.join(m["home"], e["path"]) for b in m["baits"] for e in b["entries"]]
left = [p for p in paths if os.path.lexists(p)]
print(f"{len(paths)} decoy paths checked, {len(left)} left", *left, sep="\n  ")
sys.exit(1 if left or not paths else 0)
PY
echo "✓ installed, restarted, updated and uninstalled; nothing is left"
