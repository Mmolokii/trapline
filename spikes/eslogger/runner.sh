#!/usr/bin/env bash
# Issue #3 spike, GitHub runner half. Needs passwordless sudo (GitHub's macOS
# runners have it). Runs three experiments and writes every report to
# $OUT_DIR:
#   1. direct:  root runs the spike, eslogger in the same / a new process group
#   2. launchd: the spike as a LaunchDaemon (root), as Trapline's daemon will run
#   3. launchd-fda: if 2 fails for want of Full Disk Access and SIP is off,
#      grant FDA to the spike binary in the system TCC database and retry
# Experiments report their own exit codes; one failing doesn't stop the rest.
set -uo pipefail

OUT_DIR=${OUT_DIR:-$PWD/spike-results}
mkdir -p "$OUT_DIR"
here=$(cd "$(dirname "$0")" && pwd)
label=dev.trapline.spike
install_dir="/Library/Application Support/TraplineSpike"
bin="$install_dir/spike"
plist="/Library/LaunchDaemons/$label.plist"
tccdb="/Library/Application Support/com.apple.TCC/TCC.db"

section() { printf '\n===== %s =====\n' "$*"; }

section environment
{
  sw_vers
  uname -m
  echo "user: $(id)"
  csrutil status
  echo "runner FDA rows in system TCC.db (reading it at all needs FDA):"
  sudo sqlite3 "$tccdb" "select client, auth_value from access where service='kTCCServiceSystemPolicyAllFiles'" 2>&1
  echo "sqlite exit: $?"
} | tee "$OUT_DIR/environment.txt"

section build
(cd "$here" && go build -o "$OUT_DIR/spike" .) || { echo "build failed: $?"; exit 1; }
sudo mkdir -p "$install_dir"
sudo install -o root -g wheel -m 0755 "$OUT_DIR/spike" "$bin"

section "1. direct, same process group"
sudo "$bin" -mode direct -new-pgid=false -out "$OUT_DIR/direct-same-pgid.json"; echo "exit: $?"
section "1. direct, new process group"
sudo "$bin" -mode direct -new-pgid=true -out "$OUT_DIR/direct-new-pgid.json"; echo "exit: $?"
section "1. direct, under a pty (line-buffered stdout?)"
sudo "$bin" -mode direct-pty -pty -out "$OUT_DIR/direct-pty.json"; echo "exit: $?"

run_launchd() {
  local name=$1 report="/private/tmp/spike-$1.json" extra=${2:-}
  sudo rm -f "$report"
  sudo tee "$plist" >/dev/null <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$label</string>
  <key>ProgramArguments</key><array>
    <string>$bin</string><string>-mode</string><string>$name</string>
    <string>-out</string><string>$report</string>$extra
  </array>
  <key>RunAtLoad</key><true/>
  <key>StandardErrorPath</key><string>/private/tmp/spike-$name.stderr</string>
</dict></plist>
EOF
  sudo launchctl bootstrap system "$plist"; echo "bootstrap exit: $?"
  for _ in $(seq 1 40); do [[ -s "$report" ]] && break; sleep 1; done
  sudo launchctl bootout "system/$label" 2>/dev/null
  if [[ -s "$report" ]]; then cp "$report" "$OUT_DIR/$name.json"; else echo "no report after 40 s"; fi
  sudo cat "/private/tmp/spike-$name.stderr" 2>/dev/null
}

section "2. launchd daemon"
run_launchd launchd
section "2. launchd daemon, under a pty"
run_launchd launchd-pty "<string>-pty</string>"

if grep -q '"eslogger_started": true' "$OUT_DIR/launchd.json" 2>/dev/null; then
  echo "launchd run saw eslogger start; skipping the FDA grant experiment"
elif csrutil status | grep -q disabled; then
  section "3. grant FDA to the spike binary in TCC.db, then launchd again"
  sudo sqlite3 "$tccdb" "INSERT OR REPLACE INTO access (service, client, client_type, auth_value, auth_reason, auth_version, flags) VALUES ('kTCCServiceSystemPolicyAllFiles', '$bin', 1, 2, 4, 1, 0)"
  echo "insert exit: $?"
  sudo killall tccd 2>/dev/null; sleep 2
  run_launchd launchd-fda
else
  echo "SIP is enabled; can't grant FDA on this runner"
fi

section reports
for f in "$OUT_DIR"/*.json; do echo "--- $(basename "$f")"; cat "$f"; done
sudo rm -rf "$install_dir" "$plist"
