#!/usr/bin/env bash
# Issue #3 spike, local half: run on a real Mac with SIP enabled (GitHub's
# runners have SIP off, so they can't show how TCC behaves).
#
# Question: when a LaunchDaemon (root) spawns eslogger, is Full Disk Access on
# the daemon's own binary enough? Steps:
#   A. run the spike as a LaunchDaemon with no FDA grant (expect a failure,
#      and record its exact text)
#   B. you grant FDA to the spike binary in System Settings; run it again
#   C. same as B under a pty, and a direct root run, for latency on real hardware
# Reports go to ./spike-results-local/. Prompts for your password via sudo.
# Cleanup removes the binary, the plist and the probe files; remove the FDA
# entry yourself afterwards (the script says where).
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
out="$here/spike-results-local"
label=dev.trapline.spike
install_dir="/Library/Application Support/TraplineSpike"
bin="$install_dir/spike"
plist="/Library/LaunchDaemons/$label.plist"

mkdir -p "$out"
section() { printf '\n===== %s =====\n' "$*"; }

cleanup() {
  sudo launchctl bootout "system/$label" 2>/dev/null
  sudo rm -f "$plist"
  sudo rm -rf "$install_dir" /private/tmp/trapline-spike /private/tmp/spike-local-*
}
trap cleanup EXIT

section environment
{ sw_vers; uname -m; sysctl -n machdep.cpu.brand_string; csrutil status; } | tee "$out/environment.txt"
if ! csrutil status | grep -q enabled; then
  echo "SIP is not enabled here; results won't represent a normal Mac." | tee -a "$out/environment.txt"
fi

section build
(cd "$here" && go build -o "$out/spike" .) || { echo "build failed: $?"; exit 1; }
sudo mkdir -p "$install_dir"
sudo install -o root -g wheel -m 0755 "$out/spike" "$bin"

run_launchd() {
  local name=$1 extra=${2:-} report="/private/tmp/spike-local-$1.json"
  sudo rm -f "$report"
  sudo tee "$plist" >/dev/null <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$label</string>
  <key>ProgramArguments</key><array>
    <string>$bin</string><string>-mode</string><string>$name</string>
    <string>-rounds</string><string>50</string>
    <string>-out</string><string>$report</string>$extra
  </array>
  <key>RunAtLoad</key><true/>
</dict></plist>
EOF
  sudo launchctl bootstrap system "$plist"; echo "bootstrap exit: $?"
  for _ in $(seq 1 40); do [[ -s "$report" ]] && break; sleep 1; done
  sudo launchctl bootout "system/$label" 2>/dev/null
  if [[ -s "$report" ]]; then sudo cat "$report" | tee "$out/$name.json"; else echo "no report after 40 s"; fi
}

section "A. LaunchDaemon, no Full Disk Access granted"
run_launchd launchd-no-fda

section "B. Grant Full Disk Access to the spike binary"
cat <<EOF
In the System Settings window that opens:
  Privacy & Security > Full Disk Access > "+" > press Cmd-Shift-G and paste:
    $bin
  Add it and make sure its switch is on.
EOF
open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
read -r -p "Press Enter once it's granted... " _

run_launchd launchd-fda

section "C. latency on real hardware"
run_launchd launchd-fda-pty "<string>-pty</string>"
sudo "$bin" -mode direct-root -rounds 50 -out "$out/direct-root.json"; echo "exit: $?"

section "finished"
echo "Reports are in $out"
echo "Now remove the FDA entry: System Settings > Privacy & Security > Full Disk Access > select 'spike' > '-'."
