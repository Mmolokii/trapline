#!/usr/bin/env bash
# Records eslogger fixtures for the decoder tests (issue #6).
#
#   scripts/record-fixtures.sh            # writes testdata/eslogger/<macOS version>/
#
# Run as your normal user on a Mac whose terminal app has Full Disk Access;
# it asks for your password through sudo (eslogger needs root). On GitHub's
# macOS runners it runs unattended (passwordless sudo, ADR 0010).
#
# What it does:
#   1. starts `eslogger` for every event Trapline subscribes to, as root, in its
#      own process group (eslogger hides its own group's events, ADR 0010)
#   2. performs each operation on files in a throwaway directory, as you
#   3. keeps only lines that mention that directory
#   4. scrubs user name, home directory and host name (scripts/scrub-fixtures)
#   5. refuses to write the fixture if the user or host name survives
#
# The raw recording never enters the repository; it's deleted on exit.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d /private/tmp/trapline-fixture.XXXXXX)
raw="$work/raw.jsonl"
dir="$work/files"
version=$(sw_vers -productVersion)
build=$(sw_vers -buildVersion)
out="$repo/testdata/eslogger/$version"
events=(open close rename unlink link clone copyfile exchangedata truncate signal proc_suspend_resume)

# On exit, stop anything still running. The processes may already have
# exited, so a failed kill here is expected and not an error.
cleanup() {
  if [[ -n "${eslogger_pid:-}" ]] && sudo kill -0 "$eslogger_pid" 2>/dev/null; then sudo kill -KILL "$eslogger_pid"; fi
  if [[ -n "${sleeper_pid:-}" ]] && kill -0 "$sleeper_pid" 2>/dev/null; then kill -9 "$sleeper_pid"; fi
  rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$dir"
sudo -v

# 1. eslogger as root in a new process group, so this script's own
#    operations stay visible. perl's setpgrp is the portable way on macOS.
# The redirect runs as you, not root, on purpose: the recording stays
# readable without sudo.
# perl records its PID before exec, which becomes eslogger's PID. Signals go
# to that PID directly: sudo doesn't relay signals sent from its own process
# group, so signalling sudo would never reach eslogger.
pidfile="$work/eslogger.pid"
# shellcheck disable=SC2024
sudo PIDFILE="$pidfile" perl -e 'setpgrp(0, 0); open(my $f, ">", $ENV{PIDFILE}) or die; print $f $$; close $f; exec @ARGV or die "exec: $!"' /usr/bin/eslogger "${events[@]}" >"$raw" 2>"$work/eslogger.stderr" &
sudo_pid=$!
sleep 3
eslogger_pid=$(cat "$pidfile" 2>/dev/null)
if [[ -z "$eslogger_pid" ]] || ! sudo kill -0 "$eslogger_pid" 2>/dev/null; then
  echo "eslogger exited early:" >&2
  cat "$work/eslogger.stderr" >&2
  if grep -q NOT_PERMITTED "$work/eslogger.stderr"; then
    cat >&2 <<EOF

macOS checks the app you're running this from, not sudo or root (ADR 0010).
Give Full Disk Access to your terminal app${TERM_PROGRAM:+ (it reports itself as "$TERM_PROGRAM")}:
  System Settings > Privacy & Security > Full Disk Access > turn it on, or "+" to add it.
Then quit and reopen the terminal app, and run this script again. You can turn
the switch off again afterwards.
EOF
    open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
  fi
  exit 1
fi

# 2. One of each operation. Comments name the event each step produces.
cd "$dir"
echo "seed phrase decoy" >wallet.dat              # open (write), close (modified)
cat wallet.dat >/dev/null                          # open (read), close
echo "more" >>wallet.dat                           # open (write) of an existing file, close (modified)
# Open through a different-case spelling. APFS is usually case-insensitive;
# which spelling ES reports decides whether the prefilter must ignore case (#8).
echo "case" >Mixed-Case.dat
if [[ -e mixed-case.dat ]]; then cat mixed-case.dat >/dev/null; fi
# (creating a file emits ES "create", not "open"; Trapline doesn't subscribe
# to create because baits exist before anything touches them)
ln wallet.dat wallet-link.dat                      # link
mv wallet-link.dat wallet-renamed.dat              # rename
cp -c wallet.dat wallet-clone.dat                  # clone (APFS clonefile)
/usr/bin/python3 - "$dir" <<'PY' || echo "python step failed: $?" >&2
import ctypes, os, sys
d = sys.argv[1]
libc = ctypes.CDLL("libc.dylib", use_errno=True)
src, dst = os.path.join(d, "wallet.dat"), os.path.join(d, "wallet-copy.dat")
# copyfile event: fcopyfile/copyfile(3) with COPYFILE_DATA goes through the
# copyfile syscall path on APFS for small files.
COPYFILE_ALL = 0x000F
if libc.copyfile(src.encode(), dst.encode(), None, COPYFILE_ALL) != 0:
    print("copyfile(3) failed:", os.strerror(ctypes.get_errno()), file=sys.stderr)
# exchangedata: deprecated, but still reported when called.
a, b = os.path.join(d, "swap-a.dat"), os.path.join(d, "swap-b.dat")
for p in (a, b):
    with open(p, "w") as f:
        f.write(p)
if libc.exchangedata(a.encode(), b.encode(), 0) != 0:
    print("exchangedata failed:", os.strerror(ctypes.get_errno()), file=sys.stderr)
# truncate
os.truncate(os.path.join(d, "wallet-clone.dat"), 0)
PY
# copyfile: the ES event belongs to the copyfile(2) system call, which
# copyfile(3) above doesn't use. Called from C because syscall() is variadic,
# and on Apple silicon ctypes can't pass variadic arguments correctly.
cat >"$work/sys_copyfile.c" <<'C'
#include <stdio.h>
#include <unistd.h>
#include <sys/syscall.h>
int main(int argc, char **argv) {
  if (syscall(SYS_copyfile, argv[1], argv[2], 0644, 0) != 0) { perror("copyfile(2)"); return 1; }
  return 0;
}
C
cc -Wno-deprecated-declarations -o "$work/sys_copyfile" "$work/sys_copyfile.c"
"$work/sys_copyfile" "$dir/wallet.dat" "$dir/wallet-sys-copy.dat" || echo "copyfile(2) step failed: $?" >&2   # copyfile
rm wallet-renamed.dat                              # unlink

# signal and proc_suspend_resume: target a process whose executable lives in
# the fixture directory, so the target's path identifies these events too.
# It's compiled here rather than copied from /bin/sleep: with SIP enabled,
# launch constraints make macOS kill a copy of an Apple binary run from
# anywhere but its system location (SIGKILL within milliseconds).
cat >"$work/sleeper.c" <<'C'
#include <unistd.h>
int main(void) { sleep(30); return 0; }
C
cc -o "$dir/sleeper" "$work/sleeper.c"
"$dir/sleeper" &
sleeper_pid=$!
sleep 0.5
kill -STOP "$sleeper_pid"                          # signal
kill -CONT "$sleeper_pid"                          # signal
cat >"$work/suspend.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
extern int pid_suspend(int pid);
extern int pid_resume(int pid);
int main(int argc, char **argv) {
  int pid = atoi(argv[1]);
  if (pid_suspend(pid) != 0) { perror("pid_suspend"); return 1; }
  if (pid_resume(pid) != 0) { perror("pid_resume"); return 1; }
  return 0;
}
C
cc -o "$work/suspend" "$work/suspend.c"
sudo "$work/suspend" "$sleeper_pid" || echo "pid_suspend step failed: $?" >&2   # proc_suspend_resume
kill -9 "$sleeper_pid"
wait "$sleeper_pid" 2>/dev/null || [[ $? -ge 128 ]]  # killed by signal: expected
sleeper_pid=
cd "$repo"

# Stop eslogger with SIGINT (as Ctrl-C would) so it flushes its output.
# Writing to a file, its stdout is block-buffered, and SIGTERM loses the
# unwritten tail, which is where our events are.
sleep 2
sudo kill -INT "$eslogger_pid"
for _ in $(seq 1 20); do
  sudo kill -0 "$eslogger_pid" 2>/dev/null || break
  sleep 0.5
done
if sudo kill -0 "$eslogger_pid" 2>/dev/null; then
  echo "eslogger ignored SIGINT for 10 s; trying SIGTERM" >&2
  sudo kill -TERM "$eslogger_pid"
  sleep 2
fi
if sudo kill -0 "$eslogger_pid" 2>/dev/null; then
  echo "eslogger ignored SIGTERM; killing it (its unflushed output is lost)" >&2
  sudo kill -KILL "$eslogger_pid"
fi
wait "$sudo_pid" 2>/dev/null || [[ $? -ge 128 ]]  # stopped by signal: expected
eslogger_pid=

# 3. Only lines about the fixture directory. eslogger's JSON escapes "/" as
#    "\/", so match the directory's unique name, which has no slashes.
filtered="$work/filtered.jsonl"
if ! grep -F "$(basename "$work")" "$raw" >"$filtered"; then
  echo "no events mention $work" >&2
  echo "raw recording: $(wc -l <"$raw" | tr -d ' ') lines, $(wc -c <"$raw" | tr -d ' ') bytes" >&2
  echo "eslogger stderr:" >&2
  cat "$work/eslogger.stderr" >&2
  exit 1
fi

# 4 and 5. Scrub, verify, write.
mkdir -p "$out"
"$repo/scripts/scrub-fixtures" "$filtered" "$out/events.jsonl" "$work"
cat >"$out/metadata.json" <<EOF
{
  "macos": "$version",
  "build": "$build",
  "arch": "$(uname -m)",
  "events": "$(printf '%s ' "${events[@]}" | sed 's/ $//')",
  "recorded": "$(date -u +%Y-%m-%d)"
}
EOF

echo "Wrote $(wc -l <"$out/events.jsonl" | tr -d ' ') events to $out"
echo "Per event type:"
/usr/bin/jq -r '.event | keys[0]' "$out/events.jsonl" | sort | uniq -c
for e in "${events[@]}"; do
  if ! /usr/bin/jq -e --arg e "$e" 'select(.event | has($e))' "$out/events.jsonl" >/dev/null; then
    echo "  missing: $e" >&2
  fi
done
