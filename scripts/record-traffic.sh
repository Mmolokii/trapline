#!/usr/bin/env bash
# Records unfiltered, system-wide eslogger traffic for benchmarks (#8).
#
#   scripts/record-traffic.sh <seconds> <out.jsonl.gz>
#
# Unlike record-fixtures.sh this keeps every line, so it can contain paths
# from anything running on the machine. It's meant for GitHub's runners (the
# "Record eslogger fixtures" workflow uploads it as an artifact) and is never
# committed. The output is still scrubbed of user and host names.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <seconds> <out.jsonl.gz>" >&2
  exit 2
fi
seconds=$1 out=$2
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d /private/tmp/trapline-traffic.XXXXXX)
events=(open close rename unlink link clone copyfile exchangedata truncate signal proc_suspend_resume)

# On exit, stop eslogger if it's still running (it may already have exited).
cleanup() {
  if [[ -n "${eslogger_pid:-}" ]] && sudo kill -0 "$eslogger_pid" 2>/dev/null; then sudo kill -KILL "$eslogger_pid"; fi
  rm -rf "$work"
}
trap cleanup EXIT

sudo -v
pidfile="$work/eslogger.pid"
# Own process group and direct signalling, as in record-fixtures.sh.
# shellcheck disable=SC2024
sudo PIDFILE="$pidfile" perl -e 'setpgrp(0, 0); open(my $f, ">", $ENV{PIDFILE}) or die; print $f $$; close $f; exec @ARGV or die "exec: $!"' /usr/bin/eslogger "${events[@]}" >"$work/raw.jsonl" 2>"$work/stderr" &
sudo_pid=$!
sleep 1
eslogger_pid=$(cat "$pidfile")
sleep "$seconds"
sudo kill -TERM "$eslogger_pid"
wait "$sudo_pid" 2>/dev/null || [[ $? -ge 128 ]]  # stopped by signal: expected
eslogger_pid=""

"$repo/scripts/scrub-fixtures" "$work/raw.jsonl" "$work/scrubbed.jsonl"
gzip -c "$work/scrubbed.jsonl" >"$out"
echo "Recorded $(wc -l <"$work/scrubbed.jsonl" | tr -d ' ') lines ($(wc -c <"$work/scrubbed.jsonl" | tr -d ' ') bytes) in ${seconds}s to $out"
