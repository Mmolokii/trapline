#!/usr/bin/env bash
# Remembers which commits passed `make ci` on this Mac. ci-local.sh writes the
# record and open-pr.sh asks for it. The record is an empty file named after
# the commit, in the git folder that all worktrees share.
#
#   ci-record.sh begin         drops HEAD's record and prints HEAD, or nothing
#                              if there are uncommitted changes
#   ci-record.sh end <commit>  records the pass, if nothing changed since begin
#   ci-record.sh check         succeeds if HEAD, with no changes, has a record
set -euo pipefail

cd "$(dirname "$0")/.."
records=$(git rev-parse --path-format=absolute --git-common-dir)/trapline-ci
head=$(git rev-parse HEAD)
changes=$(git status --porcelain --untracked-files=normal)

case "${1:-}" in
  begin)
    if [[ -z "$changes" ]]; then
      rm -f "$records/$head"
      echo "$head"
    fi
    ;;
  end)
    if [[ -n "$changes" || "${2:-}" != "$head" ]]; then
      echo "· pass not recorded: there are uncommitted changes, or the commit changed during the run"
      exit 0
    fi
    mkdir -p "$records"
    : >"$records/$head"
    echo "· pass recorded for ${head:0:12}"
    ;;
  check)
    if [[ -n "$changes" ]]; then
      echo "✗ there are uncommitted changes:" >&2
      echo "$changes" >&2
      exit 1
    fi
    if [[ ! -f "$records/$head" ]]; then
      echo "✗ make ci hasn't passed for this commit (${head:0:12}). Run: make ci" >&2
      exit 1
    fi
    ;;
  *)
    echo "usage: ci-record.sh begin | end <commit> | check" >&2
    exit 2
    ;;
esac
