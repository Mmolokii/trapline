#!/usr/bin/env bash
# The limits and the merge policy of an unattended run: an agent working while
# the author is away (.claude/skills/unattended/SKILL.md).
#
#   unattended.sh start [--merge]    starts a run; merging is off without --merge
#   unattended.sh check              what is left. Fails when the run must stop
#   unattended.sh decide <pr>        says whether merge would do it, if merging is on
#   unattended.sh merge <pr> <sha>   merges it at that commit, if all of it allows
#   unattended.sh stop               ends the run
#
# decide and merge work only if this file is the same as on main, so a branch
# can't bring its own policy. This catches mistakes. It can't stop someone who
# has the author's GitHub login: the required checks on GitHub stay the gate.
set -euo pipefail

max_hours=8
max_prs=3
max_merges=2

# What may be merged without the author: changes to these files, if they exist
# already. Anything that isn't listed needs the author. A generator can't move a
# decoy or add a file unnoticed: internal/bait/names_test.go lists the names.
listed() {
  case "$1" in
    README.md | PROGRESS.md | DESIGN.md) ;;
    docs/configuration.md | docs/performance.md | docs/troubleshooting.md) ;;
    internal/bait/gen_*/*) return 1 ;; # * matches / here
    internal/bait/gen_*.go) ;;
    *) return 1 ;;
  esac
}

die() {
  echo "✗ $*" >&2
  exit 1
}
usage() {
  echo "usage: unattended.sh start [--merge] | check | decide <pr> | merge <pr> <sha> | stop" >&2
  exit 2
}

cd "$(dirname "$0")/.."
run=$(git rev-parse --path-format=absolute --git-common-dir)/trapline-unattended

# Sets started and merging.
load() {
  [[ -f "$run" ]] || die "there is no unattended run"
  read -r started merging <"$run"
  [[ "$started" =~ ^[0-9]+$ && "$merging" =~ ^(on|off)$ ]] || die "can't read $run"
}

over() { (($(date +%s) - started >= max_hours * 3600)); }

# Sets prs, opened and merges, from GitHub: PRs opened and merged since the
# start, by people.
count() {
  prs=$(gh pr list --state all --limit 100 --json number,createdAt,mergedAt,author |
    jq -c --argjson s "$started" '[.[] | select(.author.is_bot | not)
      | {number, new: (.createdAt | fromdateiso8601 >= $s), merged: (.mergedAt != null and (.mergedAt | fromdateiso8601 >= $s))}]')
  opened=$(jq '[.[] | select(.new)] | length' <<<"$prs")
  merges=$(jq '[.[] | select(.merged)] | length' <<<"$prs")
}

policy_from_main() {
  git fetch -q origin +refs/heads/main:refs/remotes/origin/main
  [[ "$(git hash-object scripts/unattended.sh)" == "$(git rev-parse -q --verify origin/main:scripts/unattended.sh)" ]] ||
    die "scripts/unattended.sh here isn't the one on main. Switch to origin/main first"
}

# Succeeds if the only change to test file $1 is lines added at its end. Lines
# added elsewhere can switch off a test that is there, and so can TestMain.
appended() {
  local base old diff
  base=$(git merge-base origin/main "$sha") || return 1
  old=$(git show "$base:$1" | wc -l) || return 1
  diff=$(git diff --no-ext-diff --no-textconv --no-color -U0 "$base" "$sha" -- "$1") || return 1
  [[ "$(grep '^@@' <<<"$diff")" =~ ^@@\ -$((old)),0\ [^$'\n']*$ ]] || return 1
  ! grep -Eq '^\+func[[:space:]]+(TestMain|init)\b' <<<"$diff"
}

# Adds every reason not to merge PR $1 to reasons, and sets sha.
judge() {
  local pr issues number state labels diff meta file
  pr=$(gh pr view "$1" --json state,isDraft,baseRefName,isCrossRepository,headRefName,headRefOid,mergeStateStatus,labels,closingIssuesReferences)
  get() { jq -r "$1" <<<"$pr"; }
  sha=$(get .headRefOid)
  [[ "$(get .state)" == OPEN ]] || reasons+=("it is $(get .state)")
  [[ "$(get .isDraft)" == false ]] || reasons+=("it is a draft")
  [[ "$(get .baseRefName)" == main ]] || reasons+=("it doesn't go into main")
  [[ "$(get .mergeStateStatus)" == CLEAN ]] || reasons+=("GitHub says $(get .mergeStateStatus), not CLEAN")
  [[ "$(get '[.labels[].name] | index("hold")')" == null ]] || reasons+=("it has the label hold")

  issues=$(get '.closingIssuesReferences[].number')
  [[ -n "$issues" ]] || reasons+=("it closes no issue")
  for number in $issues; do
    labels=$(gh issue view "$number" --json state,labels)
    state=$(jq -r .state <<<"$labels")
    labels=$(jq -r '.labels[].name' <<<"$labels")
    [[ "$state" == OPEN ]] || reasons+=("issue $number is $state")
    grep -Fxq ready <<<"$labels" || reasons+=("issue $number doesn't have the label ready")
    ! grep -Fxq hold <<<"$labels" || reasons+=("issue $number has the label hold")
  done

  if [[ "$(get .isCrossRepository)" != false ]]; then
    reasons+=("it comes from a fork")
    return
  fi
  git fetch -q origin "refs/heads/$(get .headRefName)"
  if [[ "$(git rev-parse FETCH_HEAD)" != "$sha" ]]; then
    reasons+=("the branch isn't at the PR's commit")
    return
  fi

  # Without renames, a moved file is a deleted one and a new one. Unusual names
  # come in quotes, so they are never on the list.
  diff=$(git diff --raw --no-renames "origin/main...$sha")
  [[ -n "$diff" ]] || reasons+=("it changes nothing")
  while IFS=$'\t' read -r meta file; do
    [[ -n "$meta" ]] || continue
    if ! listed "$file"; then
      reasons+=("$file needs the author")
    elif [[ ! "$meta" =~ ^:100644\ 100644\ .*\ M$ ]]; then
      reasons+=("$file is new, deleted or another kind of file")
    elif [[ "$file" == *_test.go ]]; then
      appended "$file" || reasons+=("$file: more than new tests at its end")
    fi
  done <<<"$diff"
}

main_green() {
  local head
  head=$(git rev-parse origin/main)
  gh api "repos/{owner}/{repo}/commits/$head/check-runs?per_page=100" | jq -e '.check_runs
    | any(.conclusion == "success")
      and all(.conclusion | IN("success", "skipped", "neutral")) # null while it runs' >/dev/null
}

report() {
  if ((${#reasons[@]})); then
    echo "✗ PR $1 needs the author, or isn't ready:"
    printf '  - %s\n' "${reasons[@]}"
    exit 1
  fi
  echo "✓ PR $1 may be merged at $sha"
}

reasons=()
case "${1:-}:$#" in
  start:1 | start:2)
    [[ $# == 1 || "$2" == --merge ]] || usage
    if [[ -f "$run" ]]; then
      load
      over || die "a run is already going. See: unattended.sh check"
    fi
    merging=off
    [[ $# == 1 ]] || merging=on
    echo "$(date +%s) $merging" >"$run"
    echo "✓ unattended run started: merging $merging, at most $max_hours hours, $max_prs PRs, $max_merges merges"
    ;;
  check:1)
    load
    count
    echo "$((($(date +%s) - started) / 60)) minutes of $max_hours hours, $opened of $max_prs PRs, $merges of $max_merges merges, merging $merging"
    ! over || die "stop: $max_hours hours are over"
    ((opened < max_prs)) || die "stop, start nothing new: $max_prs PRs"
    ((merges < max_merges)) || die "stop, start nothing new: $max_merges merges"
    ;;
  decide:2 | merge:3)
    [[ "$1" == decide || "$3" =~ ^[0-9a-f]{40}$ ]] || usage
    load
    [[ "$1" == decide || "$merging" == on ]] || die "merging is off in this run. Leave the PR for the author"
    policy_from_main
    count
    ! over || reasons+=("$max_hours hours are over")
    ((merges < max_merges)) || reasons+=("$max_merges merges are done")
    jq -e --arg n "$2" 'any(.[]; .new and (.number | tostring) == $n)' <<<"$prs" >/dev/null || reasons+=("it wasn't opened in this run")
    judge "$2"
    [[ "$1" == decide || "$sha" == "$3" ]] || reasons+=("its commit on GitHub is $sha")
    main_green || reasons+=("main isn't green, or its checks are still running")
    report "$2"
    [[ "$1" == decide ]] || gh pr merge "$2" --squash --match-head-commit "$3"
    ;;
  stop:1)
    rm -f "$run"
    echo "✓ unattended run ended"
    ;;
  *) usage ;;
esac
