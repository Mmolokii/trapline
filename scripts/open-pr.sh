#!/usr/bin/env bash
# Opens a pull request for the commit that is checked out, if `make ci` passed
# for it and the branch on GitHub is at the same commit.
#
#   scripts/open-pr.sh <branch> --title "feat(x): ..." --body-file <file>
#
# The branch is named because a worktree can be at a commit without having the
# branch checked out. Everything after it goes to `gh pr create`. Run it from the
# top of the worktree, so that gh looks at the same repository and files.
set -euo pipefail

if [[ "$(cd "$(dirname "$0")/.." && pwd -P)" != "$(pwd -P)" ]]; then
  echo "✗ run this from the top of the worktree: scripts/open-pr.sh" >&2
  exit 2
fi
branch=${1:-}
if [[ -z "$branch" || "$branch" == -* ]]; then
  echo "usage: open-pr.sh <branch> [options of gh pr create]" >&2
  exit 2
fi
shift
if [[ "$branch" == main ]]; then
  echo "✗ the branch can't be main" >&2
  exit 1
fi
for arg in "$@"; do
  case "$arg" in
    -H | --head | --head=* | -B | --base | --base=* | -R | --repo | --repo=*)
      echo "✗ $arg is set by this script: the check is for this commit, on origin, into main" >&2
      exit 2
      ;;
    -[!-]?*)
      # Such as -dHother, which would open the PR for another branch.
      echo "✗ $arg: write options out in full, such as --draft" >&2
      exit 2
      ;;
  esac
done

scripts/ci-record.sh check

head=$(git rev-parse HEAD)
remote=$(git ls-remote origin "refs/heads/$branch" | cut -f1)
if [[ -z "$remote" ]]; then
  echo "✗ $branch isn't on GitHub yet. Push it first" >&2
  exit 1
fi
if [[ "$remote" != "$head" ]]; then
  echo "✗ $branch has another commit on GitHub (${remote:0:12}) than here (${head:0:12})" >&2
  exit 1
fi

exec gh pr create --base main --head "$branch" "$@"
