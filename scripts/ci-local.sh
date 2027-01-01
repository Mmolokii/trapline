#!/usr/bin/env bash
# Runs the `run:` steps of .github/workflows/ci.yml locally, in order, so CI
# and local can't drift. Each `run:` in ci.yml must be a single line; a step
# whose line ends in `# ci-only` is skipped here. A pass is recorded for the
# commit (ci-record.sh), which open-pr.sh asks for.
set -euo pipefail

cd "$(dirname "$0")/.."
workflow=.github/workflows/ci.yml

if grep -Eq '^[[:space:]]*run:[[:space:]]*[|>]' "$workflow"; then
  echo "✗ $workflow has a multi-line run: block; ci-local needs single-line steps" >&2
  exit 1
fi

steps=()
while IFS= read -r line; do
  steps+=("$line")
done < <(sed -nE 's/^[[:space:]]*run:[[:space:]]*(.*)$/\1/p' "$workflow")

if [[ ${#steps[@]} -eq 0 ]]; then
  echo "✗ found no run: steps in $workflow" >&2
  exit 1
fi

commit=$(scripts/ci-record.sh begin)
ran=0
for step in "${steps[@]}"; do
  if [[ "$step" == *"# ci-only" ]]; then
    echo "· skipped (ci-only): ${step%%#*}"
    continue
  fi
  echo "▶ $step"
  bash -euo pipefail -c "$step"
  ran=$((ran + 1))
done

scripts/ci-record.sh end "$commit"
echo "✓ ci-local passed every CI step ($ran run, $((${#steps[@]} - ran)) ci-only)"
