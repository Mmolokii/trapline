#!/usr/bin/env bash
# Claude Code runs this before each shell command (.claude/settings.json).
# It refuses `gh pr create`, so that PRs go through open-pr.sh. Exit code 2
# blocks the command and shows the message to the agent.
#
# This catches a forgotten step. It doesn't try to stop someone who wants to
# get around it.
set -euo pipefail

input=$(cat)
# If the input can't be read as expected, look at all of it.
command=$(jq -er '.tool_input.command' <<<"$input" 2>/dev/null) || command=$input
# One line per command: join continued lines, then split at ; & and |.
parts=$(sed -e ':a' -e '/\\$/{N;s/\\\n/ /;ba' -e '}' <<<"$command" | tr ';&|' '\n')
options='(-[^[:space:]]+[[:space:]]+([^-[:space:]][^[:space:]]*[[:space:]]+)?)*'
if grep -Eq "(^|[^[:alnum:]_.-])gh[[:space:]]+${options}pr[[:space:]]+${options}(create|new)([^[:alnum:]_-]|\$)" <<<"$parts"; then
  echo "Open pull requests with scripts/open-pr.sh <branch> [options]: it checks that make ci passed for this exact commit." >&2
  exit 2
fi
