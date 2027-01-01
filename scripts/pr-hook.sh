#!/usr/bin/env bash
# Claude Code runs this before each shell command (.claude/settings.json).
# It refuses `gh pr create`, so that PRs go through open-pr.sh. Exit code 2
# blocks the command and shows the message to the agent.
#
# This catches a forgotten step. It doesn't try to stop someone who wants to
# get around it. It also refuses commands that only mention those words, in a
# commit message for example: that is safer than guessing what the quotes mean.
set -euo pipefail

input=$(cat)
# If the input can't be read as expected, look at all of it.
command=$(jq -er '.tool_input.command' <<<"$input" 2>/dev/null) || command=$input
# Join continued lines. grep then looks at each line.
lines=${command//$'\\\n'/ }
options='(-[^[:space:]]+[[:space:]]+([^-[:space:]][^[:space:]]*[[:space:]]+)?)*'
if grep -Eq "(^|[^[:alnum:]_.-])gh[[:space:]]+${options}pr[[:space:]]+${options}(create|new)([^[:alnum:]_-]|\$)" <<<"$lines"; then
  echo "Open pull requests with scripts/open-pr.sh <branch> [options]: it checks that make ci passed for this exact commit. If your command only mentions these words, put the text in a file or reword it." >&2
  exit 2
fi
