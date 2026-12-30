#!/usr/bin/env bash
# On a push to main: did this workflow already pass for a pull request with exactly these files? Then its tests are
# not run again. Writes tested=true or tested=false to $GITHUB_OUTPUT. When unsure, the answer is no and everything runs.
#
#   scripts/ci-tested.sh WORKFLOW      (GITHUB_EVENT_NAME, GITHUB_REPOSITORY, GH_TOKEN; BEFORE: what main was before)
#
# Used by .github/workflows/once.yml. Tested by scripts/ci-tested-test.sh.
set -euo pipefail

workflow="${1:?usage: scripts/ci-tested.sh WORKFLOW}"
tested=false
if [ "${GITHUB_EVENT_NAME:-}" = push ] && [[ "${BEFORE:-}" =~ ^[0-9a-f]{40}$ ]]; then
  tree="$(git rev-parse 'HEAD^{tree}')"
  run="$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/$workflow/runs?event=pull_request&status=success&per_page=30" \
    --jq "[.workflow_runs[] | select(.head_commit.tree_id == \"$tree\") | .head_sha] | first // empty")" || run=""
  # Only a commit is a yes: on an error gh prints GitHub's answer here too.
  if [[ "$run" =~ ^[0-9a-f]{40}$ ]]; then
    # The run tested the pull request merged into main. Those are these files only if it already held all of main.
    case "$(gh api "repos/$GITHUB_REPOSITORY/compare/$BEFORE...$run" --jq .status || true)" in
      ahead | identical) tested=true ;;
    esac
  fi
fi
echo "Already tested with these files: $tested"
echo "tested=$tested" >>"$GITHUB_OUTPUT"
