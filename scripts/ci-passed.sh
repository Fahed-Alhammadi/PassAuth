#!/usr/bin/env bash
# Writes the status "CI passed" on a pull request's commit, from the newest run of every workflow that started for it:
#   failure  one of them ended, and neither passed nor was skipped
#   pending  one is still running, or checks.yml, which starts on every pull request, isn't there yet
#   success  all passed
#
#   scripts/ci-passed.sh COMMIT RUN      (RUN: the run that just ended; GITHUB_REPOSITORY, GITHUB_RUN_ID, GH_TOKEN)
#
# When GitHub doesn't answer it fails and writes nothing: no status also holds the merge.
# Used by .github/workflows/ci-passed.yml. Tested by scripts/ci-passed.test.mjs.
set -euo pipefail

commit="${1:?commit}" ended="${2:?run}"
[[ "$commit" =~ ^[0-9a-f]{40}$ && "$ended" =~ ^[0-9]+$ ]] || { echo "usage: scripts/ci-passed.sh COMMIT RUN" >&2; exit 64; }

# The list can be a moment behind: until it shows RUN as ended, its "still running" would be the last word.
for try in 1 2 3 4 5 6; do
  if runs="$(gh api "repos/$GITHUB_REPOSITORY/actions/runs?head_sha=$commit&event=pull_request&per_page=100" --jq \
    '[.workflow_runs[] | {id, path, name, run_number, result: (if .status == "completed" then .conclusion else "running" end)}]')" &&
    jq -e --argjson id "$ended" 'any(.[]; .id == $id and .result != "running")' <<<"$runs" >/dev/null; then break; fi
  [ "$try" -lt 6 ] || { echo "::error::GitHub doesn't show run $ended as ended" >&2; exit 1; }
  sleep "${WAIT:-5}"
done

newest="$(jq 'group_by(.path) | map(max_by(.run_number))' <<<"$runs")"
jq -r '.[] | "\(.name): \(.result)"' <<<"$newest"
IFS=$'\t' read -r state text < <(jq -r '
  map(select(.result | IN("success", "skipped", "neutral", "running") | not) | .name) as $bad
  | map(select(.result == "running") | .name) as $running
  | if $bad != [] then ["failure", "Did not pass: " + ($bad | join(", "))]
    elif $running != [] then ["pending", "Still running: " + ($running | join(", "))]
    elif any(.[]; .path == ".github/workflows/checks.yml") | not then ["pending", "Waiting for the repository checks"]
    else ["success", "Every check this change started has passed"] end
  | .[1] |= .[:140] | @tsv' <<<"$newest")

gh api --method POST "repos/$GITHUB_REPOSITORY/statuses/$commit" -f context="CI passed" -f state="$state" \
  -f description="$text" -f target_url="https://github.com/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID" --silent
echo "CI passed: $state. $text"
