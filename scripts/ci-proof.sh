#!/usr/bin/env bash
# Before a release: finds out whether the checks passed with the files that are released. When
# unsure, the answer is no. Needs bash, git (with the whole history) and gh with a token that may
# read Actions.
#
#   scripts/ci-proof.sh WORKFLOW PATH...
#       Passes when a run of WORKFLOW for a push to main passed for a commit in which PATH... are the
#       same as here. Waits for a run that is still going. PATH... are the paths that matter for this
#       release; WORKFLOW must start when one of them changes.
#
# Runs by hand do not count: in these workflows they build or ask the stores and test nothing.
# Tested by scripts/ci-proof-test.sh.
set -euo pipefail

release_state() { # WORKFLOW PATH...: prints passed, running, failed or none
  local workflow="$1" answer sha status conclusion state=none
  shift
  if ! answer="$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/$workflow/runs?event=push&branch=main&per_page=100" \
    --jq '.workflow_runs[] | "\(.head_sha) \(.status) \(.conclusion)"')"; then
    echo running # no answer: ask again
    return
  fi
  while read -r sha status conclusion; do
    [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || continue
    git diff --quiet "$sha" HEAD -- "$@" 2>/dev/null || continue
    if [ "$status" != completed ]; then
      state=running
    elif [ "$conclusion" = success ]; then
      echo passed
      return
    elif [ "$state" = none ]; then
      state=failed
    fi
  done <<<"$answer"
  echo "$state"
}

[ $# -ge 2 ] || { echo "usage: scripts/ci-proof.sh WORKFLOW PATH..." >&2; exit 64; }
none=0
for _ in $(seq 120); do
  state="$(release_state "$@")"
  case "$state" in
    passed)
      echo "$1 passed with these files."
      exit 0
      ;;
    failed)
      echo "::error::$1 failed or was cancelled for these files. Fix it or run it again, then run this release again."
      exit 1
      ;;
    # A run needs a moment to appear when main and the tag are pushed together.
    none) none=$((none + 1)) ;;
  esac
  if [ "$none" -ge 6 ]; then
    echo "::error::$1 never ran with these files. Push a change that starts it, or run its last run on main again, then run this release again."
    exit 1
  fi
  echo "$1: $state, asking again in 30 s"
  sleep "${WAIT:-30}"
done
echo "::error::$1 did not finish in an hour."
exit 1
