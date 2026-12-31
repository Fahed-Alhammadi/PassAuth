#!/usr/bin/env bash
# On a push to main: did this workflow already pass for a pull request with exactly these files of its product? Then its
# tests are not run again. Writes tested=true or tested=false to $GITHUB_OUTPUT. When unsure, the answer is no and
# everything runs.
#
#   scripts/ci-tested.sh WORKFLOW      (GITHUB_EVENT_NAME, GITHUB_REPOSITORY, GITHUB_RUN_ID, GH_TOKEN; BEFORE: what main
#                                       was before; needs the whole history)
#
# The product's files are the `paths` that start the workflow on a push, read from the workflow itself. A yes needs:
#   1. A pull request run of WORKFLOW passed for a commit in which those files are the same as here. The workflow is one
#      of them, and in a pull request it skips no tests: that run really ran them.
#   2. No commit that main had before this push, and the pull request had not, touched those files. GitHub tests a pull
#      request merged into main, so only then were they tested as they are. Every commit is looked at: a change that was
#      taken back counts too.
#
# Used by .github/workflows/once.yml. Tested by scripts/ci-tested-test.sh.
set -euo pipefail

workflow="${1:?usage: scripts/ci-tested.sh WORKFLOW}"
file=".github/workflows/$workflow"
files=() # as git names them

read_paths() {
  local line path own=no
  while IFS= read -r line; do
    [[ "$line" =~ ^\ {6}-\ \"([^\"]+)\"\ *(#.*)?$ ]] || return 1 # written in a way this script doesn't know
    path="${BASH_REMATCH[1]}"
    if [ "$path" = "$file" ]; then own=yes; fi
    case "$path" in
      !*) files+=(":(exclude,glob)${path#!}") ;;
      *) files+=(":(glob)$path") ;;
    esac
  done < <(awk '/^  [^ #]/ { push = /^  push:/ } /^    [^ #]/ { paths = push && /^    paths:/; next }
    push && paths && /^      / && !/^ *#/' "$file")
  [ "$own" = yes ]
}

passed_with_these_files() { # COMMIT of a pull request
  local commits commit
  # Its branch may be gone.
  git cat-file -e "$1^{commit}" 2>/dev/null || git fetch --quiet --no-tags origin "$1" || return 1
  git diff --quiet "$1" HEAD -- "${files[@]}" || return 1
  commits="$(git rev-list "$BEFORE" "^$1")" || return 1
  for commit in $commits; do
    git diff --quiet "$commit^" "$commit" -- "${files[@]}" || return 1
  done
}

find_run() { # prints the commit of the pull request
  local started runs run
  [ "${GITHUB_EVENT_NAME:-}" = push ] && [[ "${BEFORE:-}" =~ ^[0-9a-f]{40}$ ]] || return 1
  read_paths || return 1
  # Only runs from before this one: a later one was merged into a newer main.
  started="$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID" --jq .created_at)" || return 1
  [[ "$started" =~ ^[0-9TZ:-]+$ ]] || return 1
  runs="$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/$workflow/runs?event=pull_request&status=success&per_page=30" \
    --jq ".workflow_runs[] | select(.created_at < \"$started\") | .head_sha")" || return 1
  for run in $runs; do
    [[ "$run" =~ ^[0-9a-f]{40}$ ]] || return 1
    if passed_with_these_files "$run"; then
      echo "$run"
      return
    fi
  done
  return 1
}

if run="$(find_run)"; then
  echo "Already tested with these files: yes, in the pull request with commit $run"
  tested=true
else
  echo "Already tested with these files: no"
  tested=false
fi
echo "tested=$tested" >>"$GITHUB_OUTPUT"
