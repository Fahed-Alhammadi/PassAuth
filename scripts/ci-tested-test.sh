#!/usr/bin/env bash
# Tests scripts/ci-tested.sh: a wrong yes there would skip tests unseen. Needs bash, git and jq; GitHub's answers are faked.
set -euo pipefail

SCRIPT="$(cd "$(dirname "$0")" && pwd)/ci-tested.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/bin"
# The fake gh: RUNS has one "COMMIT CREATED" per line, or "error" for a failed call; NOW is when this run was created.
cat >"$WORK/bin/gh" <<'FAKE'
#!/usr/bin/env bash
[ "$3" = --jq ] || exit 2
case "$2" in
  repos/o/r/actions/runs/7) answer="{\"created_at\":\"$NOW\"}" ;;
  "repos/o/r/actions/workflows/t.yml/runs?event=pull_request&status=success&"*)
    answer="$(jq -nR '{workflow_runs: [inputs | split(" ") | select(length == 2) | {head_sha: .[0], created_at: .[1]}]}' <<<"$RUNS")" ;;
  *) echo "unexpected: $*" >&2; exit 2 ;;
esac
if [ "$NOW" = error ] || [ "$RUNS" = error ]; then echo '{"message":"Server Error"}'; exit 1; fi
jq -r "$4" <<<"$answer"
FAKE
chmod +x "$WORK/bin/gh"
export PATH="$WORK/bin:$PATH" GITHUB_REPOSITORY=o/r GITHUB_RUN_ID=7 GITHUB_OUTPUT="$WORK/out"
git init -q --bare "$WORK/origin"
git -C "$WORK/origin" config uploadpack.allowAnySHA1InWant true # as on GitHub
git init -q -b main "$WORK/repo"
cd "$WORK/repo"
git remote add origin "$WORK/origin"
g() { git -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false "$@"; }
save() { # FILE TEXT: commits, prints the commit
  mkdir -p "$(dirname "$1")"
  echo "$2" >"$1"
  g add -A
  g commit -qm "$1: $2"
  git rev-parse HEAD
}
merge() { # as GitHub's "squash and merge" of the branch pr
  g switch -q main
  g merge -q --squash pr >/dev/null
  g commit -qm merged
}

mkdir -p .github/workflows
cat >.github/workflows/t.yml <<'YAML'
on:
  push:
    branches: [main]
    paths:
      # A comment.
      - "app/**"
      - "!app/VERSION" # only a number
      - ".github/workflows/t.yml"
  pull_request:
    branches: [main]
    paths:
      - "other/**"
YAML
save app/a one >/dev/null
START="$(save other/b one)"

failed=0
OLD=2027-01-01T10:00:00Z
export NOW=2027-01-01T11:00:00Z
check() { # NAME WANT EVENT BEFORE RUNS
  : >"$GITHUB_OUTPUT"
  GITHUB_EVENT_NAME="$3" BEFORE="$4" RUNS="$5" bash "$SCRIPT" t.yml >/dev/null 2>&1 || true
  if [ "$(cat "$GITHUB_OUTPUT")" = "tested=$2" ]; then echo "ok    $1"; else
    echo "FAIL  $1: want $2, got $(cat "$GITHUB_OUTPUT")" >&2
    failed=1
  fi
}
# Each case starts with main and a pull request (branch pr, commit PR) that changes the app.
fresh() {
  g switch -q main
  g reset -q --hard "$START"
  g switch -qC pr
  PR="$(save app/a two)"
  g switch -q main
}

fresh
merge
check "a pull request passed with these files, on top of main" true push "$START" "$PR $OLD"
check "another pull request passed, too" true push "$START" "$START $OLD"$'\n'"$PR $OLD"
check "only another pull request passed" false push "$START" "$START $OLD"
check "no such run" false push "$START" ""
check "GitHub gives no answer about runs" false push "$START" error
check "a run that began after this one" false push "$START" "$PR 2027-01-01T12:00:00Z"
check "a pull request always tests" false pull_request "$START" "$PR $OLD"
check "a run by hand always tests" false workflow_dispatch "" "$PR $OLD"
check "a new branch" false push "" "$PR $OLD"
check "a commit of main that is not here" false push 0123456789012345678901234567890123456789 "$PR $OLD"
NOW=error check "GitHub gives no answer about this run" false push "$START" "$PR $OLD"

fresh
save other/b two >/dev/null
BEFORE_IT="$(save app/VERSION 2)"
merge
check "other files changed in between" true push "$BEFORE_IT" "$PR $OLD"

fresh
BEFORE_IT="$(save app/c two)"
merge
check "files of the product changed in between" false push "$BEFORE_IT" "$PR $OLD"

fresh
save app/c two >/dev/null
g rm -q app/c
g commit -qm "taken back"
BEFORE_IT="$(git rev-parse HEAD)"
merge
check "changed in between and taken back" false push "$BEFORE_IT" "$PR $OLD"

fresh
save app/a three >/dev/null
BEFORE_IT="$(git rev-parse HEAD)"
save app/a two >/dev/null
check "the same files again, on a main that had others" false push "$BEFORE_IT" "$PR $OLD"

# In between, a branch of its own was merged with a merge commit.
fresh
g switch -qc side
save app/c two >/dev/null
g rm -q app/c
g commit -qm "taken back"
save other/b two >/dev/null
g switch -q main
g merge -q --no-ff -m side side
BEFORE_IT="$(git rev-parse HEAD)"
merge
check "changed and taken back in a merged branch" false push "$BEFORE_IT" "$PR $OLD"
g branch -qD side

fresh
save other/b two >/dev/null
BEFORE_IT="$(git rev-parse HEAD)"
merge
g push -q origin pr:refs/pull/1/head
g branch -qD pr
g reflog expire --expire=now --all
g gc -q --prune=now
if g cat-file -e "$PR" 2>/dev/null; then echo "the commit should be gone" >&2; exit 1; fi
g remote set-url origin "$WORK/nowhere"
check "the pull request's commit is not found" false push "$BEFORE_IT" "$PR $OLD"
g remote set-url origin "$WORK/origin"
check "the pull request's commit is fetched" true push "$BEFORE_IT" "$PR $OLD"

sed 's|"app/\*\*"|app/**|' .github/workflows/t.yml >"$WORK/t.yml" && cp "$WORK/t.yml" .github/workflows/t.yml
check "paths written in another way" false push "$BEFORE_IT" "$PR $OLD"
grep -v 'workflows/t.yml' "$WORK/t.yml" | sed 's|- app/\*\*|- "app/**"|' >.github/workflows/t.yml
check "a workflow that is not one of its own paths" false push "$BEFORE_IT" "$PR $OLD"

[ "$failed" = 0 ] || { echo "ci-tested test failed" >&2; exit 1; }
echo "ci-tested test passed"
