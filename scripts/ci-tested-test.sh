#!/usr/bin/env bash
# Tests scripts/ci-tested.sh: a wrong yes there would skip tests unseen. Needs bash and git; GitHub's answers are faked.
set -euo pipefail

SCRIPT="$(cd "$(dirname "$0")" && pwd)/ci-tested.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/bin" "$WORK/repo"
# The fake gh: RUN is the filtered answer about runs, STATUS the one of the comparison; "error" is a failed call.
cat >"$WORK/bin/gh" <<'FAKE'
#!/usr/bin/env bash
case "$2" in
  "repos/o/r/actions/workflows/t.yml/runs?event=pull_request&status=success&"*) answer="$RUN" ;;
  "repos/o/r/compare/$BEFORE...$RUN") answer="$STATUS" ;;
  *) echo "unexpected: $*" >&2; exit 2 ;;
esac
if [ "$answer" = error ]; then echo '{"message":"Server Error"}'; exit 1; fi
printf '%s\n' "$answer"
FAKE
chmod +x "$WORK/bin/gh"
export PATH="$WORK/bin:$PATH" GITHUB_REPOSITORY=o/r GITHUB_OUTPUT="$WORK/out"
cd "$WORK/repo"
git init -q -b main .
git -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false commit -q --allow-empty -m one
sha=0123456789012345678901234567890123456789
failed=0
check() { # NAME WANT EVENT BEFORE RUN STATUS
  : >"$GITHUB_OUTPUT"
  GITHUB_EVENT_NAME="$3" BEFORE="$4" RUN="$5" STATUS="$6" bash "$SCRIPT" t.yml >/dev/null 2>&1 || true
  if [ "$(cat "$GITHUB_OUTPUT")" = "tested=$2" ]; then echo "ok    $1"; else
    echo "FAIL  $1: want $2, got $(cat "$GITHUB_OUTPUT")" >&2
    failed=1
  fi
}
check "a pull request passed with these files, on top of main" true push "$sha" "$sha" ahead
check "the same commit" true push "$sha" "$sha" identical
check "main had moved on" false push "$sha" "$sha" diverged
check "no such run" false push "$sha" "" ahead
check "GitHub gives no answer about runs" false push "$sha" error ahead
check "GitHub gives no answer about main" false push "$sha" "$sha" error
check "a pull request always tests" false pull_request "$sha" "$sha" ahead
check "a run by hand always tests" false workflow_dispatch "" "$sha" ahead
check "a new branch" false push "" "$sha" ahead
[ "$failed" = 0 ] || { echo "ci-tested test failed" >&2; exit 1; }
echo "ci-tested test passed"
