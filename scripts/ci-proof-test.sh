#!/usr/bin/env bash
# Tests scripts/ci-proof.sh, which decides whether a release may go out: a mistake there would go unseen. Needs bash and git; GitHub's answers are faked.
set -euo pipefail

PROOF="$(cd "$(dirname "$0")" && pwd)/ci-proof.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
failed=0
expect() { # NAME WANT GOT
  if [ "$2" = "$3" ]; then echo "ok    $1"; else
    echo "FAIL  $1: want $2, got $3" >&2
    failed=1
  fi
}

mkdir "$WORK/bin" "$WORK/repo"
# The fake gh: FAKE_RUNS is the filtered answer, "error" a failed call.
# FAKE_LATER, when set, is the answer about the runs from the second question on.
cat >"$WORK/bin/gh" <<'FAKE'
#!/usr/bin/env bash
case "$2" in
  "repos/o/r/actions/workflows/t.yml/runs?event=push&branch=main&"*)
    answer="$FAKE_RUNS"
    if [ -n "${FAKE_LATER:-}" ] && [ -e "$ASKED" ]; then answer="$FAKE_LATER"; fi
    touch "$ASKED" ;;
  *) echo "unexpected: $*" >&2; exit 2 ;;
esac
if [ "$answer" = error ]; then echo '{"message":"Server Error"}'; exit 1; fi
printf '%s\n' "$answer"
FAKE
chmod +x "$WORK/bin/gh"
export PATH="$WORK/bin:$PATH" ASKED="$WORK/asked" GITHUB_REPOSITORY=o/r WAIT=0
export FAKE_RUNS="" FAKE_LATER=""

cd "$WORK/repo"
g() { git -c user.name=test -c user.email=test@example.com -c commit.gpgsign=false "$@"; }
g init -q -b main .
commit() { # FILE
  mkdir -p "$(dirname "$1")"
  echo "$RANDOM $RANDOM" >>"$1"
  g add -A
  g commit -qm "$1"
  g rev-parse HEAD
}
A="$(commit app/a.rs)"
B="$(commit app/a.rs)"
C="$(commit CHANGELOG.md)"
OTHER=0123456789012345678901234567890123456789

release() { # NAME WANT
  local got=refused
  rm -f "$ASKED"
  if bash "$PROOF" t.yml app scripts >"$WORK/log" 2>&1; then got=released; fi
  expect "$1" "$2" "$got"
}
FAKE_RUNS="$C completed success"
release "this commit passed" released
FAKE_RUNS="$B completed success"
release "only a text changed since the commit that passed" released
FAKE_RUNS="$A completed success"
release "the app changed since the commit that passed" refused
FAKE_RUNS="$OTHER completed success"
release "a commit that is not here" refused
FAKE_RUNS=""
release "no run" refused
FAKE_RUNS="$B completed failure"$'\n'"$A completed success"
release "the run of these files failed" refused
FAKE_RUNS="$B completed cancelled"
release "the run of these files was cancelled" refused
FAKE_RUNS="$B completed failure"$'\n'"$B completed success"
release "it passed in another run of the same files" released
FAKE_RUNS="$B in_progress null"
FAKE_LATER="$B completed success"
release "waits for a run that then passes" released
FAKE_LATER="$B completed failure"
release "waits for a run that then fails" refused
FAKE_RUNS=error FAKE_LATER="$B completed success"
release "asks again when GitHub gives no answer" released
FAKE_RUNS=error FAKE_LATER=error
release "never without an answer" refused

[ "$failed" = 0 ] || { echo "ci-proof test failed" >&2; exit 1; }
echo "ci-proof test passed"
