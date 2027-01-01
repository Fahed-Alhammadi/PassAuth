#!/usr/bin/env bash
# cargo audit, red also when it couldn't look: without the crates.io index it only warns and ends with 0 (seen with
# 0.23.0), and it tries again for minutes, so it gets a time limit. A withdrawn (yanked) version is a warning on the
# run, which stays green: move to the next version at once.
#   scripts/audit-rust.sh [arguments of cargo audit]
# For the weekly issue, in GITHUB_OUTPUT: vulnerable=true, withdrawn=<name version, ...>. A failed download is neither.
set -euo pipefail

log="$(mktemp)"
trap 'rm -f "$log"' EXIT
status=0
timeout "${AUDIT_TIMEOUT:-240}" cargo audit --color never "$@" 2>&1 | tee "$log" || status=$?
say() { echo "$1" >>"${GITHUB_OUTPUT:-/dev/null}"; }

withdrawn="$(awk '$1 == "Crate:" { c = $2 } $1 == "Version:" { v = $2 } $1 == "Warning:" && $2 == "yanked" { print c " " v }' "$log" |
  sort -u | paste -sd, - | sed 's/,/, /g')"
if [ -n "$withdrawn" ]; then
  echo "::warning title=Withdrawn library version::$withdrawn: taken back by the author, move to the next version (cargo update -p <name>)"
  say "withdrawn=$withdrawn"
fi

if grep -qE '[0-9]+ vulnerabilit(y|ies) found' "$log"; then
  say "vulnerable=true"
  exit 1
fi
if [ "$status" = 124 ]; then
  echo "::error::cargo audit took too long: is crates.io reachable? Run this job again" >&2
  exit 1
fi
if grep -q "couldn't" "$log" || ! grep -q "Updating crates.io index" "$log"; then
  echo "::error::cargo audit couldn't read everything it needs, so this is no result: run this job again" >&2
  exit 1
fi
exit "$status"
