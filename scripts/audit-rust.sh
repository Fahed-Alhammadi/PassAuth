#!/usr/bin/env bash
# cargo audit, red also when it couldn't look for withdrawn (yanked) crates: without the crates.io index it only warns,
# and ends with 0 (seen with 0.23.0). Without the index it also tries again for minutes, so it gets a time limit.
#   scripts/audit-rust.sh [arguments of cargo audit]
set -euo pipefail

log="$(mktemp)"
trap 'rm -f "$log"' EXIT
status=0
timeout "${AUDIT_TIMEOUT:-240}" cargo audit --color never "$@" 2>&1 | tee "$log" || status=$?
[ "$status" != 124 ] || { echo "::error::cargo audit took too long: is crates.io reachable?" >&2; exit 1; }
[ "$status" = 0 ] || exit "$status"
if grep -q "couldn't" "$log" || ! grep -q "Updating crates.io index" "$log"; then
  echo "::error::cargo audit couldn't read the crates.io index, so withdrawn crates weren't looked for: run this job again" >&2
  exit 1
fi
