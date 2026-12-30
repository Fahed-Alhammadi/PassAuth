#!/usr/bin/env bash
# Starts a new server image on the data of the version before: it must come up, keep what was saved, and still do so
# after a restart. The saved thing is an admin setting, the one change that needs no account.
# Usage: scripts/docker-update-test.sh <old image> <new image>
set -euo pipefail

old="${1:?usage: $0 <old image> <new image>}" new="${2:?usage: $0 <old image> <new image>}"
run="passauth-update-$$"
port="${SMOKE_PORT:-18090}"
base="http://127.0.0.1:${port}"
trap 'docker rm -fv "$run" >/dev/null 2>&1 || true; docker volume rm "$run" >/dev/null 2>&1 || true' EXIT
fail() {
  echo "FAIL: $*" >&2
  docker logs "$run" 2>&1 | tail -n 30 >&2 || true
  exit 1
}

start() { # IMAGE
  docker rm -f "$run" >/dev/null 2>&1 || true
  docker run -d --name "$run" -p "127.0.0.1:${port}:8080" -v "$run:/data" \
    -e PASSAUTH_ADMIN_USERNAME=admin -e PASSAUTH_ADMIN_PASSWORD=update-test-admin-password \
    --read-only --tmpfs /tmp --security-opt no-new-privileges:true --cap-drop ALL \
    --cap-add CHOWN --cap-add SETUID --cap-add SETGID "$1" >/dev/null
  healthy "$1"
}
healthy() {
  for _ in $(seq 60); do
    curl -fsS "$base/api/health" >/dev/null 2>&1 && return 0
    sleep 0.5
  done
  fail "$1 did not become healthy"
}
admin() { # METHOD [BODY]: the admin settings
  local token
  token="$(curl -fsS -H 'content-type: application/json' \
    -d '{"username":"admin","password":"update-test-admin-password"}' "$base/api/admin/login" | jq -r .token)"
  curl -fsS -X "$1" -H "authorization: Bearer $token" -H 'content-type: application/json' ${2:+-d "$2"} "$base/api/admin/settings"
}
kept() { # WHEN
  [ "$(admin GET | jq -r .session_days)" = 45 ] || fail "$1: the setting saved by $old is gone"
}

echo "== the version before: $old"
start "$old"
admin PUT "$(admin GET | jq -c '{log_level, icons, signups_verify, session_days: 45}')" >/dev/null || fail "the setting wasn't saved"
echo "== the new version on its data: $new"
start "$new"
kept "after the update"
docker restart "$run" >/dev/null
healthy "$new"
kept "after a restart"
echo "OK: $new runs on the data of $old"
