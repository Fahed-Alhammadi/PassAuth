#!/usr/bin/env bash
# Smoke test of the server image with only the settings .env.example asks for and the
# hardened flags from docker-compose.yml:
#   - starts as root, gives a fresh data volume to PUID:PGID and runs as that user
#   - serves the web vault: its page, and that page's script compressed
#   - admin sign-in with PASSAUTH_ADMIN_USERNAME/PASSWORD works over plain HTTP
#   - an old compose file (`user:` and no cap_add) still runs
#   - without the capabilities it stops with a clear error
#   - the admin password from a root-only secret file (PASSAUTH_ADMIN_PASSWORD_FILE) works, and
#     so does one only PUID can read; a variable set together with its _FILE form and a
#     missing file are refused with exit code 64
#   - the database address and the listening address from secret files work too, also when only
#     PUID can read them, and a database restored as root is given back to PUID:PGID
# Usage: scripts/docker-smoke.sh [image]   (default passauth:dev)
set -euo pipefail

image="${1:-passauth:dev}"
run="passauth-smoke-$$"
port="${SMOKE_PORT:-18080}"
base="http://127.0.0.1:${port}"
env_file="$(mktemp)"
secret_env="$(mktemp)"
hardened=(--read-only --tmpfs /tmp --security-opt no-new-privileges:true --cap-drop ALL)

cleanup() {
  docker rm -fv "$run" "$run-old" "$run-secret" >/dev/null 2>&1 || true
  docker volume rm "$run" "$run-old" "$run-secret" "$run-secrets" >/dev/null 2>&1 || true
  rm -f "$env_file" "$secret_env"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  docker logs "$run" 2>&1 | tail -n 30 >&2 || true
  exit 1
}

wait_healthy() {
  for _ in $(seq 1 60); do
    curl -fsS "$base/api/health" >/dev/null 2>&1 && return 0
    sleep 0.5
  done
  return 1
}

sed -e 's/^PUID=.*/PUID=1234/' -e 's/^PGID=.*/PGID=2345/' \
  -e 's/^PASSAUTH_ADMIN_PASSWORD=.*/PASSAUTH_ADMIN_PASSWORD=smoke-test-admin-password/' \
  .env.example >"$env_file"

echo "== new compose: starts as root, runs as PUID:PGID"
docker run -d --name "$run" --env-file "$env_file" -p "127.0.0.1:${port}:8080" \
  -v "$run:/data" "${hardened[@]}" --cap-add CHOWN --cap-add SETUID --cap-add SETGID \
  "$image" >/dev/null
wait_healthy || fail "server did not become healthy"
ids="$(docker top "$run" -o pid,uid,gid | awk 'NR == 2 { print $2 ":" $3 }')"
[ "$ids" = "1234:2345" ] || fail "server runs as $ids, expected 1234:2345"
owner="$(docker run --rm -v "$run:/data" busybox:1.38 stat -c '%u:%g' /data /data/passauth.db | sort -u)"
[ "$owner" = "1234:2345" ] || fail "data folder owned by $owner, expected 1234:2345"

echo "== web vault"
page="$(curl -fsS "$base/")" || fail "the web vault's page didn't load"
script="$(grep -o '/assets/[^"]*\.js' <<<"$page" | sed -n 1p)"
[ -n "$script" ] || fail "the web vault's page names no script"
encoding="$(curl -fsS -o /dev/null -H 'accept-encoding: br' -w '%header{content-encoding}' "$base$script")" ||
  fail "the web vault's script $script didn't load"
[ "$encoding" = br ] || fail "$script isn't served compressed (content-encoding: ${encoding:-none})"

# Admin sign-in with the given password; a wrong one must be refused.
admin_sign_in() {
  local mode code token overview
  mode="$(curl -fsS "$base/api/admin/login")"
  case "$mode" in *'"mode":"password"'*) ;; *) fail "admin login mode: $mode" ;; esac
  code="$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' \
    -d '{"username":"admin","password":"wrong-password-here"}' "$base/api/admin/login")"
  [ "$code" = 401 ] || fail "wrong admin password answered $code"
  token="$(curl -fsS -H 'content-type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$1\"}" "$base/api/admin/login" |
    sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
  [ -n "$token" ] || fail "admin sign-in returned no token"
  overview="$(curl -fsS -H "authorization: Bearer $token" "$base/api/admin/overview")" ||
    fail "admin overview with the session token failed"
  grep -q '"admin_login":"password"' <<<"$overview" || fail "admin overview: $overview"
}

echo "== admin sign-in over plain HTTP"
admin_sign_in smoke-test-admin-password
docker rm -fv "$run" >/dev/null

echo "== admin password from secret files"
grep -v '^PASSAUTH_ADMIN_PASSWORD=' "$env_file" >"$secret_env"
echo 'PASSAUTH_ADMIN_PASSWORD_FILE=/run/secrets/admin' >>"$secret_env"
# owner:mode of the secret file. Root (no DAC_OVERRIDE) reads 0:0 itself; a file only
# PUID may read is read after the switch to PUID:PGID.
for owner in 0:0 1234:2345; do
  echo "   secret file owned by $owner, mode 0400"
  docker run --rm -v "$run-secrets:/s" busybox:1.38 sh -c \
    "printf 'secret-file-admin-password\r\n' >/s/admin && chown $owner /s/admin && chmod 0400 /s/admin"
  docker run -d --name "$run-secret" --env-file "$secret_env" -p "127.0.0.1:${port}:8080" \
    -v "$run-secret:/data" -v "$run-secrets:/run/secrets:ro" "${hardened[@]}" \
    --cap-add CHOWN --cap-add SETUID --cap-add SETGID "$image" >/dev/null
  wait_healthy || { docker logs "$run-secret" 2>&1 | tail -n 30 >&2; fail "server with a secret file ($owner) did not become healthy"; }
  admin_sign_in secret-file-admin-password
  docker rm -fv "$run-secret" >/dev/null
done

start_from_files() { # start_from_files: database and listening address from files, on port 8081
  docker run -d --name "$run-secret" --env-file "$secret_env" -p "127.0.0.1:${port}:8081" \
    -e DATABASE_URL_FILE=/run/secrets/db -e BIND_FILE=/run/secrets/bind \
    -v "$run-secret:/data" -v "$run-secrets:/run/secrets:ro" "${hardened[@]}" \
    --cap-add CHOWN --cap-add SETUID --cap-add SETGID "$image" >/dev/null
  wait_healthy || { docker logs "$run-secret" 2>&1 | tail -n 30 >&2; fail "$1: did not become healthy"; }
  docker exec "$run-secret" /usr/local/bin/passauth-server healthcheck || fail "$1: the health check failed"
  local owner
  owner="$(docker run --rm -v "$run-secret:/data" busybox:1.38 stat -c '%u:%g' /data/from-file.db)"
  [ "$owner" = "1234:2345" ] || fail "$1: the database file belongs to $owner, expected 1234:2345"
  docker rm -f "$run-secret" >/dev/null
}
echo "== database and listening address from secret files"
for owner in 0:0 1234:2345; do
  echo "   secret files owned by $owner, mode 0400"
  docker volume rm "$run-secret" >/dev/null 2>&1 || true
  docker run --rm -v "$run-secrets:/s" busybox:1.38 sh -c \
    "echo 'sqlite:///data/from-file.db?mode=rwc' >/s/db && echo 0.0.0.0:8081 >/s/bind && chown $owner /s/db /s/bind && chmod 0400 /s/db /s/bind"
  start_from_files "address files ($owner)"
done
echo "== a database restored as root"
docker run --rm -v "$run-secrets:/s" busybox:1.38 chown 0:0 /s/db /s/bind
docker run --rm -v "$run-secret:/data" busybox:1.38 sh -c \
  'rm -f /data/from-file.db-wal /data/from-file.db-shm && chown 0:0 /data/from-file.db && chmod 0600 /data/from-file.db'
start_from_files "restored database"

refused() { # refused <what> <extra docker run args...>
  local what="$1" out status=0
  shift
  out="$(docker run --rm --env-file "$secret_env" -v "$run-secrets:/run/secrets:ro" "${hardened[@]}" \
    --cap-add CHOWN --cap-add SETUID --cap-add SETGID "$@" "$image" 2>&1)" || status=$?
  [ "$status" = 64 ] || fail "$what: exit $status, expected 64: $out"
  case "$out" in *PASSAUTH_ADMIN_PASSWORD*) ;; *) fail "$what: unclear error: $out" ;; esac
  case "$out" in *secret-file-admin-password*) fail "$what: the error printed the secret" ;; esac
}
echo "== variable and its _FILE set together: refused"
refused "both set" -e PASSAUTH_ADMIN_PASSWORD=another-long-password
echo "== missing secret file: refused"
refused "missing file" -e PASSAUTH_ADMIN_PASSWORD_FILE=/run/secrets/missing

echo "== old compose: user: 1000:1000 and no cap_add"
docker run -d --name "$run-old" --user 1000:1000 -p "127.0.0.1:${port}:8080" \
  -v "$run-old:/data" "${hardened[@]}" "$image" >/dev/null
wait_healthy || { docker logs "$run-old" 2>&1 | tail -n 30 >&2; fail "old-style container did not become healthy"; }
docker rm -f "$run-old" >/dev/null

echo "== root without the capabilities: clear error"
if out="$(docker run --rm --env-file "$env_file" -v "$run:/data" "${hardened[@]}" "$image" 2>&1)"; then
  fail "started without CHOWN/SETUID/SETGID"
fi
case "$out" in *cap_add*) ;; *) fail "unclear error without capabilities: $out" ;; esac

echo "OK: image $image passed the smoke test"
