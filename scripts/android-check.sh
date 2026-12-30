#!/usr/bin/env bash
# Installs the app bundle that goes to Google Play on a running emulator and opens it: it must draw its first screen and
# not crash. With the bundle of the version before, that one is installed first and then updated. Signed with a
# throwaway key: only Google holds the one users get.
#   BUNDLETOOL=<bundletool.jar> scripts/android-check.sh <new.aab> [<old.aab>]        (needs java and adb)
set -euo pipefail

new="${1:?usage: $0 <new.aab> [<old.aab>]}" old="${2:-}"
: "${BUNDLETOOL:?path of bundletool.jar}"
app=io.passauth.app
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

keytool -genkeypair -keystore "$work/key.jks" -storepass throwaway -alias check -dname CN=check -keyalg RSA -validity 2 2>/dev/null
install() { # AAB
  rm -f "$work/app.apks"
  java -jar "$BUNDLETOOL" build-apks --mode=universal --bundle="$1" --output="$work/app.apks" \
    --ks="$work/key.jks" --ks-pass=pass:throwaway --ks-key-alias=check
  (cd "$work" && jar xf app.apks universal.apk)
  adb install -r "$work/universal.apk"
}
version() { adb shell dumpsys package "$app" | tr -d '\r' | sed -n 's/^ *versionName=//p' | sed -n 1p; }
opens() {
  adb logcat -c
  adb shell am force-stop "$app"
  adb shell monkey -p "$app" -c android.intent.category.LAUNCHER 1 >/dev/null
  local drawn="" screen
  for _ in $(seq 20); do
    sleep 3
    adb shell uiautomator dump /sdcard/check.xml >/dev/null 2>&1 || continue
    screen="$(adb shell cat /sdcard/check.xml)"
    if grep -qE "text=\"[^\"]+\"[^>]*package=\"$app\"" <<<"$screen"; then drawn=1; break; fi
  done
  adb logcat -d -s AndroidRuntime:E | grep -A25 'FATAL EXCEPTION' && fail "version $(version) crashed"
  [ -n "$drawn" ] || fail "version $(version) drew no screen"
  adb shell pidof "$app" >/dev/null || fail "version $(version) is not running"
  echo "version $(version) opens"
}

adb uninstall "$app" >/dev/null 2>&1 || true
if [ -n "$old" ]; then
  install "$old"
  opens
  before="$(version)"
fi
install "$new"
opens
[ -z "$old" ] || echo "updated from $before to $(version)"
echo "OK"
