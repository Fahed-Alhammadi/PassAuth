#!/usr/bin/env bash
# Two products together: signs the Android app in on a running emulator, to a server on this computer, with an account
# that scripts/nightly-browser.mjs made there, and looks for its login. Run every night by .github/workflows/nightly.yml.
#   EMAIL=... PASSWORD=... [SHOTS=folder] scripts/nightly-android.sh <debug.apk>
# Email and password: letters, digits and . - @ only (adb types them).
set -euo pipefail

apk="${1:?usage: $0 <debug.apk>}"
: "${EMAIL:?}" "${PASSWORD:?}"
app=io.passauth.app.debug
server="http://10.0.2.2:${PORT:-8091}"
screen=""

fail() {
  echo "FAIL: $*" >&2
  grep -oE 'text="[^"]+"' <<<"$screen" >&2 || true
  adb logcat -d -s AndroidRuntime:E | tail -n 30 >&2
  [ -z "${SHOTS:-}" ] || adb exec-out screencap -p >"$SHOTS/android.png" || true
  exit 1
}
look() { adb shell "uiautomator dump /sdcard/nightly.xml >/dev/null 2>&1 && cat /sdcard/nightly.xml" | tr -d '\r' | sed 's/></>\n</g' || true; }
# The last thing on the screen with exactly this text: a button comes after the title that says the same.
find_text() { grep -F "text=\"$1\"" <<<"$screen" | sed -nE 's/.*bounds="\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]".*/\1 \2 \3 \4/p' | tail -n 1; }
wait_for() { # TEXT
  for _ in $(seq 30); do
    screen="$(look)"
    [ -z "$(find_text "$1")" ] || return 0
    sleep 2
  done
  fail "never on the screen: $1"
}
tap() { # TEXT
  wait_for "$1"
  local x1 y1 x2 y2
  read -r x1 y1 x2 y2 <<<"$(find_text "$1")"
  adb shell input tap $(((x1 + x2) / 2)) $(((y1 + y2) / 2))
  sleep 1
}
fill() { # LABEL TEXT
  tap "$1"
  adb shell input text "$2"
  # A keyboard on the screen would cover the buttons.
  case "$(adb shell dumpsys input_method)" in *mInputShown=true*) adb shell input keyevent BACK ;; esac
  sleep 1
}

adb shell settings put secure show_ime_with_hard_keyboard 0
adb uninstall "$app" >/dev/null 2>&1 || true
adb install -r "$apk"
adb logcat -c
adb shell monkey -p "$app" -c android.intent.category.LAUNCHER 1 >/dev/null
fill "Server address" "$server"
tap "Connect"
fill "Email" "$EMAIL"
fill "Master password" "$PASSWORD"
tap "Sign in"
wait_for "Copperleaf"
echo "Android: signed in, the login is there"
