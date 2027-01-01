#!/usr/bin/env bash
# Installs the desktop installers of a release on this clean computer and opens the app: the version before first, then
# the new one over it. The app must start, show its window and still be running after a while, and its data folder must
# survive the update. On Windows it is uninstalled at the end and must leave only that folder.
# For CI only: it installs PassAuth itself, with its real name and data folder.
#   scripts/desktop-check.sh <folder with the new files> <X.Y.Z> [<folder with the files of the version before>]
set -euo pipefail

[ "${CI:-}" = true ] || { echo "for a throwaway CI machine only: this installs the real PassAuth" >&2; exit 64; }
new="${1:?folder}" version="${2:?version}" old="${3:-}"
fail() { echo "::error::$*" >&2; exit 1; }
one() { # FOLDER GLOB: the one file that matches
  local found
  # shellcheck disable=SC2206 # the pattern must be filled in
  found=("$1"/$2)
  [ "${#found[@]}" = 1 ] && [ -f "${found[0]}" ] || fail "expected one $2 in $1"
  echo "${found[0]}"
}
marker() { # FOLDER: the data folder must exist, and a file put there must survive the update
  [ -d "$1" ] || fail "the app made no data folder $1"
  if [ -n "${updated:-}" ]; then [ -f "$1/check-marker" ] || fail "the update emptied $1"; else touch "$1/check-marker"; fi
}
stays() { # COMMAND...: true for 15 seconds
  for _ in 1 2 3 4 5; do
    sleep 3
    "$@" || return 1
  done
}

case "$(uname -s)" in
  Darwin)
    # The list of windows needs no permission as long as nobody asks for their titles.
    cat >"${TMPDIR:-/tmp}/window.swift" <<'SWIFT'
import CoreGraphics
let all = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] ?? []
let mine = all.contains { w in
    let b = w[kCGWindowBounds as String] as? [String: Double] ?? [:]
    return w[kCGWindowOwnerName as String] as? String == CommandLine.arguments[1] && w[kCGWindowLayer as String] as? Int == 0 && (b["Width"] ?? 0) > 400
}
print(mine ? "window" : "no window: \(Set(all.compactMap { $0[kCGWindowOwnerName as String] as? String }).sorted())")
SWIFT
    swiftc -o "${TMPDIR:-/tmp}/window" "${TMPDIR:-/tmp}/window.swift"
    has_window() {
      pgrep -xq passauth-desktop || return 1
      "${TMPDIR:-/tmp}/window" PassAuth >"${TMPDIR:-/tmp}/window.txt"
      [ "$(cat "${TMPDIR:-/tmp}/window.txt")" = window ]
    }
    check() { # FOLDER
      local dmg app=/Applications/PassAuth.app mount
      dmg="$(one "$1" 'PassAuth_*_universal.dmg')"
      mount="$(mktemp -d)"
      hdiutil attach -quiet -nobrowse -readonly -mountpoint "$mount" "$dmg"
      rm -rf "$app"
      ditto "$mount/PassAuth.app" "$app"
      hdiutil detach -quiet "$mount"
      # As a download: Gatekeeper must accept it.
      xattr -w com.apple.quarantine "0083;00000000;check;" "$app"
      spctl --assess --type execute --verbose=2 "$app"
      xcrun stapler validate -q "$app"
      xattr -d com.apple.quarantine "$app"
      shown="$(defaults read "$app/Contents/Info" CFBundleShortVersionString)"
      open "$app"
      sleep 8
      stays has_window || fail "the app has no window: $(cat "${TMPDIR:-/tmp}/window.txt" 2>/dev/null || echo "it is not running")"
      # On a Mac the app makes this folder with the first setting it saves.
      [ -n "${updated:-}" ] || mkdir -p "$HOME/Library/Application Support/io.passauth.desktop"
      marker "$HOME/Library/Application Support/io.passauth.desktop"
      pkill -x passauth-desktop
      sleep 2
    } ;;
  Linux)
    window() { # COMMAND...: starts it on a screen of its own; its window must come and stay
      # shellcheck disable=SC2016 # for the inner shell
      timeout 120 xvfb-run -a dbus-run-session -- bash -c '
        "$@" & app=$!
        for _ in $(seq 20); do sleep 2; id="$(xdotool search --onlyvisible --name PassAuth | head -1)" && [ -n "$id" ] && break; done
        [ -n "$id" ] || { echo "no window" >&2; kill $app; exit 1; }
        sleep 12
        kill -0 $app || { echo "the app ended" >&2; exit 1; }
        xdotool getwindowgeometry "$id"
        kill $app; wait $app || true' window "$@"
    }
    check() { # FOLDER
      sudo apt-get install -y -q "$(realpath "$(one "$1" 'PassAuth_*_amd64.deb')")" >/dev/null
      # shellcheck disable=SC2016 # dpkg's own format
      shown="$(dpkg-query -W -f '${Version}' "$(dpkg -S /usr/bin/passauth-desktop | cut -d: -f1)")"
      window /usr/bin/passauth-desktop || fail ".deb: the app did not open"
      marker "$HOME/.local/share/io.passauth.desktop"
      local image rpm
      image="$(realpath "$(one "$1" 'PassAuth_*_amd64.AppImage')")"
      chmod +x "$image"
      window "$image" --appimage-extract-and-run || fail "AppImage: the app did not open"
      rpm="$(basename "$(one "$1" 'PassAuth-[0-9]*.x86_64.rpm')")"
      # The packages it asks for exist, and no library is missing.
      docker run --rm -v "$(realpath "$1"):/files:ro" fedora:latest bash -ec \
        "dnf install -y -q /files/$rpm >/dev/null; ! ldd /usr/bin/passauth-desktop | grep 'not found'" || fail ".rpm: does not install"
    } ;;
  MINGW* | MSYS*)
    check() { # FOLDER
      local setup dir
      setup="$(one "$1" 'PassAuth_*_x64-setup.exe')"
      MSYS_NO_PATHCONV=1 "$setup" /S || fail "the installer ended with $?"
      dir="$(cygpath -u "$LOCALAPPDATA")/PassAuth"
      [ -f "$dir/passauth-desktop.exe" ] || fail "nothing was installed in $dir"
      shown="$(powershell -NoProfile -Command "(Get-Item '$(cygpath -w "$dir/passauth-desktop.exe")').VersionInfo.ProductVersion" | tr -d '\r')"
      "$dir/passauth-desktop.exe" >/dev/null 2>&1 &
      sleep 8
      has_window() { powershell -NoProfile -Command "if (Get-Process passauth-desktop -ErrorAction SilentlyContinue | Where-Object MainWindowHandle -ne 0) { exit 0 } else { exit 1 }"; }
      stays has_window || fail "the app has no window"
      marker "$(cygpath -u "$LOCALAPPDATA")/io.passauth.desktop"
      taskkill //F //IM passauth-desktop.exe >/dev/null
      sleep 2
    }
    installer_key() { # the installer's note of its folder and language
      powershell -NoProfile -Command "if (Test-Path HKCU:\\Software\\passauth$1) { exit 0 } else { exit 1 }"
    }
    uninstall() { # without "Delete the application data", as a silent uninstall is
      local dir; dir="$(cygpath -u "$LOCALAPPDATA")/PassAuth"
      # If the key had another name, the check after the uninstall would pass without looking at anything.
      installer_key '\PassAuth' || fail "the installer's registry key has another name now: change it here"
      # A copy with _?= (always last) does the work itself; the original starts one of its own and returns at once.
      cp "$dir/uninstall.exe" "$TEMP/passauth-uninstall.exe"
      MSYS_NO_PATHCONV=1 "$TEMP/passauth-uninstall.exe" /S "_?=$(cygpath -w "$dir")" || fail "the uninstaller ended with $?"
      [ ! -e "$dir" ] || fail "the uninstaller left $dir"
      ! installer_key '' || fail "the uninstaller left the installer's registry key HKCU\\Software\\passauth"
      [ -f "$(cygpath -u "$LOCALAPPDATA")/io.passauth.desktop/check-marker" ] || fail "the uninstaller took the application data, which nobody asked for"
    } ;;
  *) fail "unknown system" ;;
esac

if [ -n "$old" ]; then
  check "$old"
  echo "the version before ($shown) opens"
  updated=1
fi
check "$new"
[ "$shown" = "$version" ] || fail "installed $shown, expected $version"
if declare -F uninstall >/dev/null; then
  uninstall
  echo "the uninstaller leaves only the application data"
fi
echo "OK: $shown installs${old:+ over the version before} and opens"
