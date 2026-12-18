#!/usr/bin/env bash
# Build the DEVELOPMENT Mac app (io.passauth.desktop.dev, display name "PassAuth Dev") and sign
# it with the dev Developer ID profiles, so it can use its Keychain group and App Group.
#
#   desktop/macos/scripts/sign-dev.sh [OUT_DIR]      (default: $TMPDIR/passauth-dev)
#
# Needs (git-ignored, in Keys/): APPLE_CERTIFICATE.p12 + APPLE_CERTIFICATE_PASSWORD,
# MACOS_DEV_APP_PROVISIONING_PROFILE.provisionprofile, MACOS_DEV_AUTOFILL_PROVISIONING_PROFILE.provisionprofile,
# MACOS_DEV_SAFARI_PROVISIONING_PROFILE.provisionprofile. The Safari extension is empty unless extension/dist-safari
# exists (cd extension && pnpm build:safari).
# The certificate goes into a temporary keychain that is deleted at the end. The app is written
# to OUT_DIR, never to /Applications, so it can't replace the installed PassAuth.
# Core and project first: scripts/build-macos-core.sh && (cd desktop/macos && xcodegen generate).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
root="$(cd "$here/../.." && pwd)"
keys="${KEYS_DIR:-$root/Keys}"  # KEYS_DIR: e.g. the main checkout's Keys/ from a git worktree
out="${1:-${TMPDIR:-/tmp}/passauth-dev}"
work="$(mktemp -d)"
kc="$work/sign-dev.keychain-db"
trap 'security delete-keychain "$kc" 2>/dev/null || true; rm -rf "$work"' EXIT

xcodebuild -project "$here/PassAuthAutoFill.xcodeproj" -scheme PassAuthMac -configuration Debug \
  -destination 'platform=macOS' -derivedDataPath "$work/dd" CODE_SIGNING_ALLOWED=NO ENABLE_DEBUG_DYLIB=NO build -quiet

mkdir -p "$out"; rm -rf "$out/PassAuth.app"
ditto "$work/dd/Build/Products/Debug/PassAuth.app" "$out/PassAuth.app"
app="$out/PassAuth.app"; appex="$app/Contents/PlugIns/PassAuthAutoFill.appex"
safari="$app/Contents/PlugIns/PassAuthSafari.appex"; sparkle="$app/Contents/Frameworks/Sparkle.framework"

pw="$(openssl rand -hex 16)"
security create-keychain -p "$pw" "$kc"
security set-keychain-settings "$kc"
security unlock-keychain -p "$pw" "$kc"
security import "$keys/APPLE_CERTIFICATE.p12" -k "$kc" -P "$(cat "$keys/APPLE_CERTIFICATE_PASSWORD")" -T /usr/bin/codesign >/dev/null
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$pw" "$kc" >/dev/null
id="$(security find-identity -v -p codesigning "$kc" | awk '/Developer ID Application/{print $2; exit}')"
[ -n "$id" ] || { echo "no Developer ID identity in the certificate" >&2; exit 1; }

# Inside out: Sparkle (as build.sh does), the extensions, then the app.
sign=(codesign --force --options runtime --keychain "$kc" --sign "$id")
"${sign[@]}" "$sparkle/Versions/B/XPCServices/Installer.xpc"
"${sign[@]}" --preserve-metadata=entitlements "$sparkle/Versions/B/XPCServices/Downloader.xpc"
"${sign[@]}" "$sparkle/Versions/B/Autoupdate"
"${sign[@]}" "$sparkle/Versions/B/Updater.app"
"${sign[@]}" "$sparkle"
cp "$keys/MACOS_DEV_AUTOFILL_PROVISIONING_PROFILE.provisionprofile" "$appex/Contents/embedded.provisionprofile"
codesign --force --options runtime --keychain "$kc" --entitlements "$here/AutoFill/AutoFill-dev.entitlements" --sign "$id" "$appex"
cp "$keys/MACOS_DEV_SAFARI_PROVISIONING_PROFILE.provisionprofile" "$safari/Contents/embedded.provisionprofile"
codesign --force --options runtime --keychain "$kc" --entitlements "$here/Safari/Safari-dev.entitlements" --sign "$id" "$safari"
cp "$keys/MACOS_DEV_APP_PROVISIONING_PROFILE.provisionprofile" "$app/Contents/embedded.provisionprofile"
codesign --force --options runtime --keychain "$kc" --entitlements "$here/App/PassAuthMac-dev.entitlements" --sign "$id" "$app"
codesign --verify --strict --deep "$app"
echo "Signed: $app"
echo "AutoFill: pluginkit -e use -i io.passauth.desktop.dev.autofill (pluginkit -e ignore … when done)"
