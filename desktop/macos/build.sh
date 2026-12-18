#!/usr/bin/env bash
# Packages PassAuth for Mac (the native app, target PassAuthMac) for a desktop release. Two steps, run apart so
# the update key never reaches XcodeGen, xcodebuild or Swift Package Manager:
#
#   desktop/macos/build.sh                 the app, the zip (what Sparkle downloads) and the dmg (what people download)
#   desktop/macos/build.sh appcast <tag>   the Sparkle feed (appcast.xml) for what the first step made
#
# Output in $OUT (default desktop/macos/build/dist): PassAuth.app, PassAuth-<version>.zip, PassAuth-<version>.dmg,
# appcast.xml. Version = desktop/package.json (scripts/version.sh writes Version.xcconfig at `xcodegen generate`;
# scripts/release.sh desktop X.Y.Z bumps it). Build number (CFBundleVersion, what Sparkle compares) from
# scripts/version.sh: (major*1000000 + minor*1000 + patch)*100 + 99, or + N for a pre-release tag vX.Y.Z-beta.N,
# so beta testers still get the release; set DESKTOP_TAG=<tag> when packaging a tag (desktop.yml does).
#
# Package step. Needs Xcode 27, XcodeGen, Rust (scripts/build-macos-core.sh runs when the core is missing;
# FORCE_CORE=1 rebuilds it) and extension/dist-safari (`cd extension && pnpm build:safari`).
#   MACOS_SIGN_IDENTITY     codesign identity ("Developer ID Application: … (JEXQBK3SQ5)"); without it everything is
#                           signed ad hoc with the ad hoc entitlements (a local check only: no AutoFill, no App Group)
#   MACOS_SIGN_KEYCHAIN     optional keychain holding the identity (a temporary CI keychain)
#   MACOS_APP_PROFILE       Developer ID provisioning profiles (all three required with MACOS_SIGN_IDENTITY):
#   MACOS_AUTOFILL_PROFILE    io.passauth.desktop, io.passauth.desktop.autofill, io.passauth.desktop.safari. Each
#   MACOS_SAFARI_PROFILE      must allow its entitlements file's restricted keys (checked first; macOS kills a
#                             binary whose entitlements the embedded profile doesn't allow)
#   MACOS_PROFILE_CHECK=warn  report a profile that doesn't fit (missing key or value, other certificate, expired)
#                           instead of stopping (local checks only)
#   NOTARY_KEY_PATH, NOTARY_KEY_ID, NOTARY_ISSUER_ID
#                           App Store Connect API key (.p8): notarize and staple the app, then the dmg. Without them
#                           nothing is notarized (said so at the end); Gatekeeper refuses such a build on other Macs.
# Signing goes inside out, never --deep: Sparkle's XPC services, Autoupdate and Updater.app, Sparkle.framework,
# the two extensions (each with its profile and entitlements), then the app.
#
# Appcast step: TAURI_SIGNING_PRIVATE_KEY + TAURI_SIGNING_PRIVATE_KEY_PASSWORD (the project's one update key,
# also used by the Windows/Linux updater). scripts/sparkle-key.mjs opens it and pipes Sparkle's form of it into
# generate_appcast and sign_update (never written to disk), and refuses a key that doesn't match SUPublicEDKey in
# the packaged app. Sparkle's tools are checked against their SHA-256 before they see the key. The installed apps
# read releases/latest/download/appcast.xml and download the zip from the release <tag> named in it.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
cd "$here"

out="${OUT:-$here/build/dist}"
dd="$here/build/DerivedData"
app="$out/PassAuth.app"
repo="${GITHUB_REPOSITORY:-Fahed-Alhammadi/PassAuth}"
tools="$dd/SourcePackages/artifacts/sparkle/Sparkle/bin"

plist() { /usr/libexec/PlistBuddy -c "Print :$2" "$1"; }

# ---------------------------------------------------------------------------------------------------------------
# Appcast step
# ---------------------------------------------------------------------------------------------------------------
write_appcast() { # <tag>
  local tag="$1" version zip expected sum want tool feed signature
  [[ "$tag" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)(-.+)?$ ]] || { echo "build.sh: tag must be vX.Y.Z[-…], got '$tag'" >&2; exit 2; }
  version="$(plist "$app/Contents/Info.plist" CFBundleShortVersionString)"
  [ "$version" = "${BASH_REMATCH[1]}" ] || { echo "build.sh: the app is $version, the tag $tag" >&2; exit 1; }
  zip="$out/PassAuth-$version.zip"
  [ -f "$zip" ] || { echo "build.sh: run the package step first ($zip is missing)" >&2; exit 1; }
  # A pre-release must have been packaged with its own (lower) build number, or its testers never get the release.
  want="$(DESKTOP_TAG="$tag" "$here/scripts/version.sh" print)"
  [ "$(plist "$app/Contents/Info.plist" CFBundleVersion)" = "$want" ] ||
    { echo "build.sh: the app's build number isn't $want, the one for $tag (package with DESKTOP_TAG=$tag)" >&2; exit 1; }
  # The tools of Sparkle 2.11.0 (project.yml pins its commit). Update with the package:
  #   shasum -a 256 desktop/macos/build/DerivedData/SourcePackages/artifacts/sparkle/Sparkle/bin/{generate_appcast,sign_update}
  for tool in generate_appcast:3338899b79b5f6794614e97ef776e7321ab550ffaf2e53fd483057bc8090ecd4 \
              sign_update:43c249771bafc3aa581228abae00731a012d324691b8292860896635050be76b; do
    want="${tool#*:}"; tool="${tool%%:*}"
    [ -x "$tools/$tool" ] || { echo "build.sh: Sparkle's $tool is missing ($tools)" >&2; exit 1; }
    sum="$(shasum -a 256 "$tools/$tool" | awk '{print $1}')"
    [ "$sum" = "$want" ] || { echo "build.sh: Sparkle's $tool does not match the expected SHA-256 (got $sum)" >&2; exit 1; }
  done
  expected="$(plist "$app/Contents/Info.plist" SUPublicEDKey)"
  # Refuses before Sparkle runs when the key doesn't open or doesn't match the app.
  node "$root/scripts/sparkle-key.mjs" private --expect "$expected" > /dev/null

  feed="$(mktemp -d)"
  trap 'rm -rf "$feed"' RETURN
  cp "$zip" "$feed/"
  node "$root/scripts/sparkle-key.mjs" private --expect "$expected" 2>/dev/null |
    "$tools/generate_appcast" --ed-key-file - \
      --download-url-prefix "https://github.com/$repo/releases/download/$tag/" \
      --link "https://fahed-alhammadi.github.io/PassAuth/" \
      --full-release-notes-url "https://github.com/$repo/releases/tag/$tag" \
      -o "$out/appcast.xml" "$feed"

  # The zip must carry a signature that the public key in the app accepts.
  signature="$(sed -n 's/.*sparkle:edSignature="\([^"]*\)".*/\1/p' "$out/appcast.xml" | head -1)"
  [ -n "$signature" ] || { echo "build.sh: appcast.xml has no signature" >&2; exit 1; }
  grep -q "releases/download/$tag/PassAuth-$version.zip" "$out/appcast.xml" ||
    { echo "build.sh: appcast.xml doesn't point at PassAuth-$version.zip of $tag" >&2; exit 1; }
  node "$root/scripts/sparkle-key.mjs" private --expect "$expected" 2>/dev/null |
    "$tools/sign_update" --ed-key-file - --verify "$zip" "$signature"
  echo "Wrote $out/appcast.xml for $tag"
}

if [ "${1:-}" = appcast ]; then
  write_appcast "${2:?usage: build.sh appcast <tag>}"
  exit 0
fi
[ $# -eq 0 ] || { echo "usage: build.sh | build.sh appcast <tag>" >&2; exit 2; }

# ---------------------------------------------------------------------------------------------------------------
# Package step: the update key stays out of everything below.
# ---------------------------------------------------------------------------------------------------------------
unset TAURI_SIGNING_PRIVATE_KEY TAURI_SIGNING_PRIVATE_KEY_PASSWORD

if [ "${FORCE_CORE:-0}" = 1 ] || [ ! -d Core/PassAuthCoreFFI.xcframework ] || [ ! -f Core/Sources/PassAuthCore.swift ]; then
  "$root/scripts/build-macos-core.sh"
fi
[ -f "$root/extension/dist-safari/manifest.json" ] ||
  { echo "build.sh: extension/dist-safari is missing (cd extension && pnpm build:safari)" >&2; exit 1; }

signed=false
if [ -n "${MACOS_SIGN_IDENTITY:-}" ]; then
  signed=true
  for p in MACOS_APP_PROFILE MACOS_AUTOFILL_PROFILE MACOS_SAFARI_PROFILE; do
    [ -f "${!p:-}" ] || { echo "build.sh: $p must point to its Developer ID provisioning profile" >&2; exit 1; }
  done
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The profile embedded next to a binary must fit it, or macOS kills the binary at launch: every restricted key of
# its entitlements file allowed, with the same values (the profile may use a wildcard such as JEXQBK3SQ5.*), the
# signing certificate among the profile's DeveloperCertificates, and the profile not expired.
# Prints each value of an array (or the one value of a string) at <key> of a plist.
plist_values() { # <plist> <key>
  local i=0 v
  if [ "$(plutil -extract "$2" raw "$1" 2>/dev/null || true)" = "" ]; then return 0; fi
  if plutil -type "$2" -expect array "$1" > /dev/null 2>&1; then
    while v="$(plist "$1" "$2:$i" 2>/dev/null)"; do echo "$v"; i=$((i + 1)); done
  else
    plist "$1" "$2"
  fi
}
# True when <value> is one of the profile's <allowed> values (one per line; a trailing * matches any rest).
allowed_value() { # <value> <allowed>
  local a
  while IFS= read -r a; do
    [ -n "$a" ] || continue
    if [ "$a" = "$1" ] || { [ "${a%\*}" != "$a" ] && [ "${1#"${a%\*}"}" != "$1" ]; }; then return 0; fi
  done <<< "$2"
  return 1
}
# SHA-1 of the signing certificate: MACOS_SIGN_IDENTITY itself when it is a hash, else looked up by name.
signing_cert_sha1() {
  if [[ "$MACOS_SIGN_IDENTITY" =~ ^[0-9A-Fa-f]{40}$ ]]; then echo "$MACOS_SIGN_IDENTITY" | tr a-f A-F; return; fi
  local kcs=(); [ -n "${MACOS_SIGN_KEYCHAIN:-}" ] && kcs=("$MACOS_SIGN_KEYCHAIN")
  security find-identity -v -p codesigning ${kcs[@]+"${kcs[@]}"} |
    awk -v name="$MACOS_SIGN_IDENTITY" 'index($0, "\"" name "\"") { print toupper($2); exit }'
}
check_profile() { # <profile> <entitlements>
  local profile="$1" ent="$2" key value allowed missing=() problems=() i=0 found=false sha expires now
  security cms -D -i "$profile" > "$work/profile.plist"
  /usr/libexec/PlistBuddy -x -c 'Print :Entitlements' "$work/profile.plist" > "$work/allowed.plist"
  [ "$(plist "$work/allowed.plist" com.apple.application-identifier)" = "$(plist "$ent" com.apple.application-identifier)" ] ||
    missing+=("com.apple.application-identifier $(plist "$ent" com.apple.application-identifier)")
  for key in com.apple.developer.authentication-services.autofill-credential-provider \
             keychain-access-groups com.apple.security.application-groups; do
    plist "$ent" "$key" > /dev/null 2>&1 || continue
    if ! plist "$work/allowed.plist" "$key" > /dev/null 2>&1; then missing+=("$key"); continue; fi
    [ "$key" = com.apple.developer.authentication-services.autofill-credential-provider ] && continue
    allowed="$(plist_values "$work/allowed.plist" "$key")"
    while IFS= read -r value; do
      [ -n "$value" ] || continue
      allowed_value "$value" "$allowed" || missing+=("$key $value")
    done <<< "$(plist_values "$ent" "$key")"
  done
  if [ ${#missing[@]} -gt 0 ]; then
    problems+=("does not allow: ${missing[*]} (needed by $(basename "$ent"))")
  fi
  sha="$(signing_cert_sha1)"
  if [ -z "$sha" ]; then
    problems+=("can't be matched to the signing certificate: no identity \"$MACOS_SIGN_IDENTITY\" found")
  else
    while plutil -extract "DeveloperCertificates.$i" raw "$work/profile.plist" > "$work/cert.b64" 2>/dev/null; do
      if [ "$(base64 -D -i "$work/cert.b64" | shasum -a 1 | awk '{print toupper($1)}')" = "$sha" ]; then found=true; fi
      i=$((i + 1))
    done
    $found || problems+=("doesn't include the signing certificate (SHA-1 $sha); macOS would kill the app (\"No matching profile found\")")
  fi
  expires="$(plutil -extract ExpirationDate raw "$work/profile.plist" 2>/dev/null || true)"
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [ -z "$expires" ] || [[ ! "$expires" > "$now" ]]; then
    problems+=("expired (ExpirationDate ${expires:-missing})")
  fi
  if [ ${#problems[@]} -gt 0 ]; then
    for value in "${problems[@]}"; do echo "build.sh: $(basename "$profile") $value" >&2; done
    [ "${MACOS_PROFILE_CHECK:-}" = warn ] || exit 1
  fi
}
if $signed; then
  check_profile "$MACOS_APP_PROFILE" App/PassAuthMac.entitlements
  check_profile "$MACOS_AUTOFILL_PROFILE" AutoFill/AutoFill.entitlements
  check_profile "$MACOS_SAFARI_PROFILE" Safari/Safari.entitlements
fi

xcodegen generate --quiet
rm -rf "$out"
mkdir -p "$out"
xcodebuild -project PassAuthAutoFill.xcodeproj -scheme PassAuthMac -configuration Release \
  -destination 'generic/platform=macOS' -derivedDataPath "$dd" \
  ARCHS="arm64 x86_64" ONLY_ACTIVE_ARCH=NO CODE_SIGNING_ALLOWED=NO \
  build -quiet
ditto "$dd/Build/Products/Release/PassAuth.app" "$app"

version="$(plist "$app/Contents/Info.plist" CFBundleShortVersionString)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "build.sh: app version must be X.Y.Z, got '$version'" >&2; exit 1; }
echo "Packaging PassAuth for Mac $version ($(plist "$app/Contents/Info.plist" CFBundleVersion))"

autofill="$app/Contents/PlugIns/PassAuthAutoFill.appex"
safari="$app/Contents/PlugIns/PassAuthSafari.appex"
sparkle="$app/Contents/Frameworks/Sparkle.framework"
[ -d "$autofill" ] && [ -d "$safari" ] && [ -d "$sparkle" ] || { echo "build.sh: an extension or Sparkle is missing in the app" >&2; exit 1; }
[ -f "$safari/Contents/Resources/manifest.json" ] || { echo "build.sh: the Safari extension has no manifest" >&2; exit 1; }

if $signed; then
  kc=(); [ -n "${MACOS_SIGN_KEYCHAIN:-}" ] && kc=(--keychain "$MACOS_SIGN_KEYCHAIN")
  sign=(codesign --force --timestamp --options runtime ${kc[@]+"${kc[@]}"} --sign "$MACOS_SIGN_IDENTITY")
  app_ent="$here/App/PassAuthMac.entitlements"
  autofill_ent="$here/AutoFill/AutoFill.entitlements"
  safari_ent="$here/Safari/Safari.entitlements"
  cp "$MACOS_AUTOFILL_PROFILE" "$autofill/Contents/embedded.provisionprofile"
  cp "$MACOS_SAFARI_PROFILE" "$safari/Contents/embedded.provisionprofile"
  cp "$MACOS_APP_PROFILE" "$app/Contents/embedded.provisionprofile"
else
  sign=(codesign --force --sign -)
  # The ad hoc file names the bundle ID as a build setting (Xcode expands it; codesign doesn't).
  # shellcheck disable=SC2016 # the literal text $(PRODUCT_BUNDLE_IDENTIFIER)
  sed 's/\$(PRODUCT_BUNDLE_IDENTIFIER)/io.passauth.desktop/g' App/PassAuthMac-adhoc.entitlements > "$work/app.entitlements"
  app_ent="$work/app.entitlements"
  autofill_ent="$here/AutoFill/AutoFill-adhoc.entitlements"
  safari_ent="$here/Safari/Safari-adhoc.entitlements"
fi

# Sparkle, inside out as its documentation asks: the Downloader service keeps its own entitlements.
"${sign[@]}" "$sparkle/Versions/B/XPCServices/Installer.xpc"
"${sign[@]}" --preserve-metadata=entitlements "$sparkle/Versions/B/XPCServices/Downloader.xpc"
"${sign[@]}" "$sparkle/Versions/B/Autoupdate"
"${sign[@]}" "$sparkle/Versions/B/Updater.app"
"${sign[@]}" "$sparkle"
"${sign[@]}" --entitlements "$autofill_ent" "$autofill"
"${sign[@]}" --entitlements "$safari_ent" "$safari"
"${sign[@]}" --entitlements "$app_ent" "$app"
codesign --verify --deep --strict --verbose=2 "$app"
lipo -info "$app/Contents/MacOS/PassAuth"

notarize=false
if [ -n "${NOTARY_KEY_PATH:-}" ] && [ -n "${NOTARY_KEY_ID:-}" ] && [ -n "${NOTARY_ISSUER_ID:-}" ]; then
  $signed || { echo "build.sh: notarizing needs MACOS_SIGN_IDENTITY" >&2; exit 1; }
  notarize=true
fi
auth=(--key "${NOTARY_KEY_PATH:-}" --key-id "${NOTARY_KEY_ID:-}" --issuer "${NOTARY_ISSUER_ID:-}")

notarize() { # <file to submit> <file to staple>
  local result="$work/notary.json" code=0 status id attempt
  echo "Submitting $(basename "$1") to Apple's notary service (usually a few minutes)…"
  xcrun notarytool submit "$1" "${auth[@]}" --wait --timeout 30m --output-format json > "$result" || code=$?
  status="$(plutil -extract status raw "$result" 2>/dev/null || echo unknown)"
  id="$(plutil -extract id raw "$result" 2>/dev/null || true)"
  if [ "$code" != 0 ] || [ "$status" != Accepted ]; then
    echo "build.sh: notarization of $(basename "$1") failed (notarytool exit $code, status $status)" >&2
    [ -z "$id" ] || xcrun notarytool log "$id" "${auth[@]}" >&2 || true
    exit 1
  fi
  # Apple publishes a new ticket with a delay, so stapling gets a few tries.
  for attempt in 1 2 3 4 5 6; do
    xcrun stapler staple "$2" && return 0
    [ "$attempt" = 6 ] && exit 1
    echo "Stapling failed (attempt $attempt), retrying in 30 s…" >&2
    sleep 30
  done
}

if $notarize; then
  ditto -c -k --keepParent "$app" "$work/notarize.zip"
  notarize "$work/notarize.zip" "$app"
  spctl --assess --type execute -vv "$app"
fi

# The zip for Sparkle and the dmg for people, both from the (stapled) app.
zip="$out/PassAuth-$version.zip"
dmg="$out/PassAuth-$version.dmg"
ditto -c -k --sequesterRsrc --keepParent "$app" "$zip"
stage="$work/dmg"
mkdir -p "$stage"
ditto "$app" "$stage/PassAuth.app"
ln -s /Applications "$stage/Applications"
hdiutil create -quiet -volname PassAuth -srcfolder "$stage" -ov -format UDZO "$dmg"
if $signed; then
  codesign --sign "$MACOS_SIGN_IDENTITY" ${kc[@]+"${kc[@]}"} --timestamp "$dmg"
  codesign --verify --strict "$dmg"
fi
if $notarize; then
  notarize "$dmg" "$dmg"
  spctl --assess --type open --context context:primary-signature -vv "$dmg"
else
  echo "build.sh: not notarized (no NOTARY_KEY_PATH/NOTARY_KEY_ID/NOTARY_ISSUER_ID): Gatekeeper refuses this build on other Macs"
fi
ls -l "$out"
echo "Next, for a release: desktop/macos/build.sh appcast v$version"
