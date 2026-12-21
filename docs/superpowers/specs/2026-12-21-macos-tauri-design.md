# macOS desktop back on Tauri (design, 2026-12-21)

## Intent
One desktop codebase: the Mac app becomes the same Tauri 2 app as Windows and Linux (like Cloudy 3.1).
The owner is the only Mac user: no bridge release, he uninstalls 0.19.x and installs the new dmg by hand.

## Goals
- Desktop v0.20.0: Tauri on macOS, Windows, Linux. Mac = universal dmg, Developer ID signed + notarized,
  AutoFill + Safari extensions embedded (PassAuth.app/Contents/PlugIns), as in v0.18.4.
- Mac updates through the Tauri updater (darwin entries in latest.json). Sparkle, appcast.xml, the Mac zip and
  scripts/sparkle-key.mjs go away.
- Remove the SwiftUI app (PassAuthMac target, its tools/settings, Mac app tests, Sparkle, app part of sign-dev.sh),
  the `PA_MAC_APP` branches in shared iOS code, and the core-ffi `import` feature.

## Non-goals
- No Sparkle bridge, no migration of the SwiftUI app's data.
- iOS behaviour unchanged. Extensions' App Group setting stays (harmless; removing it touches the iOS data layer).

## Accepted trade-off
The AutoFill extension no longer shares the app's sign-in (App Group); it signs in once itself with server, email
and Secret Key pre-filled from the desktop hand-off Keychain item (v0.18.4 behaviour).

## Approaches
1. Restore the v0.18.4 Tauri macOS code on top of today's Tauri code (picked: proven, small diff, signing
   and profiles already exist).
2. Keep SwiftUI app with Tauri for nothing: rejected, that is today.
3. Rewrite the Mac pieces fresh after Cloudy's: rejected, more work for the same result.

## Left to the builder
Exact merge of v0.18.4 code with later Tauri changes (deps, clipboard, secrets fixes); docs and screenshots.
