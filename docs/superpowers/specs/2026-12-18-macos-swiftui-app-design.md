# Native SwiftUI desktop app for macOS: design

Date: 2026-12-18. Status: draft for the owner's approval.

## Intent and why

Replace the Tauri desktop app **on macOS only** with a native SwiftUI Mac app. Windows and Linux stay on Tauri.

Why now (owner):
- All the owner's other Mac apps (Cloudy, PDFoundry, RemoteSSH) are native SwiftUI on macOS with Tauri on
  Windows/Linux; PassAuth should match.
- A Mac App Store release may come later; a native, sandboxed app makes that mostly packaging work.
- There are no users yet besides the owner. Switching now needs no migration path: the owner uninstalls the
  Tauri app, installs the Swift app and signs in again. Later, with users, it would need a bridge release.

Success: the Mac app does everything the Tauri desktop does on Windows/Linux (feature parity), feels like a Mac
app, ships in the same desktop release (same version, same GitHub release), and updates itself with Sparkle.

## Goals

1. Feature parity with the Tauri desktop app (the full web vault UI as the desktop shows it, minus the
   server-admin page), plus the desktop shell features (menu bar item, start at login, hidden window, Dock
   option, menus and shortcuts, vault timeout incl. screen lock/sleep, clipboard clearing, otpauth links,
   updater, background sync).
2. Mac-shaped interface: sidebar + item list + item detail in one window, app menus, keyboard shortcuts,
   a `MenuBarExtra`, native Settings window.
3. Sandboxed from day one (App Store ready), shipped outside the store with Developer ID + notarization + Sparkle 2.
4. The AutoFill extension and the Safari extension stay inside the app and keep working.
5. Touch ID unlock (new for the Mac; the Tauri app has none).

## Non-goals

- Submitting to the Mac App Store now.
- Any change to the Windows/Linux Tauri app, the web vault, the extension or the server, except what the Mac
  release flow needs (desktop.yml, release scripts) and Rust core exports the Mac needs.
- Migrating existing Tauri Mac installs (only the owner; they reinstall).
- The server-admin page (`/admin`) in the Mac app: it stays in the web vault (a menu item can open it in the browser).
- New iPhone screens. Logic for new features goes in shared Swift code so iPhone/iPad *can* get them later,
  but iPhone screens are added only when the owner asks.

## Anti-goals (a failure even if it works)

- The Mac lags Windows/Linux in features at the switch.
- Security rules (signed sharing, vault manifests, item revs, offline changes, save rule, matching) copied into
  Mac-only code instead of reusing `ios/Shared` and the Rust core. One Swift implementation, used by iOS, the
  Mac app and the AutoFill extension.
- A development build touching the owner's installed PassAuth, its Keychain items or login item (global rule §16).
- Asking for permissions up front (global rule §13 applies to the Mac too: ask in context only).

## Constraints

- macOS 14 or later (same as the AutoFill extension today). Universal (arm64 + x86_64).
- Bundle ID `io.passauth.desktop` (the existing App ID, Developer ID profile and AutoFill entitlement);
  extensions keep `io.passauth.desktop.autofill` and `io.passauth.desktop.safari`.
- Version = the desktop version (`desktop/package.json`, tag `vX.Y.Z`); one GitHub release per desktop version,
  marked Latest, carrying the Windows/Linux files + `latest.json` AND the Mac dmg/zip + `appcast.xml`.
- Updates (global rule §15): Sparkle 2, feed `releases/latest/download/appcast.xml`, never the GitHub API; daily
  check, background download, "Restart to update", Settings switch "Update PassAuth automatically" (on by
  default). One update key per project: the Sparkle EdDSA key is derived from the project's existing updater key
  (Tauri key), as Cloudy/RemoteSSH do; the release script refuses a key that doesn't match the app's public key.
- Swift 6 (as `desktop/macos` today), SwiftUI + Observation, XcodeGen, Xcode 27 (`runs-on: xcode-27`).
- Sandbox entitlements needed: outgoing network, Keychain access group `JEXQBK3SQ5.io.passauth.desktop.autofill`
  (shared with the AutoFill extension, already on the host app today), user-selected files read/write (import,
  export, attachments), AutoFill credential provider entitlement on the host (macOS requires it), Sparkle's
  sandbox setup (as PDFoundry).
- Repo rules: `.xcodeproj` and generated files not committed; disk rule (delete build output after each session).

## Approaches considered

1. **Separate Mac app sharing code with iOS (chosen by the owner).** New app sources in `desktop/macos/App`,
   built by `desktop/macos/project.yml` next to the existing AutoFill and Safari targets. Reuses `ios/Shared`
   (PassAuthKit, already built for macOS) whole, `ios/UI` where it fits, and individual iOS screens that work on
   macOS as they are (forms, sheets, settings pages) by adding those files to the Mac target. Mac-only screens
   (window layout, menus, menu bar, Settings window) are new. Same pattern as Cloudy's `desktop/macos`.
2. One multiplatform target (`ios/App` with `#if os(macOS)` everywhere): most sharing, but ~16 iOS files use
   UIKit/iOS-only APIs and every screen would carry Mac branches; hard to make it feel like a Mac app.
3. Mac Catalyst: least work, but an iPad app on a Mac; poor fit for the Mac AutoFill/Safari extensions and
   against the reason for going native.

## Design

### Structure

- `desktop/macos/project.yml`: add target `PassAuthMac` (product `PassAuth.app`, bundle `io.passauth.desktop`),
  depends on PassAuthCore + PassAuthKit (macOS), embeds PassAuthAutoFill.appex and PassAuthSafari.appex, Sparkle 2
  as a Swift package (pinned to a commit, as PDFoundry).
- `desktop/macos/App/`: Mac app sources (app entry, window/scene layout, menus, menu bar, Settings window,
  platform services: clipboard, timeout triggers, login item, updater).
- Reused iOS screens: added to the Mac target by path in project.yml. Where an iOS screen needs a small change to
  build on macOS (e.g. `.insetGrouped`, `.topBarLeading`, `UIPasteboard`), use a shared modifier/helper in
  `ios/UI` rather than scattering `#if`. Screens that don't fit the Mac get a Mac version.
- `ios/Shared`: platform pieces that are iOS-only today (`Clipboard.swift` UIPasteboard, parts of
  `VaultRepository.swift`) get a macOS implementation behind a small protocol or `#if os(macOS)` in that file.

### App and AutoFill share one sign-in

Today the macOS AutoFill extension has its own sign-in, timed unlock and a desktop→extension hand-off item,
because the Tauri app couldn't share Swift state. The Swift app and the extension share one stored state, like
the iOS app and its AutoFill extension: sign in once in the app, and the extension is signed in.

- Sharing needs **both** the Keychain group (`JEXQBK3SQ5.io.passauth.desktop.autofill`, already on both) **and
  an App Group** for the files (vault copy, offline changes): `Keychain.dataDirectory()` uses Application
  Support on macOS today, which is each process's own sandbox container. Add an App Group (team-prefixed,
  e.g. `JEXQBK3SQ5.io.passauth.desktop`) to the app and the AutoFill extension; `dataDirectory()` uses the
  group container on macOS when the entitlement is present. This needs new Developer ID profiles for both
  (created through the App Store Connect API, as before).
- Unlocking: same model as iOS. The extension opens the shared vault copy and unlocks on its own (Touch ID or
  master password); vault timeout "Never" keys are shared. The extension's macOS timed unlock
  (`TimedUnlock`: keys kept until the vault timeout passes) stays as it is. Unlocking the app does not
  silently unlock AutoFill beyond what these two already allow.
- The extension's own sign-in screen stays as a fallback (shared code).
- The Safari extension keeps reading the hand-off item **unchanged**: same item name
  (`io.passauth.desktop.handoff`), same Keychain group, same fields (server, email, Secret Key, never tokens).
  The Mac app writes it as the Tauri app does today.

### Features

Already in the iOS code (reuse; Mac layout): connect/change server (incl. several accounts), sign in incl.
device-approval sign-in, register, Secret Key + Emergency Kit, unlock (master password, Touch ID), vault list,
search, favourites, folder/vault/kind filters, all five item types, item editor, codes (incl. QR from an image),
passkeys in items, attachments, password history, rollback warnings, Trash, move item, invitations, signed
sharing, vault record warnings, text Send, emergency access, password health + breach check, export, generator,
account (name, picture, storage, delete account), change master password / Secret Key, two-step (TOTP, email,
recovery codes, list/remove security keys), security-key sign-in through the browser, devices, approve another
device's sign-in, appearance, About (global rule §11), policies gate, two-step required gate, offline changes +
conflicts, live sync, AutoFill settings, otpauth/apple-otpauth links, sign-in notifications (push) if the Mac can
receive them (see "left to the builder").

New in Swift (logic in `ios/Shared` or the Rust core; screens in the Mac app):
- **Import**, all formats the web vault imports. The parsers live in the Rust core; the Mac build exports
  `importFile` again through UniFFI (it was removed from the phone bindings on 2026-11-22; keep it out of the
  iOS/Android builds unless asked, e.g. with a cargo feature).
- **Shared vault management**: create a vault, add/remove members, roles, signing the member list (the iPhone
  only links to the web vault today).
- **Item version history** (list, open, restore earlier versions).
- **Activity log.**
- **Duplicate logins** (spec: ARCHITECTURE "Duplicate logins").
- **Website matching** bulk page.
- **File Sends** and **opening a received Send link**.
- **Changing the account email**, if the web vault offers it (check `EmailCard`).

Mac shell (new):
- Menu bar item (`MenuBarExtra`): vault state, search and copy, Lock. "Keep Dock icon" switch (off by default:
  closing the window leaves only the menu bar item, as today).
- Start at login (`SMAppService`), started hidden.
- App menus and shortcuts (Lock, New item, Search, Settings…), `.commands`.
- Vault timeout: today's options (minutes, immediately, system lock, restart, never; lock or log out) including
  screen lock/sleep and timing from keyboard/mouse activity.
- Clipboard: NSPasteboard copy with the 30 s clear (only clears if the pasteboard still holds our copy).
- Background sync (default every 2 h + after wake), as the Tauri app.
- Updater (Sparkle) with the Settings switch and "Check for updates".
- Save/open panels for export, import and attachments (sandbox: user-selected files).

### Release and CI

- `desktop.yml`: the Mac job builds the Swift app (core, XcodeGen, xcodebuild, universal), signs inside out
  (extensions, then app) with the Developer ID cert and the three provisioning profiles, notarizes and staples,
  makes dmg + zip, writes `appcast.xml` (Sparkle EdDSA), uploads them to the same release as the Windows/Linux
  files. `latest.json` keeps only Windows/Linux. The check job builds the Mac app and runs its unit tests.
- `scripts/release.sh desktop X.Y.Z` also sets the Mac app's version (the Mac target reads the desktop version).
- Remove the Tauri macOS parts once the Swift app ships: the Mac matrix job, `macos-host.plist` and the Mac
  profile wiring for the Tauri bundle, Mac-only code in `desktop/src-tauri` (system-lock observer, AutoFill
  hand-off writer, Mac tray specifics) and Mac-only bits of `desktop/src`, keeping Windows/Linux intact.

### Testing

- Unit tests in a Mac test target (shared Swift logic is already tested by iOS + macOS AutoFill tests; new logic
  gets tests where it lives).
- XCUITest smoke flows on macOS against a throwaway local server (:8091): sign up, unlock, add/edit/trash item,
  import a file, share a vault, Send, lock on timeout.
- Development builds use their own bundle IDs, Keychain group and App Group (e.g. `io.passauth.desktop.dev`,
  `.dev.autofill`, `.dev.safari`) and never touch the installed app, its Keychain items or login item (global
  rule §16). The dev AutoFill extension carries a restricted entitlement, so the dev App IDs get their own
  Developer ID profiles (App Store Connect API), which lets AutoFill be tested end to end with a dev build.
- Before the switch release: the owner runs the release-candidate build on their Mac (Safari AutoFill, Safari
  extension, Touch ID, update from one test version to the next).

### Rollout

1. Build in phases on `main` behind the existing Tauri Mac release (Tauri keeps shipping for the Mac until the
   switch). Suggested order: project + app shell + vault; reused iOS screens; missing features; Mac shell;
   packaging + CI + Sparkle; docs.
2. Switch release: first desktop version whose Mac build is the Swift app. The owner deletes the Tauri app and
   installs the new dmg. Windows/Linux users (none yet) see a normal update.
3. Then remove the Tauri macOS parts (see Release and CI).
4. Docs: README (apps table, desktop section, build from source), website (desktop section, screenshots),
   `docs/ARCHITECTURE.md` ("Desktop app" split into Mac and Windows/Linux), SECURITY.md scope if needed,
   `screenshots/desktop/` with real captures of the dev build, CHANGELOG if the server changes.

## Calls made in this design (owner can override)

- Sandboxed from day one (owner said yes with option 1).
- The Mac app and AutoFill extension share one sign-in through the Keychain group.
- New-feature logic goes in shared Swift / Rust core; iPhone screens only on request.
- Import is exported to Swift only for the Mac build.
- Admin page stays in the web vault.
- Adding a two-step security key stays in the web vault, as for the Tauri app today (not parity; native WebAuthn
  for a self-hosted RP ID would need associated domains on each server). Listing/removing keys and signing in
  with one (browser key page) are in the Mac app.
- App Group + shared files for app and AutoFill; AutoFill keeps its own unlock (iOS model) and `TimedUnlock`.
- Tauri keeps shipping for the Mac until the Swift app reaches parity; one switch release.

## Left to the builder

- Exact window layout, sidebar sections and menu contents (Mac conventions; the owner reviews screenshots).
- Which iOS screens are reused as they are and which get Mac versions.
- How iOS-only APIs are abstracted (helpers in `ios/UI`, small protocols in `ios/Shared`).
- Whether Mac push notifications (APNs, macOS) for sign-in requests are worth it at the switch or later (the
  relay supports APNs; the Mac app would need the push entitlement and the `io.passauth.desktop` topic).
- Phase boundaries and commit sizes.
