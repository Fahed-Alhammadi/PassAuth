# Native SwiftUI Mac app: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the Tauri desktop app on macOS with a sandboxed native SwiftUI app that reuses the iOS code and matches the Windows/Linux desktop feature for feature.

**Architecture:** New app target `PassAuthMac` in `desktop/macos/project.yml` (sources `desktop/macos/App`), linking the existing macOS builds of the Rust core (`PassAuthCore`) and the iOS data layer (`PassAuthKit` = `ios/Shared`), reusing iOS screens by path, embedding the existing AutoFill and Safari extensions. App and AutoFill share one stored state through a Keychain group plus an App Group.

**Tech Stack:** Swift 6, SwiftUI + Observation, XcodeGen, UniFFI (Rust core), Sparkle 2, Xcode 27, macOS 14+.

**Spec:** `docs/superpowers/specs/2026-12-18-macos-swiftui-app-design.md`

**How this plan is split:** the spec covers six phases that each ship something testable. This document details **Phase 1** task by task. Phases 2–6 are listed at the end as a roadmap; each gets its own detailed plan (`docs/superpowers/plans/2026-12-18-macos-phase-N-*.md`) when it starts, written against the code Phase 1 produced. The Tauri Mac build keeps shipping until Phase 6.

## Global Constraints

- macOS 14.0 minimum, universal (arm64 + x86_64), Swift 6, `SWIFT_STRICT_CONCURRENCY: complete` (as `desktop/macos/project.yml`).
- Release bundle IDs: app `io.passauth.desktop`, AutoFill `io.passauth.desktop.autofill`, Safari `io.passauth.desktop.safari`.
- Dev bundle IDs: `io.passauth.desktop.dev`, `io.passauth.desktop.dev.autofill`, `io.passauth.desktop.dev.safari`.
- Keychain group: release `$(DEVELOPMENT_TEAM).io.passauth.desktop.autofill` (unchanged), dev `$(DEVELOPMENT_TEAM).io.passauth.desktop.dev.autofill`.
- App Group: release `$(DEVELOPMENT_TEAM).io.passauth.desktop`, dev `$(DEVELOPMENT_TEAM).io.passauth.desktop.dev` (team-prefixed macOS style). Team `JEXQBK3SQ5`.
- Sandboxed app and extensions (`com.apple.security.app-sandbox`), outgoing network client, user-selected files read/write.
- Safari hand-off item stays exactly as today: name `io.passauth.desktop.handoff`, release Keychain group above, fields server/email/Secret Key, never tokens.
- Version from `desktop/package.json` via `desktop/macos/scripts/version.sh` (one desktop version for all platforms).
- Never touch the installed `/Applications/PassAuth.app`, its Keychain items or login item from a dev build (global rule §16). Never ask for a permission up front (rule §13).
- Security logic is reused from `ios/Shared` and the Rust core, never copied into Mac-only code.
- Disk rule: after each session delete `desktop/macos/{build,Core,PassAuthAutoFill.xcodeproj,Version.xcconfig}`, `target/`, DerivedData `PassAuth*`.

## Review Focus

1. **The AutoFill extension and the app write the shared state at the same time** (unlock in the app while Safari asks AutoFill): neither loses the other's write. Covered by the existing `FileLock`/state-lock code; Task 7 adds a two-process check.
2. **A dev build next to the installed release app:** the dev app reads only dev containers and dev Keychain items. Task 4 pins the IDs in a test of the generated Info.plist values.
3. **Old AutoFill data in the extension's own container** (Tauri era): the extension now looks in the App Group and shows "Sign in to PassAuth"; it never crashes or half-reads old files. Task 2 tests a missing/empty group directory.
4. **Several accounts on one Mac:** switching accounts in the app changes what AutoFill offers. This already works through shared code (iOS); Task 7 checks it in the dev build.
5. **Local `http://` servers** (`localhost`, LAN): the app connects as the Tauri app does (`NSAllowsLocalNetworking`). Task 4 sets it; Task 6 verifies against the :8091 test server.

---

## Phase 1: Foundation (a signed-in, unlockable Mac app with the vault; AutoFill shares its state)

### File structure (Phase 1)

- `desktop/macos/project.yml`: add target `PassAuthMac`, test target `PassAuthMacTests`, dev/release config for IDs and groups; extensions get the App Group key.
- `desktop/macos/App/PassAuthMacApp.swift`: `@main` app, one `WindowGroup`, Settings scene placeholder.
- `desktop/macos/App/MacRootView.swift`: picks setup/login/unlock/two-step-required/main from `AppModel.state` (same switch as iOS `RootView`).
- `desktop/macos/App/MainWindow.swift`: `NavigationSplitView` sidebar / list / detail.
- `desktop/macos/App/Sidebar.swift`: `SidebarSelection` + `SidebarModel.entries(for:in:)`.
- `desktop/macos/App/Info.plist`, `App/PassAuthMac.entitlements`, `App/PassAuthMac-dev.entitlements`, `App/PassAuthMac-adhoc.entitlements`.
- `desktop/macos/AutoFill/*.entitlements`, `desktop/macos/Safari/*.entitlements`: App Group added (AutoFill only; Safari keeps Keychain only).
- `ios/Shared/Keychain.swift`: macOS data directory in the App Group.
- `ios/Shared/Clipboard.swift`: macOS clear-after.
- `ios/UI/Platform.swift` (new): small view modifiers that hide iOS-only APIs.
- `ios/App/{AuthViews,VaultViews,ItemView,EditView,AppModel}.swift`: use those modifiers so they build on macOS.
- `desktop/macos/MacTests/`: Mac unit tests.
- `.github/workflows/desktop.yml`: check job builds `PassAuthMac` and runs `PassAuthMacTests`.

### Task 1: Apple Developer setup (App IDs, App Group, profiles)

**Files:**
- Create (local only, gitignored): `Keys/MACOS_DEV_*.provisionprofile`, lines in `Keys/README.txt`
- No repo files.

**Interfaces:**
- Produces: dev App IDs `io.passauth.desktop.dev`, `.dev.autofill`, `.dev.safari` with the AutoFill credential provider capability on the app and AutoFill IDs; Developer ID profiles (type `MAC_APP_DIRECT`) for the three dev IDs, plus `MAC_APP_DEVELOPMENT` profiles if local Debug runs need them; the release profiles regenerated only if the App Group requires it. (Learned in Task 6: it does. A profile without the APP_GROUPS capability makes macOS ask "access data from other apps" at launch, and that pop-up holds up every sandboxed launch until it is answered. The dev IDs got APP_GROUPS on 2026-12-18; the release IDs need it in Phase 5.)

- [ ] **Step 1:** With the App Store Connect API key in `Keys/` (Admin), list existing bundle IDs and profiles (`GET /v1/bundleIds?filter[platform]=MAC_OS`, `GET /v1/profiles`) and record which exist. Run from a scratch script in the session scratchpad, never commit it.
- [ ] **Step 2:** Create the three dev bundle IDs (`POST /v1/bundleIds`, platform `MAC_OS`), enable `AUTOFILL_CREDENTIAL_PROVIDER` (capability type as used for `io.passauth.desktop.autofill` on 2026-11-08) on the app and AutoFill IDs.
- [ ] **Step 3:** Create Developer ID profiles for the three dev IDs with the Developer ID certificate (`Keys/APPLE_CERTIFICATE.p12`'s certificate). Save each as `Keys/MACOS_DEV_{APP,AUTOFILL,SAFARI}_PROVISIONING_PROFILE.provisionprofile`, `chmod 600`, one line each in `Keys/README.txt` (what, expiry = certificate expiry 2027-12-05).
- [ ] **Step 4:** Verify: `security cms -D -i <profile>` shows the right bundle ID, team, and for app/AutoFill the credential-provider entitlement. Expected: all three decode, IDs match.
- [ ] **Step 5:** No commit (nothing in the repo). Report the created IDs to the owner.

### Task 2: Shared data directory in the App Group on macOS

**Files:**
- Modify: `ios/Shared/Keychain.swift` (`dataDirectory()`, new `macAppGroup`)
- Test: `desktop/macos/MacTests/DataDirectoryTests.swift`

**Interfaces:**
- Produces: `public static func macAppGroup(info: [String: Any]) -> String?` (returns the `PAAppGroup` value only if it ends with `io.passauth.desktop` or `io.passauth.desktop.dev`); `public static var macAppGroupIdentifier: String?` (reads `Bundle.main.infoDictionary`); `dataDirectory()` on macOS uses `containerURL(forSecurityApplicationGroupIdentifier:)` when `macAppGroupIdentifier` is set, else Application Support as today.

- [ ] **Step 1: Write the failing tests**

```swift
func testAppGroupAcceptedOnlyForPassAuthDesktop() {
    XCTAssertEqual(Keychain.macAppGroup(info: ["PAAppGroup": "JEXQBK3SQ5.io.passauth.desktop"]), "JEXQBK3SQ5.io.passauth.desktop")
    XCTAssertEqual(Keychain.macAppGroup(info: ["PAAppGroup": "JEXQBK3SQ5.io.passauth.desktop.dev"]), "JEXQBK3SQ5.io.passauth.desktop.dev")
    XCTAssertNil(Keychain.macAppGroup(info: ["PAAppGroup": "JEXQBK3SQ5.com.example"]))
    XCTAssertNil(Keychain.macAppGroup(info: [:]))
}
func testDataDirectoryWithoutGroupIsApplicationSupport() {
    XCTAssertTrue(Keychain.dataDirectory().path.contains("Application Support"))
}
```

- [ ] **Step 2:** Run `xcodebuild test -project desktop/macos/PassAuthAutoFill.xcodeproj -scheme PassAuthMacTests -destination 'platform=macOS'` (after Task 4 creates the target; until then add the file to `PassAuthAutoFillTests`). Expected: FAIL, `macAppGroup` not defined.
- [ ] **Step 3:** Implement as in Interfaces. Keep the existing comment's point: never ask for a group container that isn't in the entitlements (that makes macOS warn), so only call `containerURL` when the Info.plist names the group.
- [ ] **Step 4:** Run the tests. Expected: PASS. Also run the existing `PassAuthAutoFillTests` and iOS `PassAuthTests` build (`xcodebuild build-for-testing` in `ios/`): Expected: unchanged.
- [ ] **Step 5:** Commit `ios/Shared/Keychain.swift` + the test: "Shared data directory in the macOS App Group".

### Task 3: Clipboard clear on macOS

**Files:**
- Modify: `ios/Shared/Clipboard.swift`
- Test: `desktop/macos/MacTests/ClipboardTests.swift`

**Interfaces:**
- Produces: on macOS, `Clipboard.copy(_:clearAfter:)` clears the general pasteboard after `clearAfter` seconds **only if** `NSPasteboard.general.changeCount` still equals the count right after our write (a newer copy by anyone wins); `clearAfter <= 0` never clears. Internal seam for tests: `static func shouldClear(ownCount: Int, currentCount: Int) -> Bool`.

- [ ] **Step 1: Write the failing test**

```swift
func testClearsOnlyOwnCopy() {
    XCTAssertTrue(Clipboard.shouldClear(ownCount: 7, currentCount: 7))
    XCTAssertFalse(Clipboard.shouldClear(ownCount: 7, currentCount: 8))
}
```

- [ ] **Step 2:** Run it. Expected: FAIL, `shouldClear` not defined.
- [ ] **Step 3:** Implement: record `changeCount` after writing the item, schedule a `Task` with `Task.sleep(for: .seconds(clearAfter))` on the main actor, then `clearContents()` if `shouldClear`. A newer `copy` makes the older timer a no-op by the count check.
- [ ] **Step 4:** Run. Expected: PASS.
- [ ] **Step 5:** Commit: "Clear PassAuth's own copy from the Mac clipboard".

### Task 4: The `PassAuthMac` target, dev/release configuration, entitlements

**Files:**
- Modify: `desktop/macos/project.yml`
- Create: `desktop/macos/App/PassAuthMacApp.swift`, `App/Info.plist`, `App/PassAuthMac.entitlements`, `App/PassAuthMac-dev.entitlements`, `App/PassAuthMac-adhoc.entitlements`, `desktop/macos/MacTests/ConfigurationTests.swift`
- Modify: `desktop/macos/AutoFill/AutoFill*.entitlements` (App Group), `desktop/macos/build.sh` (also build the app; signing order extensions → app comes in Phase 5)

**Interfaces:**
- Produces: scheme `PassAuthMac` (Debug = dev IDs/groups, Release = release IDs/groups), scheme `PassAuthMacTests` (hosted by `PassAuthMac`); Info.plist keys `PAKeychainGroup`, `PAAppGroup`, `NSAppTransportSecurity.NSAllowsLocalNetworking = true`, `LSApplicationCategoryType = public.app-category.productivity`; build settings `PA_BUNDLE_SUFFIX` (`.dev` in Debug, empty in Release) used for the app and both extensions' bundle IDs and groups.

- [ ] **Step 1: Write the failing test** (`ConfigurationTests`, runs inside the Debug app):

```swift
func testDebugBuildUsesDevIdentifiers() {
    let info = Bundle.main.infoDictionary!
    XCTAssertEqual(Bundle.main.bundleIdentifier, "io.passauth.desktop.dev")
    XCTAssertEqual(info["PAKeychainGroup"] as? String, "JEXQBK3SQ5.io.passauth.desktop.dev.autofill")
    XCTAssertEqual(info["PAAppGroup"] as? String, "JEXQBK3SQ5.io.passauth.desktop.dev")
}
```

- [ ] **Step 2:** `scripts/build-macos-core.sh && cd desktop/macos && xcodegen generate`, then run the test. Expected: FAIL (no target).
- [ ] **Step 3:** Add the targets. `PassAuthMac`: `type: application`, sources `App`, dependencies PassAuthKit, PassAuthCore, `Core/PassAuthCoreFFI.xcframework` (not embedded), embeds `PassAuthAutoFill` and `PassAuthSafari` (`embed: true`, `codeSign: false`; build.sh signs). Keychain group suffix check in `ios/Shared/Keychain.swift` (`keychainGroupSuffix`) must accept the dev group too. Entitlements: app-sandbox, network.client, files.user-selected.read-write, keychain-access-groups, application-groups, AutoFill credential-provider entitlement (release + dev files; ad-hoc file without the restricted ones, for local unsigned builds). `PassAuthMacApp.swift` shows a window with "PassAuth" until Task 6.
- [ ] **Step 4:** Run the test. Expected: PASS. `xcodebuild -scheme PassAuthMac -configuration Release build CODE_SIGNING_ALLOWED=NO` succeeds and the built Info.plist says `io.passauth.desktop`.
- [ ] **Step 5:** Commit: "Mac app target with dev and release identifiers".

### Task 5: iOS screens build on macOS

**Files:**
- Create: `ios/UI/Platform.swift`
- Modify: `ios/App/AuthViews.swift`, `ios/App/VaultViews.swift`, `ios/App/ItemView.swift`, `ios/App/EditView.swift`, `ios/App/AppModel.swift` (and whatever these pull in: `SiteIcon.swift`, `TotpInput.swift`, `AvatarViews.swift`)
- Modify: `desktop/macos/project.yml` (add these iOS files to `PassAuthMac` by path)

**Interfaces:**
- Produces in `ios/UI/Platform.swift`: `View.paGroupedList()` (`.insetGrouped` on iOS, `.inset` on macOS), `View.paInlineTitle()` (`navigationBarTitleDisplayMode(.inline)` on iOS, no-op on macOS), `ToolbarItemPlacement.paLeading` (`.topBarLeading` / `.navigation`), `ToolbarItemPlacement.paTrailing` (`.topBarTrailing` / `.primaryAction`), `PlatformImage` typealias (`UIImage` / `NSImage`) with `Image(platformImage:)`.
- iOS-only parts (push, background refresh, `UIApplication` calls, haptics) wrapped in `#if os(iOS)`; their Mac equivalents come in later phases.

- [ ] **Step 1:** Add the files to the Mac target and build: `xcodebuild -scheme PassAuthMac build CODE_SIGNING_ALLOWED=NO`. Expected: FAIL with the iOS-only API errors (record the list).
- [ ] **Step 2:** Replace each error with the `Platform.swift` helper or an `#if os(iOS)` around an iOS-only feature. No behaviour change on iOS.
- [ ] **Step 3:** Build the Mac target. Expected: success. Build and run iOS unit tests (`ios/`, `xcodegen generate`, `xcodebuild test -scheme PassAuth -destination 'platform=iOS Simulator,name=PassAuth Test'` on a throwaway simulator created and deleted per global rule §8). Expected: same pass count as before (658 on 2026-12-16).
- [ ] **Step 4:** Commit: "iOS screens build on macOS (platform helpers)".

### Task 6: Mac window: root switch, sidebar, list, detail

**Files:**
- Create: `desktop/macos/App/MacRootView.swift`, `App/MainWindow.swift`, `App/Sidebar.swift`
- Modify: `desktop/macos/App/PassAuthMacApp.swift`
- Test: `desktop/macos/MacTests/SidebarTests.swift`

**Interfaces:**
- Consumes: `AppModel` (`ios/App/AppModel.swift`), `VaultData`/`Entry`/`ItemKind` (`ios/Shared`), `ItemSearch` (`ios/Shared/ItemSearch.swift`), iOS `SetupView`, `LoginView`, `UnlockView`, `TwoStepRequiredView`, `ItemView`, `EditView`.
- Produces: `enum SidebarSelection: Hashable { case all, favorites, kind(ItemKind), folder(String), vault(String), trash }`; `enum SidebarModel { static func entries(for: SidebarSelection, in: VaultData, query: String) -> [Entry] }` (trash only for `.trash`; search uses `ItemSearch` rules; sorted by name, case-insensitive).

- [ ] **Step 1: Write the failing tests** with a `VaultData` fixture (two logins, one card, one favourite, one in folder "Work", one in a shared vault, one trashed):

```swift
XCTAssertEqual(SidebarModel.entries(for: .all, in: v, query: "").count, 4)        // trashed excluded
XCTAssertEqual(SidebarModel.entries(for: .favorites, in: v, query: "").map(\.item.name), ["GitHub"])
XCTAssertEqual(SidebarModel.entries(for: .kind(.card), in: v, query: "").count, 1)
XCTAssertEqual(SidebarModel.entries(for: .folder("Work"), in: v, query: "").count, 1)
XCTAssertEqual(SidebarModel.entries(for: .trash, in: v, query: "").count, 1)
XCTAssertEqual(SidebarModel.entries(for: .all, in: v, query: "git hub").count, 0)  // every word must match
```

- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement `SidebarModel`; `MacRootView` with the same status switch as iOS `RootView` (`ios/App/PassAuthApp.swift`); `MainWindow` = `NavigationSplitView` (sidebar sections: Items (All, Favourites), Types, Folders, Vaults, Trash; content = list with search field `.searchable`; detail = `ItemView`, Edit in a sheet with `EditView`). Default window size 1100 × 720, minimum 800 × 520.
- [ ] **Step 4:** Run tests. Expected: PASS. Manual check against a throwaway server (`cargo run -p passauth-server` with `DATABASE_URL=sqlite://<scratch>/passauth.db?mode=rwc BIND=127.0.0.1:8091`): connect to `http://localhost:8091`, register, add a login, lock, unlock with the master password, search. Capture a window screenshot (`screencapture -l <window id>`) for the owner.
- [ ] **Step 5:** Commit: "Mac window: sidebar, list and item detail".

### Task 7: AutoFill shares the app's sign-in

**Files:**
- Modify: `desktop/macos/project.yml` (AutoFill Info `PAAppGroup`, dev/release IDs), `desktop/macos/AutoFill/*.entitlements`
- Test: manual two-process check (dev build), recorded in the task report

**Interfaces:**
- Consumes: Task 2 (`dataDirectory()` in the group), Task 4 (dev IDs).
- Produces: one stored state for app and extension; extension still unlocks on its own (Touch ID / master password), "Never" keys shared, `TimedUnlock` unchanged.

- [ ] **Step 1:** Build the dev app signed with the dev profiles (temp keychain with `Keys/APPLE_CERTIFICATE.p12`, as in the 2026-11-08 notes), install to a folder outside `/Applications` (e.g. the scratchpad), and run it. Never touch `/Applications/PassAuth.app`.
- [ ] **Step 2:** Enable the dev AutoFill provider (`pluginkit -e use -i io.passauth.desktop.dev.autofill`), sign in in the dev app against :8091, open a test login page in Safari (`http://localhost:8099`, page from `ios/UITests/site/`). Expected: the AutoFill sheet shows the vault without a separate sign-in, asks Touch ID or master password, fills.
- [ ] **Step 3:** Switch account in the dev app; Expected: AutoFill offers the new account's logins. Unlock in the app while the AutoFill sheet is open; Expected: no lost write (vault still opens in both).
- [ ] **Step 4:** Clean up: disable and remove the dev provider (`pluginkit -e ignore -i …`), delete the dev app and its group container data, stop the server by PID. Check the installed app's provider is still enabled (`pluginkit -m -i io.passauth.desktop.autofill`).
- [ ] **Step 5:** Commit: "AutoFill shares the Mac app's sign-in".

### Task 8: CI builds and tests the Mac app

**Files:**
- Modify: `.github/workflows/desktop.yml` (check job on `xcode-27`), `desktop/macos/build.sh` if the job calls it

**Interfaces:**
- Produces: on every push to main touching `desktop/macos/**`, `ios/Shared/**`, `ios/App/**`, `ios/UI/**`, `crates/core*/**`: build `PassAuthMac` (Debug, ad-hoc signed) and run `PassAuthMacTests` and `PassAuthAutoFillTests`. Release jobs unchanged in Phase 1.

- [ ] **Step 1:** Add the steps (core build, `xcodegen generate`, `xcodebuild test -scheme PassAuthMacTests -destination 'platform=macOS' CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual DEVELOPMENT_TEAM=`), keeping actions SHA-pinned, `persist-credentials: false`, `timeout-minutes`.
- [ ] **Step 2:** Push; Expected: desktop check run green. If the Mac runner isn't assigned, rerun with `gh run rerun <id> --failed`.
- [ ] **Step 3:** Commit (before the push): "CI: build and test the Mac app".

**Phase 1 done when:** the dev Mac app signs in, unlocks, lists, searches, shows and edits items against a local server; AutoFill uses its sign-in; CI is green; build output cleaned (disk rule).

---

## Roadmap: Phases 2–6 (each gets its own detailed plan)

**Phase 2: Reused iOS features, Mac layout.** Attachments (open/save panels), password history, rollback warnings, Trash, move item, invitations, signed sharing, vault record warnings, text Send, emergency access, password health + breach check, export, generator, Settings window (account, picture, storage, delete account, change master password / Secret Key, two-step incl. list/remove keys, devices, appearance, AutoFill settings, About per rule §11), approve another device's sign-in, device-approval sign-in, security-key sign-in through the browser, policies gate, offline changes + conflicts, live sync, otpauth links, Touch ID unlock, multiple accounts, Safari hand-off writer.

**Phase 3: Missing features (logic in `ios/Shared` or the core, Mac screens).** Import (core `importFile` exported again for the Mac build only, behind a cargo feature), shared vault management (create, members, roles, signed member list), item version history, activity log, Duplicate logins, Website matching, file Sends + opening a received Send link, change account email if the web vault has it.

**Phase 4: Mac shell.** `MenuBarExtra` (state, search and copy, Lock), Keep Dock icon, start at login (`SMAppService`, hidden), menus and shortcuts, vault timeout incl. screen lock/sleep and activity timing, background sync (2 h + after wake).

**Phase 5: Packaging, Sparkle, release.** Sparkle 2 pinned (as PDFoundry), feed `releases/latest/download/appcast.xml`, key derived from the project's updater key with a match check, Settings switch "Update PassAuth automatically" (on by default), daily check, background download, "Restart to update"; before anything ships, add the APP_GROUPS capability to the release App IDs (io.passauth.desktop, .autofill) and regenerate their Developer ID profiles (they must carry `com.apple.security.application-groups`), and add the group to the release `AutoFill.entitlements`; `build.sh` signs inside out with the three release profiles, notarize + staple, dmg + zip; `desktop.yml` release job writes `appcast.xml` next to the Windows/Linux files, `latest.json` without darwin; `scripts/release.sh desktop` unchanged except the Mac version source.

**Phase 6: Switch and clean-up.** Owner's release-candidate run on their Mac (Safari AutoFill, Safari extension, Touch ID, update from one test version to the next), switch release, owner reinstalls; remove the Tauri macOS parts (Mac matrix job, `macos-host.plist`, Mac-only Rust/TS code), keep Windows/Linux green; docs (README, website, ARCHITECTURE "Desktop app", screenshots in `screenshots/desktop/`).
