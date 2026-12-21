# macOS desktop back on Tauri: Implementation Plan

> For agentic workers: executed natively (superpowers:executing-plans), one commit per task.

**Goal:** desktop v0.20.0 = Tauri on macOS, Windows, Linux; the SwiftUI Mac app and Sparkle are gone.
**Architecture:** reverse the Tauri-macOS removal of e3488a9 (its parent is v0.18.4) on top of today's code;
desktop/macos keeps only the AutoFill + Safari extensions, built by build.sh and embedded by the Tauri bundle.
**Spec:** docs/superpowers/specs/2026-12-21-macos-tauri-design.md

## Global Constraints
- Bundle ids, Keychain groups, update key and tauri.conf.json updater pubkey/key id unchanged.
- No Sparkle bridge; latest.json gets darwin entries again.
- iOS behaviour unchanged; iOS + macOS AutoFill unit tests stay green.
- Change from the spec (2026-12-21): the extensions also drop the App Group (shared code reads "App Group
  present" as "the Mac app shares this state"); AutoFill keeps its own data as in v0.18.4.

## Review Focus
- Dev build must not rewrite the installed app's login item or hand-off item (DEV guards kept).
- Hand-off Keychain item written by the Tauri app is read by AutoFill and Safari (same JSON as MacHandoff).
- "On system lock" timeout, Dock setting and AutoFill settings card show on Mac only.
- Signed bundle: host entitlements + embedded profile, both appex signed inside-out, notarized.
- Release run publishes only after all three platforms are up (draft → fixed-names).

### Task 1: Tauri macOS code back
Files: desktop/src/{app,handoff,hooks,main,timeout,bridge,secrets,AddCode}.ts(x), desktop/src-tauri/**,
web/src/lib/platform.ts, web/src/pages/Settings.tsx, scripts/tauri-update-key.mjs.
- [ ] `git diff e3488a9^ e3488a9 -- <files> | git apply -R --3way`; restore icon.icns, tray-template.png,
      entitlements/macos-host.plist from v0.18.4; keep later dependency bumps.
- [ ] Verify: `cargo test` + `cargo clippy --all-targets -- -D warnings` in desktop/src-tauri (Mac), desktop
      typecheck, web tests. Commit.

### Task 2: desktop/macos = extensions only; iOS shared code without the Mac app
- [ ] Delete desktop/macos/App, MacTests, Mac-app-only Tests, scripts/sign-dev.sh, Sparkle (project.yml).
- [ ] Reverse e3488a9 for project.yml, build.sh, scripts/version.sh, copy-safari-extension.sh, AutoFill/*,
      Safari/* (App Group out of Info.plist + entitlements).
- [ ] ios/Shared: delete ActivityLog, Duplicates, ImportPlan, ItemHistory, ReceivedSend, VaultSharing,
      WebsiteMatching; drop macAppGroup/isMacAppProcess/macTrashSummary/sharesWithMacApp; remove
      `PA_MAC_APP` branches in ios/UI + ios/App; core-ffi feature `import` + build-macos-core.sh reverted.
- [ ] Verify: `desktop/macos/build.sh` builds both appex; macOS AutoFill tests; iOS unit tests. Commit.

### Task 3: CI and release
- [ ] desktop.yml: Mac back in the Tauri matrix (universal-apple-darwin on xcode-27, signing + notarization,
      extensions built and embedded, host profile), Sparkle/appcast/zip steps out; scripts/sparkle-key.mjs and
      its tests out; release.sh/release-notes as needed; core.yml import-feature job out.
- [ ] Verify: actionlint on the VM. Commit.

### Task 4: Docs and screenshots
- [ ] README, website (index/support/privacy), ARCHITECTURE, CHANGELOG-free (desktop has none), project
      CLAUDE.md, global CLAUDE.md §15; Mac screenshots of the Tauri window. Commit.

### Task 5: Local signed build, check, clean up
- [ ] Build the universal app locally, sign from a temp keychain with Keys/ cert + profiles, verify codesign/
      entitlements/appex; run the dev build isolated (identifier …demo). Remove all build output.
