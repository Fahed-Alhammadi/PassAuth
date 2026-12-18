import AppKit
import PassAuthCore
import PassAuthKit
import XCTest

/// The Mac shell's decisions (App/MacShellPolicy.swift): Dock icon, login item, vault timeout on
/// the Mac, background sync, and the menu bar's search.
final class MacShellPolicyTests: XCTestCase {
    // MARK: Dock

    func testDockIconFollowsWindowsUnlessKept() {
        XCTAssertEqual(DockPolicy.activation(keepDock: false, windowsOpen: true), .regular)
        XCTAssertEqual(DockPolicy.activation(keepDock: false, windowsOpen: false), .accessory,
                       "window closed, Dock icon not kept: menu bar only")
        XCTAssertEqual(DockPolicy.activation(keepDock: true, windowsOpen: false), .regular)
        XCTAssertEqual(DockPolicy.activation(keepDock: true, windowsOpen: true), .regular)
    }

    func testDockIconNeverDropsWhileLaunchingOrWhenAWindowShows() {
        // Launch and windows appearing only ever add the Dock icon.
        XCTAssertNil(DockPolicy.change(current: .regular, keepDock: false, windowsOpen: false, appHidden: false, event: .launch),
                     "SwiftUI has not listed its window yet")
        XCTAssertNil(DockPolicy.change(current: .regular, keepDock: false, windowsOpen: false, appHidden: false, event: .windowShown))
        XCTAssertEqual(DockPolicy.change(current: .accessory, keepDock: false, windowsOpen: true, appHidden: false, event: .windowShown), .regular)
        XCTAssertEqual(DockPolicy.change(current: .accessory, keepDock: false, windowsOpen: true, appHidden: false, event: .launch), .regular)
        XCTAssertNil(DockPolicy.change(current: .regular, keepDock: false, windowsOpen: true, appHidden: false, event: .windowShown))
    }

    func testDockIconDropsWhenTheLastWindowGoes() {
        XCTAssertEqual(DockPolicy.change(current: .regular, keepDock: false, windowsOpen: false, appHidden: false, event: .windowGone), .accessory)
        XCTAssertNil(DockPolicy.change(current: .regular, keepDock: true, windowsOpen: false, appHidden: false, event: .windowGone))
        XCTAssertNil(DockPolicy.change(current: .regular, keepDock: false, windowsOpen: true, appHidden: false, event: .windowGone))
        // "Keep Dock icon" switched off with no window open.
        XCTAssertEqual(DockPolicy.change(current: .regular, keepDock: false, windowsOpen: false, appHidden: false, event: .setting), .accessory)
        XCTAssertEqual(DockPolicy.change(current: .accessory, keepDock: true, windowsOpen: false, appHidden: false, event: .setting), .regular)
    }

    func testHidingTheAppKeepsTheDockIcon() {
        // ⌘H: hidden windows report not visible, but the app is still in the Dock.
        for e in [DockPolicy.Event.windowGone, .windowShown, .setting, .launch] {
            XCTAssertNil(DockPolicy.change(current: .regular, keepDock: false, windowsOpen: false, appHidden: true, event: e), "\(e)")
        }
    }

    func testKeepDockIsOffByDefault() {
        let d = UserDefaults(suiteName: "MacShellPolicyTests.dock")!
        d.removePersistentDomain(forName: "MacShellPolicyTests.dock")
        XCTAssertFalse(DockPolicy.keepDock(d))
        d.set(true, forKey: DockPolicy.key)
        XCTAssertTrue(DockPolicy.keepDock(d))
        d.removePersistentDomain(forName: "MacShellPolicyTests.dock")
    }

    // MARK: Login item

    func testDevelopmentBuildsNeverRegisterALoginItem() {
        XCTAssertTrue(LoginItemPolicy.isDevelopment(bundleId: "io.passauth.desktop.dev", debugBuild: false))
        XCTAssertTrue(LoginItemPolicy.isDevelopment(bundleId: "io.passauth.desktop", debugBuild: true))
        XCTAssertTrue(LoginItemPolicy.isDevelopment(bundleId: nil, debugBuild: false))
        XCTAssertFalse(LoginItemPolicy.isDevelopment(bundleId: "io.passauth.desktop", debugBuild: false))
    }

    func testLoginSwitchState() {
        XCTAssertEqual(LoginItemPolicy.switchState(.enabled, development: false),
                       .init(isOn: true, enabled: true, note: nil))
        XCTAssertEqual(LoginItemPolicy.switchState(.notRegistered, development: false),
                       .init(isOn: false, enabled: true, note: nil))
        XCTAssertEqual(LoginItemPolicy.switchState(.notFound, development: false),
                       .init(isOn: false, enabled: true, note: nil))
        let approval = LoginItemPolicy.switchState(.requiresApproval, development: false)
        XCTAssertTrue(approval.isOn)
        XCTAssertTrue(approval.enabled)
        XCTAssertEqual(approval.note, LoginItemPolicy.approvalNote)
        // Development: off and disabled whatever macOS says (it may report the installed app's item).
        for s in [LoginItemPolicy.Status.enabled, .requiresApproval, .notRegistered, .notFound] {
            XCTAssertEqual(LoginItemPolicy.switchState(s, development: true),
                           .init(isOn: false, enabled: false, note: LoginItemPolicy.developmentNote))
        }
    }

    func testMayChangeOnlyOutsideDevelopment() {
        XCTAssertTrue(LoginItemPolicy.mayChange(development: false))
        XCTAssertFalse(LoginItemPolicy.mayChange(development: true))
    }

    func testStartsHiddenOnlyAsLoginItem() {
        XCTAssertTrue(LoginItemPolicy.startHidden(launchedAsLoginItem: true, hiddenArgument: false, showOnce: false))
        XCTAssertFalse(LoginItemPolicy.startHidden(launchedAsLoginItem: false, hiddenArgument: false, showOnce: false))
        XCTAssertFalse(LoginItemPolicy.startHidden(launchedAsLoginItem: true, hiddenArgument: false, showOnce: true),
                       "an update restart asked for the window once")
    }

    func testHiddenArgumentStartsHidden() {
        // The old desktop app's login item (~/Library/LaunchAgents/PassAuth.plist) runs PassAuth --hidden.
        XCTAssertTrue(LoginItemPolicy.hasHiddenArgument(["/Applications/PassAuth.app/Contents/MacOS/PassAuth", "--hidden"]))
        XCTAssertFalse(LoginItemPolicy.hasHiddenArgument(["/Applications/PassAuth.app/Contents/MacOS/PassAuth"]))
        XCTAssertFalse(LoginItemPolicy.hasHiddenArgument(["PassAuth", "-NSDocumentRevisionsDebugMode", "YES"]))
        XCTAssertTrue(LoginItemPolicy.startHidden(launchedAsLoginItem: false, hiddenArgument: true, showOnce: false))
        XCTAssertFalse(LoginItemPolicy.startHidden(launchedAsLoginItem: false, hiddenArgument: true, showOnce: true))
    }

    func testHiddenStartClosesLaunchWindowsForTwoSeconds() {
        XCTAssertTrue(LoginItemPolicy.closesLaunchWindow(hiddenStart: true, sinceLaunch: 0, userAskedForWindow: false))
        XCTAssertTrue(LoginItemPolicy.closesLaunchWindow(hiddenStart: true, sinceLaunch: 1.9, userAskedForWindow: false),
                      "SwiftUI may restore a window late")
        XCTAssertFalse(LoginItemPolicy.closesLaunchWindow(hiddenStart: true, sinceLaunch: 2.1, userAskedForWindow: false))
        XCTAssertFalse(LoginItemPolicy.closesLaunchWindow(hiddenStart: true, sinceLaunch: 0.5, userAskedForWindow: true),
                       "Open PassAuth from the menu bar right away")
        XCTAssertFalse(LoginItemPolicy.closesLaunchWindow(hiddenStart: false, sinceLaunch: 0, userAskedForWindow: false))
    }

    func testLegacyLoginItemNote() throws {
        XCTAssertEqual(LegacyLoginItem.path(home: "/Users/alex"), "/Users/alex/Library/LaunchAgents/PassAuth.plist")
        XCTAssertNil(LegacyLoginItem.note(exists: false))
        let note = try XCTUnwrap(LegacyLoginItem.note(exists: true))
        XCTAssertTrue(note.contains("Login Items"), note)
        XCTAssertTrue(note.contains("~/Library/LaunchAgents/PassAuth.plist"), note)
    }

    // MARK: Vault timeout on the Mac

    func testSystemLockOption() {
        XCTAssertEqual(VaultTimeout.systemLock.rawValue, "system-lock", "the desktop app's value")
        XCTAssertEqual(VaultTimeout.systemLock.label, "On system lock")
        XCTAssertNil(VaultTimeout.systemLock.minutes)
        XCTAssertEqual(VaultTimeout.offered, [.immediately, .min1, .min5, .min15, .min30, .hour1, .hour4,
                                              .systemLock, .restart, .never], "macOS offers it")
        XCTAssertEqual(PolicyRules.clampTimeout(.systemLock, max: 60), .hour1, "no time limit: above every limit")
        XCTAssertFalse(PolicyRules.timeoutOptions(max: 60).contains(.systemLock))
    }

    func testSystemEventsLockOnlyForSystemLockAndImmediately() {
        XCTAssertTrue(MacTimeoutPolicy.locksOnSystemEvent(.systemLock))
        XCTAssertTrue(MacTimeoutPolicy.locksOnSystemEvent(.immediately), "stricter than system lock")
        for t in [VaultTimeout.min1, .min15, .hour4, .restart, .never] {
            XCTAssertFalse(MacTimeoutPolicy.locksOnSystemEvent(t), t.rawValue)
        }
    }

    func testClosingTheWindowsLocksOnlyImmediately() {
        XCTAssertTrue(MacTimeoutPolicy.locksWhenWindowsGone(.immediately))
        for t in VaultTimeout.allCases where t != .immediately {
            XCTAssertFalse(MacTimeoutPolicy.locksWhenWindowsGone(t), t.rawValue)
        }
    }

    func testActivityEvents() {
        for t in [NSEvent.EventType.keyDown, .leftMouseDown, .rightMouseDown, .otherMouseDown, .scrollWheel,
                  .mouseMoved, .leftMouseDragged] {
            XCTAssertTrue(MacTimeoutPolicy.activityMask.contains(NSEvent.EventTypeMask(type: t)), "\(t)")
        }
        XCTAssertFalse(MacTimeoutPolicy.activityMask.contains(.flagsChanged))
        XCTAssertFalse(MacTimeoutPolicy.activityMask.contains(.appKitDefined))
    }

    // MARK: Background sync

    func testBackgroundSyncOptionsAndLabels() {
        XCTAssertEqual(BackgroundSyncPolicy.options, [0, 30, 60, 120, 360, 720])
        XCTAssertEqual(BackgroundSyncPolicy.label(0), "Off")
        XCTAssertEqual(BackgroundSyncPolicy.label(30), "Every 30 minutes")
        XCTAssertEqual(BackgroundSyncPolicy.label(60), "Every hour")
        XCTAssertEqual(BackgroundSyncPolicy.label(120), "Every 2 hours")
        XCTAssertEqual(BackgroundSyncPolicy.label(720), "Every 12 hours")
        XCTAssertEqual(Settings().backgroundSyncMinutes, 120, "every 2 hours by default")
    }

    func testNothingRunsWhileLocked() {
        for r in [BackgroundSyncPolicy.Reason.tick, .wake, .focus] {
            XCTAssertFalse(BackgroundSyncPolicy.shouldCheck(r, unlocked: false, minutes: 120,
                                                            sinceLastCheck: 100_000, sinceLastTick: 100_000))
        }
    }

    func testTimerChecksEveryInterval() {
        XCTAssertFalse(BackgroundSyncPolicy.shouldCheck(.tick, unlocked: true, minutes: 120, sinceLastCheck: 119 * 60, sinceLastTick: 60))
        XCTAssertTrue(BackgroundSyncPolicy.shouldCheck(.tick, unlocked: true, minutes: 120, sinceLastCheck: 120 * 60, sinceLastTick: 60))
        XCTAssertFalse(BackgroundSyncPolicy.shouldCheck(.tick, unlocked: true, minutes: 0, sinceLastCheck: 100_000, sinceLastTick: 60),
                       "off: no timer checks")
    }

    func testALateTickMeansTheMacSlept() {
        XCTAssertTrue(BackgroundSyncPolicy.shouldCheck(.tick, unlocked: true, minutes: 0, sinceLastCheck: 400, sinceLastTick: 301))
        XCTAssertFalse(BackgroundSyncPolicy.shouldCheck(.tick, unlocked: true, minutes: 120, sinceLastCheck: 400, sinceLastTick: 299))
    }

    func testALateTickRightAfterTheWakeCheckDoesNotCheckAgain() {
        // The wake notification checked a moment ago; the first tick after it is late too.
        XCTAssertFalse(BackgroundSyncPolicy.shouldCheck(.tick, unlocked: true, minutes: 0, sinceLastCheck: 2, sinceLastTick: 3_600))
        XCTAssertFalse(BackgroundSyncPolicy.shouldCheck(.tick, unlocked: true, minutes: 120, sinceLastCheck: 59, sinceLastTick: 3_600))
        XCTAssertTrue(BackgroundSyncPolicy.shouldCheck(.tick, unlocked: true, minutes: 0, sinceLastCheck: 60, sinceLastTick: 3_600))
    }

    func testWakeAlwaysChecksAndFocusOnlyAfterAWhile() {
        XCTAssertTrue(BackgroundSyncPolicy.shouldCheck(.wake, unlocked: true, minutes: 0, sinceLastCheck: 1, sinceLastTick: 1))
        XCTAssertFalse(BackgroundSyncPolicy.shouldCheck(.focus, unlocked: true, minutes: 120, sinceLastCheck: 299, sinceLastTick: 1))
        XCTAssertTrue(BackgroundSyncPolicy.shouldCheck(.focus, unlocked: true, minutes: 0, sinceLastCheck: 300, sinceLastTick: 1))
    }

    // MARK: Menu bar

    private func entry(_ id: String, _ item: Item) -> Entry {
        Entry(id: id, item: item, vaultId: "v1", revision: 1, enc: EncryptedItem(id: id, vaultId: "v1", key: "", data: ""), deletedAt: nil)
    }

    func testMenuBarSearchListsLoginsOnly() {
        let entries = [
            entry("1", Item(name: "GitHub", login: Login(username: "alex", password: "pw"))),
            entry("2", Item(name: "Git notes", notes: "x")),
            entry("3", Item(name: "Gitea", favorite: true, login: Login(username: "a2"))),
            entry("4", Item(name: "Bank", login: Login(password: "p"))),
        ]
        XCTAssertEqual(MenuBarModel.results(entries, query: "git").map(\.id), ["3", "1"], "by name: Gitea, GitHub")
        XCTAssertEqual(MenuBarModel.results(entries, query: "  ").map(\.id), ["3"], "no query: favourite logins")
        XCTAssertEqual(MenuBarModel.results(entries, query: "zzz").map(\.id), [])
    }

    func testMenuBarSearchIsLimited() {
        let many = (0..<20).map { entry("\($0)", Item(name: "Site \($0)", login: Login(username: "u"))) }
        XCTAssertEqual(MenuBarModel.results(many, query: "site").count, MenuBarModel.limit)
    }

    func testMenuBarCopyActions() {
        XCTAssertEqual(MenuBarModel.copyActions(Item(login: Login(username: "u", password: "p", totp: "JBSWY3DPEHPK3PXP"))),
                       [.username, .password, .code])
        XCTAssertEqual(MenuBarModel.copyActions(Item(login: Login(password: "p", totp: "  "))), [.password])
        XCTAssertEqual(MenuBarModel.copyActions(Item(name: "note")), [])
    }
}
