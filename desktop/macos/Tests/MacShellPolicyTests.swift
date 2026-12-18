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
        XCTAssertTrue(LoginItemPolicy.startHidden(launchedAsLoginItem: true, showOnce: false))
        XCTAssertFalse(LoginItemPolicy.startHidden(launchedAsLoginItem: false, showOnce: false))
        XCTAssertFalse(LoginItemPolicy.startHidden(launchedAsLoginItem: true, showOnce: true),
                       "an update restart asked for the window once")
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
        XCTAssertTrue(BackgroundSyncPolicy.shouldCheck(.tick, unlocked: true, minutes: 0, sinceLastCheck: 10, sinceLastTick: 301))
        XCTAssertFalse(BackgroundSyncPolicy.shouldCheck(.tick, unlocked: true, minutes: 120, sinceLastCheck: 10, sinceLastTick: 299))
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
