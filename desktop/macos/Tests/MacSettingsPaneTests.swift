import XCTest

/// The Settings window's panes (⌘,): the iOS Settings pages, with AutoFill made for the Mac.
final class MacSettingsPaneTests: XCTestCase {
    func testUnlockedShowsEveryPaneInOrder() {
        XCTAssertEqual(MacSettingsPane.available(unlocked: true),
                       [.account, .security, .autofill, .vault, .thisMac, .appearance, .updates, .about])
    }

    /// Locked or signed out: only what needs no open vault (This Mac: login item, Dock icon).
    func testLockedShowsThisMacAppearanceUpdatesAndAbout() {
        XCTAssertEqual(MacSettingsPane.available(unlocked: false), [.thisMac, .appearance, .updates, .about])
    }

    func testTitlesAreMacWording() {
        XCTAssertEqual(MacSettingsPane.autofill.title, "AutoFill on this Mac")
        XCTAssertEqual(MacSettingsPane.about.title, "About PassAuth")
        XCTAssertEqual(MacSettingsPane.updates.title, "Software update")
        XCTAssertEqual(MacSettingsPane.thisMac.title, "This Mac")
        for p in MacSettingsPane.allCases { XCTAssertFalse(p.symbol.isEmpty) }
    }
}
