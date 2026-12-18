import XCTest

/// The Settings window's panes (⌘,): the iOS Settings pages, with AutoFill made for the Mac.
final class MacSettingsPaneTests: XCTestCase {
    func testUnlockedShowsEveryPaneInOrder() {
        XCTAssertEqual(MacSettingsPane.available(unlocked: true),
                       [.account, .security, .autofill, .vault, .appearance, .about])
    }

    /// Locked or signed out: only what needs no open vault.
    func testLockedShowsAppearanceAndAbout() {
        XCTAssertEqual(MacSettingsPane.available(unlocked: false), [.appearance, .about])
    }

    func testTitlesAreMacWording() {
        XCTAssertEqual(MacSettingsPane.autofill.title, "AutoFill on this Mac")
        XCTAssertEqual(MacSettingsPane.about.title, "About PassAuth")
        for p in MacSettingsPane.allCases { XCTAssertFalse(p.symbol.isEmpty) }
    }
}
