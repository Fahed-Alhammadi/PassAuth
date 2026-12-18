import AppKit
import PassAuthKit
import XCTest

/// Settings → Appearance → Theme on the Mac: the app's appearance (NSApp.appearance), nil = the system's.
final class MacThemeTests: XCTestCase {
    func testThemeMapsToAppAppearance() {
        XCTAssertNil(MacTheme.appearanceName(.system))
        XCTAssertEqual(MacTheme.appearanceName(.light), .aqua)
        XCTAssertEqual(MacTheme.appearanceName(.dark), .darkAqua)
    }
}
