import XCTest

/// The Mac window's sidebar tools: the iOS Settings rows that open a feature, shown on the same rules.
final class MacToolsTests: XCTestCase {
    func testAlwaysShownTools() {
        XCTAssertEqual(MacTool.shown(sharedVaults: false, refusedVaults: false, invitations: 0),
                       [.generator, .send, .health, .emergency])
    }

    /// Shared vaults only while the account has one (or one was refused); invitations only while some wait.
    func testConditionalTools() {
        XCTAssertEqual(MacTool.shown(sharedVaults: true, refusedVaults: false, invitations: 0),
                       [.generator, .send, .health, .sharedVaults, .emergency])
        XCTAssertEqual(MacTool.shown(sharedVaults: false, refusedVaults: true, invitations: 2),
                       [.generator, .send, .health, .sharedVaults, .invitations, .emergency])
    }

    func testEveryToolHasATitleAndSymbol() {
        for t in MacTool.allCases {
            XCTAssertFalse(t.title.isEmpty)
            XCTAssertFalse(t.symbol.isEmpty)
        }
        XCTAssertEqual(MacTool.health.title, "Password health")
    }
}
