import PassAuthKit
import XCTest

/// Where the Mac app and its AutoFill extension keep their files: the App Group named in the
/// Info.plist (`PAAppGroup`), so both processes share one stored state.
final class DataDirectoryTests: XCTestCase {
    func testAppGroupAcceptedOnlyForPassAuthDesktop() {
        XCTAssertEqual(SharedConfig.macAppGroup(info: ["PAAppGroup": "JEXQBK3SQ5.io.passauth.desktop"]), "JEXQBK3SQ5.io.passauth.desktop")
        XCTAssertEqual(SharedConfig.macAppGroup(info: ["PAAppGroup": "JEXQBK3SQ5.io.passauth.desktop.dev"]), "JEXQBK3SQ5.io.passauth.desktop.dev")
        XCTAssertNil(SharedConfig.macAppGroup(info: ["PAAppGroup": "JEXQBK3SQ5.com.example"]))
        XCTAssertNil(SharedConfig.macAppGroup(info: ["PAAppGroup": "JEXQBK3SQ5.io.passauth.desktop.devil"]))
        XCTAssertNil(SharedConfig.macAppGroup(info: [:]))
    }

    func testDataDirectoryWithoutGroupIsApplicationSupport() {
        // The test bundle's host names no group: Application Support, as before.
        XCTAssertNil(SharedConfig.macAppGroupIdentifier)
        XCTAssertTrue(SharedConfig.dataDirectory().path.contains("Application Support"), SharedConfig.dataDirectory().path)
    }
}
