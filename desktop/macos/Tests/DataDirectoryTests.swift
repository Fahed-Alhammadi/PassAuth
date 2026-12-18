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

    func testAppGroupUsedOnlyWhenEntitled() {
        let info: [String: Any] = ["PAAppGroup": "JEXQBK3SQ5.io.passauth.desktop.dev"]
        XCTAssertEqual(SharedConfig.macAppGroup(info: info, entitled: ["JEXQBK3SQ5.io.passauth.desktop.dev"]), "JEXQBK3SQ5.io.passauth.desktop.dev")
        // Ad hoc builds (CI, tests) carry no group: their own Application Support, no macOS prompt.
        XCTAssertNil(SharedConfig.macAppGroup(info: info, entitled: nil))
        XCTAssertNil(SharedConfig.macAppGroup(info: info, entitled: ["JEXQBK3SQ5.io.passauth.desktop"]))
    }

    func testKeychainGroupAcceptsReleaseAndDevelopmentDesktopGroups() {
        XCTAssertEqual(SharedConfig.keychainGroup(named: "JEXQBK3SQ5.io.passauth.desktop.autofill"), "JEXQBK3SQ5.io.passauth.desktop.autofill")
        XCTAssertEqual(SharedConfig.keychainGroup(named: "JEXQBK3SQ5.io.passauth.desktop.dev.autofill"), "JEXQBK3SQ5.io.passauth.desktop.dev.autofill")
        XCTAssertNil(SharedConfig.keychainGroup(named: "JEXQBK3SQ5.io.passauth.shared"))
        XCTAssertNil(SharedConfig.keychainGroup(named: nil))
    }

    func testKeychainGroupUsedOnlyWhenEntitled() {
        let g = "JEXQBK3SQ5.io.passauth.desktop.dev.autofill"
        // Signed builds (sign-dev.sh, release) carry the group: use it.
        XCTAssertEqual(SharedConfig.keychainGroup(named: g, entitled: [g]), g)
        // Ad hoc runs (Xcode Run, CODE_SIGN_IDENTITY=-) carry none: naming it would fail every call.
        XCTAssertNil(SharedConfig.keychainGroup(named: g, entitled: nil))
        XCTAssertNil(SharedConfig.keychainGroup(named: g, entitled: []))
        XCTAssertNil(SharedConfig.keychainGroup(named: g, entitled: ["JEXQBK3SQ5.io.passauth.desktop.autofill"]),
                     "the release group doesn't entitle a development build")
        XCTAssertNil(SharedConfig.keychainGroup(named: "JEXQBK3SQ5.io.passauth.shared", entitled: ["JEXQBK3SQ5.io.passauth.shared"]),
                     "only PassAuth's desktop groups")
    }

    func testDataDirectoryWithoutGroupIsApplicationSupport() {
        // The test bundle's host names no group: Application Support, as before.
        XCTAssertNil(SharedConfig.macAppGroupIdentifier)
        XCTAssertTrue(SharedConfig.dataDirectory().path.contains("Application Support"), SharedConfig.dataDirectory().path)
    }
}
