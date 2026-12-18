import XCTest

/// The Debug build is the development app: its own bundle IDs, Keychain group and App Group, so it
/// never reads or changes the installed release app's data.
final class ConfigurationTests: XCTestCase {
    func testDebugBuildUsesDevIdentifiers() throws {
        let info = try XCTUnwrap(Bundle.main.infoDictionary)
        XCTAssertEqual(Bundle.main.bundleIdentifier, "io.passauth.desktop.dev")
        XCTAssertEqual(info["PAKeychainGroup"] as? String, "JEXQBK3SQ5.io.passauth.desktop.dev.autofill")
        XCTAssertEqual(info["PAAppGroup"] as? String, "JEXQBK3SQ5.io.passauth.desktop.dev")
        XCTAssertEqual(info["CFBundleDisplayName"] as? String, "PassAuth Dev")
    }

    func testEmbeddedSafariExtensionUsesDevIdentifiers() throws {
        let appex = try XCTUnwrap(Bundle.main.builtInPlugInsURL?.appendingPathComponent("PassAuthSafari.appex"))
        let info = try XCTUnwrap(Bundle(url: appex)?.infoDictionary)
        XCTAssertEqual(info["CFBundleIdentifier"] as? String, "io.passauth.desktop.dev.safari")
        XCTAssertEqual(info["CFBundleDisplayName"] as? String, "PassAuth Dev", "Safari → Settings → Extensions")
    }

    func testEmbeddedAutoFillUsesDevIdentifiers() throws {
        let appex = try XCTUnwrap(Bundle.main.builtInPlugInsURL?.appendingPathComponent("PassAuthAutoFill.appex"))
        let info = try XCTUnwrap(Bundle(url: appex)?.infoDictionary)
        XCTAssertEqual(info["CFBundleIdentifier"] as? String, "io.passauth.desktop.dev.autofill")
        XCTAssertEqual(info["CFBundleDisplayName"] as? String, "PassAuth Dev")
        XCTAssertEqual(info["PAKeychainGroup"] as? String, "JEXQBK3SQ5.io.passauth.desktop.dev.autofill")
        XCTAssertEqual(info["PAAppGroup"] as? String, "JEXQBK3SQ5.io.passauth.desktop.dev")
    }
}
