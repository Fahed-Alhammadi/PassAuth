import XCTest

/// The Mac app's "Update PassAuth automatically" switch (App/UpdatePolicy.swift).
final class UpdatePolicyTests: XCTestCase {
    private var defaults: UserDefaults!
    private let suite = "UpdatePolicyTests"

    override func setUp() {
        defaults = UserDefaults(suiteName: suite)
        defaults.removePersistentDomain(forName: suite)
    }

    override func tearDown() {
        defaults.removePersistentDomain(forName: suite)
    }

    func testOnByDefault() {
        XCTAssertTrue(UpdatePolicy.isOn(defaults))
        XCTAssertTrue(UpdatePolicy.isAutomatic(defaults, isDevelopment: false))
    }

    func testOffWhenSwitchedOff() {
        defaults.set(false, forKey: UpdatePolicy.key)
        XCTAssertFalse(UpdatePolicy.isAutomatic(defaults, isDevelopment: false))
    }

    func testDevelopmentBuildsNeverCheckByThemselves() {
        XCTAssertFalse(UpdatePolicy.isAutomatic(defaults, isDevelopment: true))
    }

    func testUserChecksAlwaysRun() {
        XCTAssertTrue(UpdatePolicy.mayCheck(.user, automatic: false))
        XCTAssertTrue(UpdatePolicy.mayCheck(.user, automatic: true))
    }

    func testBackgroundChecksFollowTheSwitch() {
        XCTAssertFalse(UpdatePolicy.mayCheck(.background, automatic: false))
        XCTAssertFalse(UpdatePolicy.mayCheck(.probe, automatic: false))
        XCTAssertTrue(UpdatePolicy.mayCheck(.background, automatic: true))
    }

    func testDailyInterval() {
        XCTAssertEqual(UpdatePolicy.checkInterval, 86_400)
    }
}
