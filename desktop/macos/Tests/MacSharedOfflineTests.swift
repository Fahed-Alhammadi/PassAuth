@testable import PassAuthKit
import XCTest

/// The Mac app and its AutoFill extension share one state (App Group): the app keeps the offline
/// list, the extension reads it (so waiting changes show and aren't overwritten) and warns before
/// signing out deletes it.
final class MacSharedOfflineTests: XCTestCase {
    func testOnlyTheAppAddsButASharedExtensionReads() {
        XCTAssertTrue(OfflineQueue.enabled(macApp: true))
        XCTAssertFalse(OfflineQueue.enabled(macApp: false), "the extension never adds to the list")
        XCTAssertTrue(OfflineQueue.reads(macApp: true, sharedState: true))
        XCTAssertTrue(OfflineQueue.reads(macApp: true, sharedState: false))
        XCTAssertTrue(OfflineQueue.reads(macApp: false, sharedState: true), "the extension sees the app's waiting changes")
        XCTAssertFalse(OfflineQueue.reads(macApp: false, sharedState: false), "a private extension copy has no list")
    }

    func testSignOutInASharedExtensionSaysItSignsOutTheAppAndWhatIsLost() {
        let shared = AutoFillSignOutText.message(sharedWithApp: true, pending: 2)
        XCTAssertTrue(shared.hasPrefix("2 changes haven't been sent and will be lost."), shared)
        XCTAssertTrue(shared.contains("PassAuth app"), shared)
        XCTAssertTrue(shared.contains("on this Mac"), shared)
        XCTAssertEqual(AutoFillSignOutText.title(email: "a@example.com", sharedWithApp: true), "Sign PassAuth out of a@example.com on this Mac?")
        XCTAssertFalse(AutoFillSignOutText.message(sharedWithApp: true, pending: 0).contains("lost"))
        XCTAssertTrue(AutoFillSignOutText.message(sharedWithApp: true, pending: 1).hasPrefix("1 change hasn't been sent"))

        let own = AutoFillSignOutText.message(sharedWithApp: false, pending: 0)
        XCTAssertEqual(own, "PassAuth AutoFill forgets this account and its copy of your vault on this Mac. Your vault stays on your server.")
        XCTAssertEqual(AutoFillSignOutText.title(email: "a@example.com", sharedWithApp: false), "Sign out of a@example.com?")
    }

    func testTimeoutChoicesShowTheAppsSystemLockWhenItIsSet() {
        XCTAssertFalse(TimedUnlockPolicy.choices(current: .min5).contains(.systemLock))
        XCTAssertEqual(TimedUnlockPolicy.choices(current: .min5), TimedUnlockPolicy.choices)
        let withLock = TimedUnlockPolicy.choices(current: .systemLock)
        XCTAssertTrue(withLock.contains(.systemLock), "the picker must show the shared setting")
        XCTAssertFalse(withLock.contains(.restart))
        XCTAssertEqual(withLock.filter { $0 != .systemLock }, TimedUnlockPolicy.choices)
        XCTAssertEqual(VaultTimeout.systemLock.label, "On system lock")
    }
}
