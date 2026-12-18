import Foundation
@testable import PassAuthKit
import XCTest

/// What only the Mac app process does (not its AutoFill extension): offline changes and whole trash rows.
final class MacAppProcessTests: XCTestCase {
    /// The Mac app keeps offline changes like the iOS app; the macOS AutoFill extension doesn't
    /// (its writes fail offline as before).
    func testOnlyTheMacAppQueuesOfflineChanges() {
        XCTAssertTrue(OfflineQueue.enabled(macApp: true))
        XCTAssertFalse(OfflineQueue.enabled(macApp: false))
    }

    /// The Mac app shows the trash, so it always fetches trashed rows whole, also without a shared
    /// App Group (ad hoc builds); only an extension with a private copy asks for summaries.
    func testTheMacAppNeverAsksForTrashSummaries() {
        XCTAssertFalse(SharedConfig.macTrashSummary(sharedState: false, isApp: true))
        XCTAssertFalse(SharedConfig.macTrashSummary(sharedState: true, isApp: true))
        XCTAssertTrue(SharedConfig.macTrashSummary(sharedState: false, isApp: false))
        XCTAssertFalse(SharedConfig.macTrashSummary(sharedState: true, isApp: false))
    }
}
