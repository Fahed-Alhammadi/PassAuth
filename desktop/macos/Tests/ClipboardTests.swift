import PassAuthKit
import XCTest

/// The Mac app clears its own copy after the delay, never a newer copy made by anyone else.
final class ClipboardTests: XCTestCase {
    func testClearsOnlyOwnCopy() {
        XCTAssertTrue(Clipboard.shouldClear(ownCount: 7, currentCount: 7))
        XCTAssertFalse(Clipboard.shouldClear(ownCount: 7, currentCount: 8))
    }
}
