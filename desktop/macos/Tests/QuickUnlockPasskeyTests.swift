import XCTest
@testable import PassAuthKit

final class QuickUnlockPasskeyTests: XCTestCase {
    func testOnlyTheExtensionsOwnUnlockPasskeyIsRefused() {
        let name = "PassAuth quick unlock"
        XCTAssertTrue(PasskeyLogic.opensPassAuth(rpId: "chrome-extension://abcdefghijklmnop", userName: name))
        XCTAssertTrue(PasskeyLogic.opensPassAuth(rpId: "abcdefghijklmnop", userName: name))
        // A website can't be refused by the name it gives, nor another extension by being one.
        XCTAssertFalse(PasskeyLogic.opensPassAuth(rpId: "shop.example.com", userName: name))
        XCTAssertFalse(PasskeyLogic.opensPassAuth(rpId: "chrome-extension://abcdefghijklmnop", userName: "alice"))
    }
}
