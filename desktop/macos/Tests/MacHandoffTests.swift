import Foundation
import PassAuthKit
import XCTest

/// The hand-off the Mac app leaves for the Safari and AutoFill extensions (server, email, Secret Key;
/// never tokens), in the same JSON the desktop app wrote (`autofill_handoff`, desktop/src/handoff.ts).
final class MacHandoffTests: XCTestCase {
    private func object(_ d: Data) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: d) as? [String: Any])
    }

    func testUnlockedAccountWritesServerEmailAndSecretKey() throws {
        let a = MacHandoff.action(status: .unlocked, signedIn: true, server: "https://pass.example.com", email: "alex@example.com", secretKey: "A3-ABCDEF")
        guard case .write(let d) = a else { return XCTFail("\(a)") }
        let o = try object(d)
        XCTAssertEqual(o["server"] as? String, "https://pass.example.com")
        XCTAssertEqual(o["email"] as? String, "alex@example.com")
        XCTAssertEqual(o["secretKey"] as? String, "A3-ABCDEF")
        XCTAssertEqual(Set(o.keys), ["server", "email", "secretKey"], "never tokens or keys")
    }

    func testWithoutRememberedSecretKeyItIsLeftOut() throws {
        let a = MacHandoff.action(status: .unlocked, signedIn: true, server: "https://pass.example.com", email: "alex@example.com", secretKey: nil)
        guard case .write(let d) = a else { return XCTFail("\(a)") }
        XCTAssertNil(try object(d)["secretKey"])
        let empty = MacHandoff.action(status: .unlocked, signedIn: true, server: "https://pass.example.com", email: "alex@example.com", secretKey: "")
        guard case .write(let d2) = empty else { return XCTFail("\(empty)") }
        XCTAssertNil(try object(d2)["secretKey"])
    }

    /// Locked: the item stays as it was (the desktop app also wrote only while unlocked).
    func testLockedOrSignedOutWithOtherAccountsChangesNothing() {
        XCTAssertEqual(MacHandoff.action(status: .locked, signedIn: true, server: "https://a.example", email: "a@example.com", secretKey: nil), .none)
        XCTAssertEqual(MacHandoff.action(status: .loggedOut, signedIn: true, server: "https://a.example", email: "a@example.com", secretKey: nil), .none)
        XCTAssertEqual(MacHandoff.action(status: .unlocked, signedIn: true, server: "", email: "a@example.com", secretKey: nil), .none)
        XCTAssertEqual(MacHandoff.action(status: .unlocked, signedIn: true, server: "https://a.example", email: "", secretKey: nil), .none)
    }

    /// No account signed in on this Mac any more (the desktop app's "Change server"): cleared to `{}`.
    func testNoAccountLeftClearsIt() throws {
        let a = MacHandoff.action(status: .setup, signedIn: false, server: "", email: "", secretKey: nil)
        guard case .write(let d) = a else { return XCTFail("\(a)") }
        XCTAssertEqual(try object(d).count, 0)
        XCTAssertEqual(MacHandoff.cleared, Data("{}".utf8))
    }
}
