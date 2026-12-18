@testable import PassAuthKit
import PassAuthCore
import XCTest

/// Opening a Send link made by someone else: reading the link and the public answers, and opening
/// a v1 and a v2 (password) Send with the core, as the web vault's Send page does.
final class ReceivedSendTests: XCTestCase {
    let id = "AbCdEfGhIjKlMnOpQrStUv"

    func testReadsALinkWithItsServerPathIdAndKey() throws {
        let key = try sendNewKey()
        let p = ReceivedSend.parse("https://Vault.Example.com:8443/pa/send/\(id)#\(key)&extra")
        XCTAssertEqual(p, SendLinkParts(base: "https://vault.example.com:8443/pa", id: id, key: key))
        XCTAssertEqual(ReceivedSend.parse("http://192.168.1.4/send/\(id)/#\(key)")?.base, "http://192.168.1.4")
    }

    func testRefusesIncompleteOrUnsafeLinks() throws {
        let key = try sendNewKey()
        XCTAssertNil(ReceivedSend.parse("https://example.com/send/\(id)"))
        XCTAssertNil(ReceivedSend.parse("https://example.com/send/\(id)#short"))
        XCTAssertNil(ReceivedSend.parse("https://example.com/send/abc#\(key)"))
        XCTAssertNil(ReceivedSend.parse("http://example.com/send/\(id)#\(key)"))
        XCTAssertNil(ReceivedSend.parse("https://user:pw@example.com/send/\(id)#\(key)"))
        XCTAssertNil(ReceivedSend.parse("https://example.com/items/\(id)#\(key)"))
    }

    func testReadsThePublicAnswers() {
        XCTAssertNil(ReceivedSend.readInfo(["id": "x", "needs_password": true]))
        let info = ReceivedSend.readInfo(["id": "x", "name": "n", "needs_password": false, "sender": "a@example.com", "expires_at": 5])
        XCTAssertEqual(info?.sender, "a@example.com")
        XCTAssertEqual(info?.expiresAt, 5)
        XCTAssertNil(ReceivedSend.readOpened(["name": "n"]))
        XCTAssertEqual(ReceivedSend.visitorError(404, nil), "This Send doesn't exist, has expired or was used up. Ask the person who sent it for a new link.")
        XCTAssertEqual(ReceivedSend.visitorError(400, "wrong_password"), "That password isn't right. Check it and try again.")
    }

    func testOpensBothVersionsWithTheCore() throws {
        let key = try sendNewKey()
        let v1 = try sendEncrypt(key: key, field: "data", plaintext: "hello")
        XCTAssertEqual(try sendOpen(key: key, contentKey: nil, field: "data", ciphertext: v1), "hello")
        let salt = try sendPasswordSalt()
        let keys = try sendPasswordKeys(password: "pw", salt: salt, key: key)
        let v2 = try sendEncryptV2(contentKey: keys.contentKey, field: "data", plaintext: "secret")
        XCTAssertThrowsError(try sendOpen(key: key, contentKey: nil, field: "data", ciphertext: v2))
        XCTAssertEqual(try sendOpen(key: key, contentKey: keys.contentKey, field: "data", ciphertext: v2), "secret")
    }
}
