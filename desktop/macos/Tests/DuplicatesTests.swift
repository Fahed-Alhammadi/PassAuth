@testable import PassAuthKit
import PassAuthCore
import XCTest

/// Duplicate logins: the same cases as the web vault's `duplicates.test.ts`, with the core's
/// public-suffix list.
final class DuplicatesTests: XCTestCase {
    func login(_ id: String, user: String = "alex@example.com", password: String = "p4ss", urls: [String] = ["https://apple.com"],
               vault: String = "v1", created: Int64 = 0, totp: String? = nil, files: Bool = false, name: String? = nil,
               deleted: Int64? = nil) -> Entry {
        var item = Item()
        item.name = name ?? id
        item.createdAt = created
        var l = Login()
        l.username = user
        l.password = password
        l.urls = urls.map { var u = LoginUrl(); u.url = $0; return u }
        l.totp = totp
        item.login = l
        if files { item.attachments = [["id": .string("f-\(id)"), "name": "a.pdf"]] }
        return Entry(id: id, item: item, vaultId: vault, revision: 1, enc: EncryptedItem(id: id, vaultId: vault, key: "", data: ""), deletedAt: deleted)
    }

    func find(_ e: [Entry], writable: Set<String> = ["v1", "v2"]) -> [DuplicateGroup] {
        Duplicates.find(e, baseDomain: { baseDomain(host: $0) }, writable: { writable.contains($0) })
    }

    func testGroupsASiteAndItsSubdomainWithTheSameAccount() {
        let g = find([login("a", urls: ["https://apple.com"]), login("b", user: " Alex@Example.com ", urls: ["signin.apple.com/x"], created: 5)])
        XCTAssertEqual(g.count, 1)
        XCTAssertEqual(g[0].site, "apple.com")
        XCTAssertEqual(g[0].keeper.id, "a")
    }

    func testLeavesOutOtherAccountsSitesVaultsAndStates() {
        XCTAssertTrue(find([login("a"), login("b", user: "bo@example.com")]).isEmpty)
        XCTAssertTrue(find([login("a"), login("b", password: "P4ss")]).isEmpty)
        XCTAssertTrue(find([login("a"), login("b", urls: ["https://icloud.com"])]).isEmpty)
        XCTAssertTrue(find([login("a", urls: ["https://x.github.io"]), login("b", urls: ["https://y.github.io"])]).isEmpty)
        XCTAssertTrue(find([login("a"), login("b", vault: "v2")]).isEmpty)
        XCTAssertTrue(find([login("a"), login("b")], writable: []).isEmpty)
        XCTAssertTrue(find([login("a"), login("b", deleted: 9)]).isEmpty)
        XCTAssertTrue(find([login("a"), login("b", password: "")]).isEmpty)
        var rolled = login("b")
        rolled.rolledBack = true
        XCTAssertTrue(find([login("a"), rolled]).isEmpty)
    }

    func testOnlyWebsitesCount() {
        var regex = login("b")
        var item = regex.item
        item.login?.urls[0].match = .regex
        regex = Entry(id: "b", item: item, vaultId: "v1", revision: 1, enc: regex.enc, deletedAt: nil)
        XCTAssertTrue(find([login("a"), regex]).isEmpty)
        XCTAssertTrue(find([login("a", urls: ["androidapp://com.apple"]), login("b", urls: ["androidapp://com.apple"])]).isEmpty)
    }

    func testEveryPairSharesASiteAndTheKeeperHasTheFiles() {
        let g = find([login("a", urls: ["https://a.com"]), login("b", urls: ["https://a.com", "https://b.com"], created: 1),
                      login("c", urls: ["https://b.com"], created: 2)])
        XCTAssertEqual(g.map { $0.entries.map(\.id) }, [["a", "b"]])
        let f = find([login("a"), login("b", created: 3, files: true), login("c", created: 1)])
        XCTAssertEqual(f[0].entries.map(\.id), ["b", "a", "c"])
        XCTAssertTrue(find([login("a", files: true), login("b", files: true)]).isEmpty)
    }

    func testTwoFactorChoices() throws {
        let same = find([login("a", totp: "jbsw y3dp"), login("b", totp: "otpauth://totp/Apple:alex?secret=JBSWY3DP&issuer=Apple")])
        XCTAssertFalse(same[0].differentTotp)
        let g = find([login("a", totp: "AAAA"), login("b", totp: "otpauth://totp/Apple:alex?secret=BBBB&issuer=Apple")])[0]
        XCTAssertTrue(g.differentTotp)
        XCTAssertEqual(g.totps.map(\.label), ["a", "Apple: alex"])
        XCTAssertThrowsError(try Duplicates.merge(g))
        XCTAssertEqual(try Duplicates.merge(g, totp: g.totps[1].secret).login?.totp, g.totps[1].secret)
    }

    func testMergeUnionsEverythingAndKeepsTheKeepersIdentity() throws {
        var a = login("a", urls: ["https://apple.com"], name: "Apple")
        var ai = a.item
        ai.notes = "keep"
        ai.tags = ["x"]
        ai.passwordHistory = [PasswordChange(password: "old1", changedAt: 1)]
        a = Entry(id: "a", item: ai, vaultId: "v1", revision: 1, enc: a.enc, deletedAt: nil)
        var b = login("b", urls: ["https://apple.com", "https://www.apple.com"], created: 2, name: "iCloud")
        var bi = b.item
        bi.notes = "other"
        bi.favorite = true
        bi.tags = ["x", "y"]
        bi.passwordHistory = [PasswordChange(password: "old2", changedAt: 2), PasswordChange(password: "old1", changedAt: 1)]
        b = Entry(id: "b", item: bi, vaultId: "v1", revision: 1, enc: b.enc, deletedAt: nil)
        let g = find([a, b])[0]
        let m = try Duplicates.merge(g, name: "iCloud")
        XCTAssertEqual(m.name, "iCloud")
        XCTAssertEqual(try Duplicates.merge(g, name: "Not in the group").name, "Apple")
        XCTAssertEqual(m.login?.urls.map(\.url), ["https://apple.com", "https://www.apple.com"])
        XCTAssertEqual(m.notes, "keep\n\nother")
        XCTAssertTrue(m.favorite)
        XCTAssertEqual(m.tags, ["x", "y"])
        XCTAssertEqual(m.passwordHistory.map(\.password), ["old2", "old1"])
    }

    func testNotesAndNames() {
        XCTAssertEqual(Duplicates.mergeNotes(["a", "", "a"]), "a")
        XCTAssertEqual(Duplicates.mergeNotes(["a\n\nb", "b"]), "a\n\nb")
        XCTAssertEqual(Duplicates.joinNames(["A", "B", "C"]), "A, B and C")
        XCTAssertEqual(Duplicates.joinNames(["A"]), "A")
        XCTAssertEqual(find([login("b"), login("a")])[0].id, "a,b")
    }
}
