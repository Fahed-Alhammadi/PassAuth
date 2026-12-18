@testable import PassAuthKit
import XCTest

/// Item history: reading the server's answers and what a restore saves (web `history.test.ts`).
final class ItemHistoryTests: XCTestCase {
    func testReadsVersionsNewestFirstWithoutRepeatsOrMalformedOnes() {
        let list = ItemHistory.readVersions([
            "versions": [
                ["seq": 3, "saved_at": 30, "saved_by": ["id": "u1", "email": "a@example.com", "name": "Alex"]],
                ["seq": 5, "saved_at": 50],
                ["seq": 3, "saved_at": 99],
                ["seq": -1, "saved_at": 10],
                ["saved_at": 10],
            ],
        ])
        XCTAssertEqual(list.map(\.seq), [5, 3])
        XCTAssertEqual(list[1].savedAt, 30)
        XCTAssertEqual(list[1].savedBy?.name, "Alex")
        XCTAssertEqual(ItemHistory.readVersions("nope"), [])
    }

    func testReadsOneStoredVersionOnlyWhenComplete() {
        let ok = ItemHistory.readVersion(["seq": 2, "saved_at": 5, "vault_id": "v", "item_key": "k", "data": "d"])
        XCTAssertEqual(ok?.vaultId, "v")
        XCTAssertEqual(ok?.version.seq, 2)
        XCTAssertNil(ItemHistory.readVersion(["seq": 2, "saved_at": 5, "vault_id": "v", "item_key": "", "data": "d"]))
    }

    func testNamesWhoSavedIt() {
        let v = ItemVersion(seq: 1, savedAt: 0, savedBy: VersionAuthor(id: "me", email: "me@example.com", name: nil))
        XCTAssertEqual(ItemHistory.label(v, me: "me", when: { _ in "today" }), "Saved today by you")
        XCTAssertEqual(ItemHistory.authorName(VersionAuthor(id: "x", email: nil, name: " "), me: "me"), "a deleted account")
        XCTAssertEqual(ItemHistory.authorName(VersionAuthor(id: "x", email: "x@example.com", name: "Bo"), me: "me"), "Bo")
        XCTAssertEqual(ItemHistory.label(ItemVersion(seq: 1, savedAt: 0, savedBy: nil), me: "me", when: { _ in "today" }), "Saved today")
    }

    func testRestoreKeepsCreationTimeEveryPasswordAndEveryFile() {
        var current = Item()
        current.name = "Now"
        current.createdAt = 100
        current.passwordHistory = [PasswordChange(password: "b", changedAt: 20), PasswordChange(password: "a", changedAt: 10)]
        current.attachments = [["id": "F1", "name": "one"]]
        var version = Item()
        version.name = "Then"
        version.createdAt = 90
        version.passwordHistory = [PasswordChange(password: "a", changedAt: 5), PasswordChange(password: "c", changedAt: 15)]
        version.attachments = [["id": "f1", "name": "one again"], ["id": "f2", "name": "two"]]
        let r = ItemHistory.restoredItem(version, over: current, now: 1_000)
        XCTAssertEqual(r.name, "Then")
        XCTAssertEqual(r.createdAt, 100)
        XCTAssertEqual(r.passwordHistory.map(\.password), ["b", "c", "a"])
        XCTAssertEqual(r.attachments?.compactMap { $0["name"]?.string }, ["one", "two"])
    }

    func testPasskeysTheVersionDoesntHave() {
        var p1 = Passkey()
        p1.credentialId = "c1"
        var p2 = Passkey()
        p2.credentialId = "c2"
        var current = Item()
        current.login = Login()
        current.login?.passkeys = [p1, p2]
        var version = Item()
        version.login = Login()
        version.login?.passkeys = [p1]
        XCTAssertEqual(ItemHistory.passkeysMissing(from: version, current: current).map(\.credentialId), ["c2"])
    }

    /// A→B→A: restoring the version with password "a" over the item with "b" keeps "b" in the
    /// history (the merged history may not have it: the version's history doesn't, and the
    /// update adds the replaced password only when the history is unchanged).
    func testRestoreKeepsThePasswordItReplaces() {
        var current = Item()
        current.login = Login()
        current.login?.password = "b"
        current.passwordHistory = [PasswordChange(password: "a", changedAt: 10)]
        var version = Item()
        version.login = Login()
        version.login?.password = "a"
        version.passwordHistory = [PasswordChange(password: "b", changedAt: 5), PasswordChange(password: "z", changedAt: 3)]
        let r = ItemHistory.restoredItem(version, over: current, now: 1_000)
        XCTAssertEqual(r.login?.password, "a")
        XCTAssertEqual(r.passwordHistory.first, PasswordChange(password: "b", changedAt: 1_000), "the replaced password, newest")
        XCTAssertEqual(r.passwordHistory.map(\.password), ["b", "a", "z"], "each password once")

        // Same password in both: nothing is added.
        current.login?.password = "a"
        let same = ItemHistory.restoredItem(version, over: current, now: 1_000)
        XCTAssertEqual(same.passwordHistory.map(\.password), ["a", "b", "z"])
        XCTAssertFalse(same.passwordHistory.contains { $0.changedAt == 1_000 })

        // No password now: nothing is added.
        current.login?.password = ""
        XCTAssertFalse(ItemHistory.restoredItem(version, over: current, now: 1_000).passwordHistory.contains { $0.changedAt == 1_000 })
    }
}
