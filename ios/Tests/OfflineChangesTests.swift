import Foundation
import PassAuthCore
@testable import PassAuthKit
import XCTest

/// The offline change list's rules (docs/ARCHITECTURE.md "Offline changes"): the stored shape,
/// one change per item, when a save waits, what is sent, conflicts, holds and what is shown.
final class OfflineChangesTests: XCTestCase {
    private func item(_ name: String, password: String = "pw") -> JSON {
        var i = Item.empty(.login, now: 1_700_000_000)
        i.name = name
        i.login?.password = password
        return try! JSON.parse(ItemCodec.encode(i))
    }

    private func change(_ kind: OfflineKind, item id: String = "item-1", base: Int64? = 3, name: String = "A",
                        sent: OfflineSent? = nil, at: Int64 = 1) -> OfflineChange {
        OfflineChange(id: "c-\(kind.rawValue)-\(at)", kind: kind, vaultId: "v1", itemId: id, baseRevision: kind == .create ? nil : base,
                      item: kind == .trash ? nil : item(name), sent: sent, createdAt: at)
    }

    // MARK: The stored shape

    func testListShapeHasEveryFieldWithNulls() throws {
        let list = OfflineChangeList(changes: [change(.trash)])
        let j = try JSON.parse(list.encoded())
        XCTAssertEqual(j["version"], .int(1))
        guard case .array(let changes)? = j["changes"], case .object(let c)? = changes.first else { return XCTFail("changes") }
        XCTAssertEqual(Set(c.keys), ["id", "kind", "vault_id", "item_id", "base_revision", "item", "sent", "created_at", "state", "reason"])
        XCTAssertEqual(c["kind"], .string("trash"))
        XCTAssertEqual(c["item"], .null)
        XCTAssertEqual(c["sent"], .null)
        XCTAssertEqual(c["reason"], .null)
        XCTAssertEqual(c["state"], .string("waiting"))
        XCTAssertEqual(c["base_revision"], .int(3))
    }

    func testListRoundTripsWithSentAndCreateWithoutBase() throws {
        var c = change(.create, sent: OfflineSent(key: "k", data: "d", keyEpoch: nil))
        c.state = .held
        c.reason = "Nope"
        let back = try OfflineChangeList.decode(OfflineChangeList(changes: [c]).encoded())
        XCTAssertEqual(back.changes, [c])
        XCTAssertNil(back.changes[0].baseRevision)
        let sent = try JSON.parse(OfflineChangeList(changes: [c]).encoded())["changes"]
        guard case .array(let a)? = sent else { return XCTFail() }
        XCTAssertEqual(a[0]["sent"]?["key_epoch"], .null)
        XCTAssertEqual(a[0]["base_revision"], .null)
    }

    func testOtherListVersionIsRefused() {
        XCTAssertThrowsError(try OfflineChangeList.decode(#"{"version":2,"changes":[]}"#))
    }

    // MARK: When a save waits

    func testNoAnswerWaits() {
        XCTAssertTrue(OfflineQueue.waits(UserError(cantReachServerMessage)))
        XCTAssertTrue(OfflineQueue.waits(URLError(.timedOut)))
        for s in [502, 503, 504] { XCTAssertTrue(OfflineQueue.waits(ApiError(status: s, code: "error", message: "")), "\(s)") }
    }

    func testAnswersDontWait() {
        for s in [400, 401, 403, 404, 409, 413, 429, 500, 507] {
            XCTAssertFalse(OfflineQueue.waits(ApiError(status: s, code: "error", message: "")), "\(s)")
        }
        XCTAssertFalse(OfflineQueue.waits(UserError("Something else")))
    }

    // MARK: One change per item

    func testNewChangeIsAdded() throws {
        let out = try OfflineQueue.merge([change(.edit, item: "x")], change(.create, item: "y"))
        XCTAssertEqual(out.map(\.itemId), ["x", "y"])
    }

    func testCreateThenEditIsCreateWithTheNewItem() throws {
        let out = try OfflineQueue.merge([change(.create, name: "Old")], change(.edit, name: "New", at: 2))
        XCTAssertEqual(out.count, 1)
        XCTAssertEqual(out[0].kind, .create)
        XCTAssertNil(out[0].baseRevision)
        XCTAssertEqual(out[0].decodedItem?.name, "New")
        XCTAssertEqual(out[0].createdAt, 1, "keeps its place (oldest first)")
    }

    func testEditThenEditKeepsTheFirstBase() throws {
        let out = try OfflineQueue.merge([change(.edit, base: 3, name: "One")], change(.edit, base: 9, name: "Two", at: 2))
        XCTAssertEqual(out.count, 1)
        XCTAssertEqual(out[0].kind, .edit)
        XCTAssertEqual(out[0].baseRevision, 3)
        XCTAssertEqual(out[0].decodedItem?.name, "Two")
    }

    func testEditThenTrashIsTrashWithTheFirstBase() throws {
        let out = try OfflineQueue.merge([change(.edit, base: 3)], change(.trash, base: 9, at: 2))
        XCTAssertEqual(out[0].kind, .trash)
        XCTAssertEqual(out[0].baseRevision, 3)
        XCTAssertEqual(out[0].decodedItem?.name, "A", "what was saved before goes to the trash with it")
    }

    /// It can be restored from the trash, here and after it was sent.
    func testCreateThenTrashIsATrashOfTheNewItem() throws {
        let c = try XCTUnwrap(try OfflineQueue.merge([change(.create)], change(.trash, at: 2)).first)
        XCTAssertEqual(c.kind, .trash)
        XCTAssertEqual(OfflineQueue.decide(c, row: nil, hold: nil), .post)
        XCTAssertEqual(OfflineQueue.overlay(VaultData(), [c]).trash.map(\.item.name), ["A"])
        XCTAssertEqual(OfflineQueue.restored(c, shown: nil)?.kind, .create)
    }

    /// What was saved here before the trash goes first; when that can't be, it is asked about.
    func testTrashWithSomethingUnsent() throws {
        var c = change(.trash, base: 3, sent: OfflineSent(key: "k", data: "D", keyEpoch: nil))
        c.item = item("A")
        func row(_ revision: Int64, _ data: String = "X", trashed: Bool = false) -> OfflineServerRow { OfflineServerRow(revision: revision, data: data, trashed: trashed) }
        XCTAssertEqual(OfflineQueue.decide(c, row: row(3), hold: nil), .edit(revision: 3))
        XCTAssertEqual(OfflineQueue.decide(c, row: row(4, "D"), hold: nil), .edit(revision: 4))
        XCTAssertEqual(OfflineQueue.decide(c, row: row(4, "D"), hold: nil, holds: true), .trash(revision: 4))
        XCTAssertEqual(OfflineQueue.decide(c, row: row(4), hold: nil), .conflict(.trash))
        XCTAssertEqual(OfflineQueue.decide(c, row: row(4, trashed: true), hold: nil), .conflict(.trashed))
        XCTAssertEqual(OfflineQueue.decide(c, row: row(4, trashed: true), hold: nil, holds: true), .done)
        XCTAssertEqual(OfflineQueue.decide(c, row: nil, hold: nil), .conflict(.deleted))
        XCTAssertEqual(OfflineQueue.conflictKind(c, serverHasItem: true), .trash)
        XCTAssertEqual(OfflineQueue.conflictKind(c, serverHasItem: true, trashed: true), .trashed)
        XCTAssertEqual(OfflineQueue.conflictKind(c, serverHasItem: false), .deleted)
        XCTAssertEqual(OfflineQueue.restored(c, shown: nil)?.kind, .edit)
    }

    /// The trash may have arrived: restored elsewhere since, it asks; restored here, the next sync asks.
    func testATrashThatWentOut() throws {
        var c = change(.trash, base: 3, sent: OfflineSent(key: "k", data: "D", keyEpoch: nil))
        XCTAssertNil(OfflineQueue.restored(c, shown: c.decodedItem), "never sent: nothing is left to send")
        c.trashSent = true
        XCTAssertEqual(OfflineQueue.decide(c, row: OfflineServerRow(revision: 3, data: "D", trashed: false), hold: nil), .trash(revision: 3))
        XCTAssertEqual(OfflineQueue.decide(c, row: OfflineServerRow(revision: 6, data: "D", trashed: false), hold: nil), .conflict(.trash))
        let shown = try ItemCodec.decode(item("A").text)
        let back = try XCTUnwrap(OfflineQueue.restored(c, shown: shown))
        XCTAssertEqual(OfflineQueue.decide(back, row: OfflineServerRow(revision: 4, data: "D", trashed: true), hold: nil), .conflict(.trashed))
        XCTAssertEqual(OfflineQueue.decide(back, row: OfflineServerRow(revision: 3, data: "D", trashed: false), hold: nil, holds: true), .done)
        let list = try OfflineChangeList.decode(OfflineChangeList(changes: [back]).encoded())
        XCTAssertEqual(list.changes, [back])
    }

    /// The vault got a new key: another revision, other bytes, the same content. Not for a trash that may have arrived.
    func testANewVaultKeyIsNoOtherVersion() throws {
        let start = try ItemCodec.decode(item("A").text)
        func there(_ i: Item, vault: String = "v1") -> Entry {
            var n = i
            n.rev += 1
            n.format = 9
            return Entry(id: "item-1", item: n, vaultId: vault, revision: 7, enc: EncryptedItem(id: "item-1", vaultId: vault, key: "k2", data: "D2"), deletedAt: nil)
        }
        var c = change(.edit, name: "B")
        XCTAssertFalse(c.onlyRekeyed(there(start), epoch: 2), "a change from before this version")
        c.startsFrom(start, epoch: 1)
        XCTAssertTrue(c.onlyRekeyed(there(start), epoch: 2))
        XCTAssertFalse(c.onlyRekeyed(there(start), epoch: 1), "the same key: somebody wrote the item")
        XCTAssertFalse(c.onlyRekeyed(there(start), epoch: nil))
        XCTAssertFalse(c.onlyRekeyed(there(start, vault: "v2"), epoch: 2))
        var other = start
        other.notes = "theirs"
        XCTAssertFalse(c.onlyRekeyed(there(other), epoch: 2))
        XCTAssertEqual(try OfflineChangeList.decode(OfflineChangeList(changes: [c]).encoded()).changes, [c])

        let live = OfflineServerRow(revision: 7, data: "D2", trashed: false)
        XCTAssertEqual(OfflineQueue.decide(c, row: live, hold: nil, sentMatches: false, untouched: true), .edit(revision: 7))
        XCTAssertEqual(OfflineQueue.decide(c, row: live, hold: nil, sentMatches: false), .conflict(.changed))
        XCTAssertEqual(OfflineQueue.decide(c, row: OfflineServerRow(revision: 7, data: "D2", trashed: true), hold: nil, untouched: true), .conflict(.trashed))
        var t = change(.trash)
        XCTAssertEqual(OfflineQueue.decide(t, row: live, hold: nil, untouched: true), .trash(revision: 7))
        t.trashSent = true
        XCTAssertEqual(OfflineQueue.decide(t, row: live, hold: nil, untouched: true), .conflict(.trash))
    }

    /// Lists are compared entry by entry: what an earlier try added, removed or changed in one.
    func testALaterChangeTakesNothingOutOfAList() throws {
        func item(urls: [String] = [], fields: [(String, String)] = [], keys: [String] = []) -> Item {
            var i = Item.empty(.login, now: 1)
            i.login?.urls = urls.map { LoginUrl(url: $0, match: .default) }
            i.fields = fields.map { Field(name: $0.0, value: $0.1) }
            i.login?.passkeys = keys.map { var p = Passkey(); p.credentialId = $0; return p }
            return i
        }
        func undoes(_ s: Item, _ t: Item, _ n: Item) -> Bool { OfflineQueue.undoes(start: s, tried: t, next: n) }
        XCTAssertTrue(undoes(item(), item(keys: ["a"]), item(keys: ["b"])), "a second passkey")
        XCTAssertFalse(undoes(item(), item(keys: ["a"]), item(keys: ["a", "b"])), "it knows the first")
        XCTAssertTrue(undoes(item(urls: ["x"]), item(urls: ["x", "y"]), item(urls: ["x", "z"])))
        XCTAssertTrue(undoes(item(urls: ["x", "y"]), item(urls: ["x"]), item(urls: ["x", "y", "z"])), "a removed one comes back")
        XCTAssertTrue(undoes(item(fields: [("f", "1")]), item(fields: [("f", "2")]), item(fields: [("f", "1"), ("g", "1")])), "an old value comes back")
        XCTAssertFalse(undoes(item(fields: [("f", "1")]), item(fields: [("f", "2")]), item(fields: [("f", "3")])), "typed again")
        XCTAssertTrue(undoes(item(), item(fields: [("", "1")]), item(fields: [("", "2")])), "two fields without a name")
        XCTAssertTrue(undoes(item(fields: [("f", "1")]), item(fields: [("f", "1"), ("f", "2")]), item(fields: [("f", "1"), ("g", "1")])), "the same name twice")
        XCTAssertFalse(undoes(item(), item(urls: ["x"]), item(urls: ["x"], keys: ["b"])))
        XCTAssertTrue(OfflineQueue.compare(mine: item(keys: ["a"]), theirs: item(keys: ["b"])).contains { $0.label == "Passkeys" && $0.differs })
        XCTAssertFalse(OfflineQueue.compare(mine: item(keys: ["a"]), theirs: item(keys: ["a"])).contains(where: \.differs))
    }

    func testTheQuestionNamesAFileOnlyThisVersionHas() throws {
        let theirs = try ItemCodec.decode(item("A").text)
        let mine = AttachmentList.add(theirs, [Attachment(id: "11111111-1111-4111-8111-111111111111", name: "scan.pdf", size: 1, key: "k")])
        XCTAssertEqual(OfflineQueue.compare(mine: mine, theirs: theirs).last?.mine, "scan.pdf")
        XCTAssertFalse(OfflineQueue.compare(mine: theirs, theirs: mine).contains { $0.label == "Attached files" })
    }

    func testSentCreateThenTrashBecomesTrashWithoutBase() throws {
        let sent = OfflineSent(key: "k", data: "d", keyEpoch: 1)
        let out = try OfflineQueue.merge([change(.create, sent: sent)], change(.trash, at: 2))
        XCTAssertEqual(out.count, 1)
        XCTAssertEqual(out[0].kind, .trash)
        XCTAssertNil(out[0].baseRevision)
        XCTAssertEqual(out[0].sent, sent)
    }

    /// A create that was told to have failed before it waited may be there as well.
    func testCreateWithAnEarlierTryThenTrashBecomesTrash() throws {
        var c = change(.create)
        c.tried = [OfflineQueue.mark("d")]
        let out = try OfflineQueue.merge([c], change(.trash, at: 2))
        XCTAssertEqual(out.map(\.kind), [.trash])
        XCTAssertNil(out[0].baseRevision)
        XCTAssertTrue(out[0].sentHere("d"))
    }

    func testTrashedItemCantBeEditedOffline() {
        XCTAssertThrowsError(try OfflineQueue.merge([change(.trash)], change(.edit, at: 2))) {
            XCTAssertEqual($0 as? OfflineQueue.MergeError, .trashed)
        }
        XCTAssertEqual(try OfflineQueue.merge([change(.trash)], change(.trash, at: 2)), [change(.trash)])
    }

    func testMergedChangeWaitsAgain() throws {
        var held = change(.edit)
        held.state = .conflict
        held.reason = OfflineText.changedText
        let out = try OfflineQueue.merge([held], change(.edit, name: "B", at: 2))
        XCTAssertEqual(out[0].state, .waiting)
        XCTAssertNil(out[0].reason)
    }

    func testAtMost500Changes() throws {
        let full = (0..<500).map { change(.edit, item: "i\($0)", at: Int64($0)) }
        XCTAssertThrowsError(try OfflineQueue.merge(full, change(.create, item: "new"))) {
            XCTAssertEqual($0 as? OfflineQueue.MergeError, .tooMany)
        }
        XCTAssertEqual(OfflineQueue.MergeError.tooMany.text, "Too many changes are waiting. Connect to the internet before making more.")
        // A change to an item that already has one still merges.
        XCTAssertEqual(try OfflineQueue.merge(full, change(.edit, item: "i7", name: "Z", at: 900)).count, 500)
    }

    // MARK: Sending: create

    func testCreateWithoutServerRowIsPosted() {
        XCTAssertEqual(OfflineQueue.decide(change(.create), row: nil, hold: nil), .post)
    }

    func testCreateWhoseSentDataIsStoredIsDone() {
        let c = change(.create, sent: OfflineSent(key: "k", data: "D", keyEpoch: nil))
        XCTAssertEqual(OfflineQueue.decide(c, row: OfflineServerRow(revision: 1, data: "D", trashed: false), hold: nil), .done)
        // Edited again after that attempt: the landed row is edited with the newer content.
        XCTAssertEqual(OfflineQueue.decide(c, row: OfflineServerRow(revision: 1, data: "D", trashed: false), hold: nil, sentMatches: false), .edit(revision: 1))
    }

    /// It went out before: the item with its id is the one that arrived, changed on another device since.
    func testCreateThatArrivedAndWasChangedElsewhereAsks() {
        var tried = change(.create)
        tried.addTried([OfflineQueue.mark("D")])
        for c in [change(.create, sent: OfflineSent(key: "k", data: "D", keyEpoch: nil)), tried] {
            XCTAssertEqual(OfflineQueue.decide(c, row: OfflineServerRow(revision: 2, data: "X", trashed: false), hold: nil), .conflict(.changed))
            XCTAssertEqual(OfflineQueue.decide(c, row: OfflineServerRow(revision: 2, data: "X", trashed: true), hold: nil), .conflict(.trashed))
        }
    }

    func testCreateWhoseIdHoldsAnotherItemGetsANewId() {
        XCTAssertEqual(OfflineQueue.decide(change(.create), row: OfflineServerRow(revision: 1, data: "X", trashed: false), hold: nil), .newId)
    }

    /// The one that lands may be an earlier try whose answer got lost, not the last one sent.
    func testAnEarlierTryThatIsStoredIsTheChangesOwn() throws {
        let earlier = OfflineServerRow(revision: 4, data: "try-1", trashed: false)
        for kind in [OfflineKind.create, .edit] {
            var c = change(kind, base: kind == .edit ? 3 : nil)
            c.sending(OfflineSent(key: "k", data: "try-1", keyEpoch: nil))
            c.sending(OfflineSent(key: "k", data: "B", keyEpoch: nil))
            XCTAssertEqual(c.sent?.data, "B")
            // Kept with the list, under names that say nothing.
            let stored = OfflineChangeList(changes: [c]).encoded()
            XCTAssertFalse(stored.contains("try-1"))
            c = try OfflineChangeList.decode(stored).changes[0]
            XCTAssertEqual(OfflineQueue.decide(c, row: earlier, hold: nil), .done)
            XCTAssertEqual(OfflineQueue.decide(c, row: earlier, hold: nil, sentMatches: false), .edit(revision: 4))
            XCTAssertEqual(OfflineQueue.decide(c, row: OfflineServerRow(revision: 4, data: "C", trashed: false), hold: nil, sentMatches: false),
                           .conflict(.changed))
        }
        XCTAssertFalse(OfflineChangeList(changes: [change(.edit)]).encoded().contains("tried"))
        // An older version's list has none.
        XCTAssertNil(try OfflineChangeList.decode(OfflineChangeList(changes: [change(.edit)]).encoded()).changes[0].tried)
    }

    /// A save tried with the server before it joins a change that already waits (another process put
    /// it there): its try may be the one that is stored.
    func testAMergedSaveBringsItsTries() throws {
        let out = try OfflineQueue.merge([change(.edit, base: 3)], change(.edit, base: 3, name: "B", sent: OfflineSent(key: "k", data: "B", keyEpoch: nil), at: 2))
        XCTAssertEqual(OfflineQueue.decide(out[0], row: OfflineServerRow(revision: 4, data: "B", trashed: false), hold: nil), .done)
    }

    /// The server's item already says the same: nothing to ask, whoever wrote it.
    func testTheSameContentIsNoConflict() {
        let row = OfflineServerRow(revision: 9, data: "X", trashed: false)
        for kind in [OfflineKind.create, .edit] {
            XCTAssertEqual(OfflineQueue.decide(change(kind, base: 3), row: row, hold: nil, holds: true), .done)
        }
        XCTAssertEqual(OfflineQueue.decide(change(.trash, base: 3), row: row, hold: nil, holds: true), .conflict(.trash))
        XCTAssertEqual(OfflineQueue.decide(change(.edit, base: 3), row: OfflineServerRow(revision: 9, data: "X", trashed: true), hold: nil, holds: true), .conflict(.trashed))
    }

    // MARK: Sending: edit

    func testEditAtTheBaseRevisionIsSent() {
        XCTAssertEqual(OfflineQueue.decide(change(.edit, base: 3), row: OfflineServerRow(revision: 3, data: "X", trashed: false), hold: nil), .edit(revision: 3))
    }

    func testEditOfADeletedItemIsAConflict() {
        XCTAssertEqual(OfflineQueue.decide(change(.edit), row: nil, hold: nil), .conflict(.deleted))
    }

    func testEditWhoseSentDataIsStoredIsDone() {
        let c = change(.edit, base: 3, sent: OfflineSent(key: "k", data: "D", keyEpoch: 1))
        XCTAssertEqual(OfflineQueue.decide(c, row: OfflineServerRow(revision: 4, data: "D", trashed: false), hold: nil), .done)
    }

    func testEditOfAChangedItemIsAConflict() {
        XCTAssertEqual(OfflineQueue.decide(change(.edit, base: 3), row: OfflineServerRow(revision: 4, data: "X", trashed: false), hold: nil),
                       .conflict(.changed))
    }

    /// Never into the trash, also after an attempt that landed before the item was trashed.
    func testEditOfATrashedItemIsAConflict() {
        let row = OfflineServerRow(revision: 4, data: "D", trashed: true)
        XCTAssertEqual(OfflineQueue.decide(change(.edit, base: 3), row: row, hold: nil), .conflict(.trashed))
        XCTAssertEqual(OfflineQueue.decide(change(.edit, base: 4), row: row, hold: nil), .conflict(.trashed))
        let sent = OfflineSent(key: "k", data: "D", keyEpoch: 1)
        for kind in [OfflineKind.edit, .create] {
            XCTAssertEqual(OfflineQueue.decide(change(kind, sent: sent), row: row, hold: nil), .done, "it had landed as it is")
            XCTAssertEqual(OfflineQueue.decide(change(kind, sent: sent), row: row, hold: nil, sentMatches: false), .conflict(.trashed))
        }
        XCTAssertEqual(OfflineQueue.conflictReason(.trashed), OfflineText.trashedText)
    }

    // MARK: Sending: trash

    func testTrashOfAGoneOrTrashedItemIsDone() {
        XCTAssertEqual(OfflineQueue.decide(change(.trash), row: nil, hold: nil), .done)
        XCTAssertEqual(OfflineQueue.decide(change(.trash, base: 3), row: OfflineServerRow(revision: 8, data: nil, trashed: true), hold: nil), .done)
    }

    func testTrashAtTheBaseRevisionIsSent() {
        XCTAssertEqual(OfflineQueue.decide(change(.trash, base: 3), row: OfflineServerRow(revision: 3, data: "X", trashed: false), hold: nil),
                       .trash(revision: 3))
    }

    func testTrashOfASentCreateIsSentWhenTheDataIsItsOwn() {
        var c = change(.trash, sent: OfflineSent(key: "k", data: "D", keyEpoch: nil))
        c.baseRevision = nil
        XCTAssertEqual(OfflineQueue.decide(c, row: OfflineServerRow(revision: 2, data: "D", trashed: false), hold: nil), .trash(revision: 2))
        XCTAssertEqual(OfflineQueue.decide(c, row: OfflineServerRow(revision: 2, data: "X", trashed: false), hold: nil), .conflict(.trash))
    }

    func testTrashOfAChangedItemIsAConflict() {
        XCTAssertEqual(OfflineQueue.decide(change(.trash, base: 3), row: OfflineServerRow(revision: 5, data: "X", trashed: false), hold: nil),
                       .conflict(.trash))
    }

    // MARK: Holds

    func testHeldVaultsAreNeverSentInto() {
        let row = OfflineServerRow(revision: 3, data: "X", trashed: false)
        for k in [OfflineKind.create, .edit, .trash] {
            XCTAssertEqual(OfflineQueue.decide(change(k), row: k == .create ? nil : row, hold: "why"), .hold("why"))
        }
    }

    func testHoldReasons() {
        var ok = VaultInfo(id: "v1", name: "Mine", role: .owner, manifest: .ok)
        XCTAssertNil(OfflineQueue.holdReason(vaultId: "v1", vaults: [ok], refused: []))
        XCTAssertEqual(OfflineQueue.holdReason(vaultId: "gone", vaults: [ok], refused: []), OfflineText.goneVault)
        XCTAssertEqual(OfflineQueue.holdReason(vaultId: "r", vaults: [ok], refused: [RefusedVault(id: "r", name: nil, reason: .unverified)]),
                       OfflineText.refusedVault)
        XCTAssertEqual(OfflineQueue.holdReason(vaultId: "v1", vaults: [VaultInfo(id: "v1", name: "S", role: .read)], refused: []), OfflineText.readOnly)
        ok.manifest = .mismatch
        XCTAssertEqual(OfflineQueue.holdReason(vaultId: "v1", vaults: [ok], refused: []), ManifestText.held)
        ok.manifest = .rollback
        XCTAssertEqual(OfflineQueue.holdReason(vaultId: "v1", vaults: [ok], refused: []), ManifestText.held)
        ok.manifest = .unchecked
        XCTAssertEqual(OfflineQueue.holdReason(vaultId: "v1", vaults: [ok], refused: []), ManifestText.unchecked)
        ok.manifest = .none
        XCTAssertNil(OfflineQueue.holdReason(vaultId: "v1", vaults: [ok], refused: []))
    }

    // MARK: Errors while sending

    func testErrorsWhileSending() {
        XCTAssertEqual(OfflineQueue.afterError(UserError(cantReachServerMessage), tries: 1), .stop)
        XCTAssertEqual(OfflineQueue.afterError(ApiError(status: 503, code: "error", message: ""), tries: 1), .stop)
        let rev = ApiError(status: 409, code: "revision_conflict", message: "")
        XCTAssertEqual(OfflineQueue.afterError(rev, tries: 1), .redecide)
        XCTAssertEqual(OfflineQueue.afterError(rev, tries: 3), .conflict, "at most 3 times, then a conflict")
        let manifest = ApiError(status: 409, code: "manifest_conflict", message: "")
        XCTAssertEqual(OfflineQueue.afterError(manifest, tries: 2), .retry)
        XCTAssertEqual(OfflineQueue.afterError(manifest, tries: 3), .hold(ManifestText.busy), "at most 3 times, then held")
        let key = ApiError(status: 409, code: "vault_key_changed", message: "")
        XCTAssertEqual(OfflineQueue.afterError(key, tries: 1), .retry)
        XCTAssertEqual(OfflineQueue.afterError(key, tries: 3), .hold(ManifestText.busy))
        XCTAssertEqual(OfflineQueue.afterError(ApiError(status: 409, code: "item_exists", message: ""), tries: 1), .redecide)
        let quota = ApiError(status: 403, code: "quota_exceeded", message: "")
        XCTAssertEqual(OfflineQueue.afterError(quota, tries: 1), .hold(quotaExceededMessage), "any other error: held with the app's wording")
        XCTAssertEqual(OfflineQueue.afterError(ApiError(status: 507, code: "insufficient_storage", message: ""), tries: 1), .hold(outOfStorageMessage))
    }

    // MARK: Conflicts

    func testConflictKindsAndChoices() {
        XCTAssertEqual(OfflineQueue.conflictKind(change(.edit), serverHasItem: true), .changed)
        XCTAssertEqual(OfflineQueue.conflictKind(change(.edit), serverHasItem: false), .deleted)
        XCTAssertEqual(OfflineQueue.conflictKind(change(.trash), serverHasItem: true), .trash)
        XCTAssertEqual(OfflineQueue.conflictKind(change(.edit), serverHasItem: true, trashed: true), .trashed)
        XCTAssertEqual(OfflineQueue.choices(.trashed), [.saveAsNew, .discardMine])
        XCTAssertEqual(OfflineQueue.choices(.changed), [.keepMine, .keepOther, .keepBoth])
        XCTAssertEqual(OfflineQueue.choices(.deleted), [.saveAsNew, .discardMine])
        XCTAssertEqual(OfflineQueue.choices(.trash), [.trashAnyway, .keepOther])
        XCTAssertEqual(OfflineChoice.allCases.map(\.title),
                       ["Keep mine", "Keep the other", "Keep both", "Save mine as a new item", "Discard mine", "Move to trash anyway"])
    }

    func testKeepBothNamesTheCopy() {
        var i = Item(name: "Bank")
        i.rev = 7
        let copy = OfflineQueue.copyItem(i)
        XCTAssertEqual(copy.name, "Bank (offline copy)")
        XCTAssertEqual(copy.rev, 0)
    }

    func testSameContentIgnoresTheCounter() {
        var a = Item(name: "A")
        var b = a
        b.rev = 4
        XCTAssertTrue(OfflineQueue.sameContent(a, b))
        a.notes = "x"
        XCTAssertFalse(OfflineQueue.sameContent(a, b))
    }

    func testCompareMarksDifferingFieldsAndHidesSecrets() {
        var mine = Item.empty(.login, now: 1)
        mine.name = "Shop"
        mine.login?.username = "alice"
        mine.login?.password = "one"
        var theirs = mine
        theirs.login?.password = "two"
        theirs.notes = "added elsewhere"
        let rows = OfflineQueue.compare(mine: mine, theirs: theirs)
        let byLabel = Dictionary(uniqueKeysWithValues: rows.map { ($0.label, $0) })
        XCTAssertEqual(byLabel["Password"]?.differs, true)
        XCTAssertEqual(byLabel["Password"]?.secret, true)
        XCTAssertEqual(byLabel["Username"]?.differs, false)
        XCTAssertEqual(byLabel["Notes"]?.mine, "")
        XCTAssertEqual(byLabel["Notes"]?.differs, true)
        XCTAssertNil(byLabel["Card number"], "fields empty on both sides are left out")
    }

    // MARK: Showing it

    private func entry(_ id: String, _ name: String, revision: Int64 = 3, trashed: Bool = false) -> Entry {
        Entry(id: id, item: Item(name: name), vaultId: "v1", revision: revision,
              enc: EncryptedItem(id: id, vaultId: "v1", key: "k", data: "d"), deletedAt: trashed ? 100 : nil)
    }

    func testOverlayShowsCreatesEditsAndTrash() {
        var v = VaultData()
        v.entries = [entry("a", "Alpha"), entry("b", "Beta")]
        var waiting = change(.create, item: "n", name: "New")
        waiting.state = .waiting
        var edited = change(.edit, item: "a", name: "Alpha 2")
        edited.state = .conflict
        edited.reason = OfflineText.changedText
        var held = change(.trash, item: "b", at: 5_000)
        held.state = .held
        held.reason = "No"
        let shown = OfflineQueue.overlay(v, [waiting, edited, held])
        XCTAssertEqual(shown.entries.map(\.item.name), ["Alpha 2", "New"])
        XCTAssertEqual(shown.trash.map(\.id), ["b"])
        XCTAssertEqual(shown.trash.first?.deletedAt, 5)
        XCTAssertEqual(shown.get("n")?.pending?.label, "Waiting to sync")
        XCTAssertEqual(shown.get("a")?.pending?.label, "Changed on another device")
        XCTAssertEqual(shown.get("b")?.pending?.label, "Not sent: No")
        XCTAssertEqual(shown.get("a")?.revision, 3, "an edit keeps the server's row and revision")
        XCTAssertNil(OfflineQueue.overlay(v, []).get("a")?.pending)
        XCTAssertEqual(v.entries.map(\.item.name), ["Alpha", "Beta"], "the copy itself is unchanged")
    }

    func testOverlayShowsAnEditOfAnItemGoneFromTheCopy() {
        let shown = OfflineQueue.overlay(VaultData(), [change(.edit, item: "gone", name: "Mine")])
        XCTAssertEqual(shown.get("gone")?.item.name, "Mine")
        XCTAssertNil(OfflineQueue.overlay(VaultData(), [change(.trash, item: "gone")]).get("gone"))
    }

    func testStatusAndWarnings() {
        XCTAssertNil(OfflineText.status([]))
        XCTAssertEqual(OfflineText.status([change(.edit)]), "1 change waiting to sync")
        XCTAssertEqual(OfflineText.status([change(.edit), change(.create, item: "y")]), "2 changes waiting to sync")
        var c = change(.edit)
        c.state = .conflict
        XCTAssertEqual(OfflineText.status([c, change(.create, item: "y")]), "1 change needs your decision")
        XCTAssertNil(OfflineText.lost(0))
        XCTAssertEqual(OfflineText.lost(3), "3 changes haven't been sent and will be lost.")
        XCTAssertEqual(OfflineText.lost(1), "1 change hasn't been sent and will be lost.")
    }

    func testSendOrderIsOldestFirst() {
        let list = [change(.edit, item: "b", at: 5), change(.edit, item: "a", at: 2), change(.edit, item: "c", at: 5)]
        XCTAssertEqual(OfflineQueue.sendOrder(list).map(\.itemId), ["a", "b", "c"])
    }

    func testOnlyIOSKeepsAList() {
        #if os(iOS)
        XCTAssertTrue(OfflineQueue.enabled)
        #else
        XCTAssertFalse(OfflineQueue.enabled)
        #endif
    }
}
