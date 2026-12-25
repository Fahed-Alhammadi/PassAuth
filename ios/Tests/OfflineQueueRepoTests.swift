import Foundation
import PassAuthCore
@testable import PassAuthKit
import XCTest

/// The offline change list in the repository against a scripted server: saves that wait, the
/// sealed list, the sender after a sync, conflicts and the decision, discard, lock and log out.
@MainActor
final class OfflineQueueRepoTests: XCTestCase {
    private var dir: URL!
    private let password = "correct horse battery staple"

    override func setUp() async throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("pa-offline-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        ScriptedServer.reset()
    }

    override func tearDown() async throws {
        SecureStore.wipeAll(directory: dir)
        try? FileManager.default.removeItem(at: dir)
        ScriptedServer.reset()
    }

    private struct Fixture {
        let created: NewAccount
        let vaultId: String
        let key: VaultKey
        let wrapped: String
        let itemId: String
        let item: Item
    }

    private func fixture() throws -> Fixture {
        let created = try createAccount(accountId: try newId(), password: password, withSecretKey: false)
        let a = try newId()
        let k = try created.account.newVaultKey(vaultId: a)
        var item = Item.empty(.login, now: 1_700_000_000)
        item.name = "Shop"
        item.login?.username = "alice"
        item.login?.password = "pw-1"
        return Fixture(created: created, vaultId: a, key: k.key, wrapped: k.wrapped, itemId: try newId(), item: item)
    }

    private func syncBody(_ f: Fixture, item: Item? = nil, revision: Int64 = 3, trashed: Bool = false, extra: [[String: Any]] = []) throws -> Data {
        let enc = try f.key.encryptItem(itemJson: ItemCodec.encode(item ?? f.item), id: f.itemId, vaultId: f.vaultId)
        let vault: [String: Any] = ["id": f.vaultId, "wrapped_key": f.wrapped, "key_kind": "account", "key_epoch": 1,
                                    "meta": try f.key.encryptMeta(vaultId: f.vaultId, metaJson: #"{"name":"Personal"}"#), "role": "owner"]
        return try JSONSerialization.data(withJSONObject: [
            "vaults": [vault],
            "items": [["id": f.itemId, "vault_id": f.vaultId, "item_key": enc.key, "data": enc.data, "revision": revision,
                       "deleted_at": trashed ? 1_700_000_100 : NSNull()] as [String: Any]] + extra,
            "revision": 5 + revision,
        ] as [String: Any])
    }

    private func repo(_ f: Fixture, app: Bool = true) async throws -> VaultRepository {
        let store = SecureStore(directory: dir, role: .app)
        store.load()
        store.update { s in
            var acc = AccountData(server: "https://fake.passauth.test", email: "a@example.com")
            acc.bundle = f.created.bundleJson
            s.file.accounts["acc"] = acc
            s.file.activeId = "acc"
            s.secrets.tokens["acc"] = Tokens(access: "A", refresh: "R")
        }
        let repo = VaultRepository(store: store, api: ApiClient(store: store) { $0.protocolClasses = [ScriptedServer.self] }).allowingOlderServers()
        try await repo.unlock(password: password, secretKey: nil)
        repo.isApp = app
        return repo
    }

    private func writes(_ method: String? = nil) -> [ScriptedServer.Request] {
        ScriptedServer.recorded().filter { $0.path.hasPrefix("/api/items") && (method == nil || $0.method == method) }
    }

    private func until(_ what: String, _ check: @MainActor () -> Bool) async throws {
        for _ in 0..<250 {
            if check() { return }
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTFail("timed out waiting for: \(what)")
    }

    private func decrypt(_ f: Fixture, _ r: ScriptedServer.Request) throws -> Item {
        let enc = EncryptedItem(id: r.body["id"] as! String, vaultId: f.vaultId, key: r.body["key"] as! String, data: r.body["data"] as! String)
        return try ItemCodec.decode(try f.key.decryptItem(encrypted: enc))
    }

    /// The access token ran out while the server is busy with a large change (503 `busy` to the renewal), or the save
    /// itself gets that answer: still signed in, the save waits and is sent after the next sync.
    func testASaveWhoseRenewalMeetsABusyServerWaitsAndKeepsTheSession() async throws { try await saveOnABusyServer(renewal: true) }

    func testASaveABusyServerRefusesWaits() async throws { try await saveOnABusyServer(renewal: false) }

    private func saveOnABusyServer(renewal: Bool) async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        let tokens = repo.store.get().tokens("acc")
        let busy = #"{"error":"busy","message":"later"}"#
        if renewal {
            ScriptedServer.answer("POST /api/items", 401, #"{"error":"unauthorized"}"#)
            ScriptedServer.answer("POST /api/auth/refresh", 503, busy)
        } else {
            ScriptedServer.answer("POST /api/items", 503, busy)
        }
        let id = try await repo.createItem(Item(name: "Busy"), vaultId: nil)
        XCTAssertTrue(repo.lastWriteQueued)
        XCTAssertEqual(repo.vault?.get(id)?.pending?.state, .waiting)
        XCTAssertEqual(repo.store.get().tokens("acc"), tokens)
        try await repo.sync()
        try await until("sent") { repo.offlineChanges.isEmpty }
        XCTAssertEqual(writes("POST").last?.body["id"] as? String, id)
    }

    /// A create whose request gets no answer (503) waits in the sealed list, shows with its
    /// marker, and is sent with the same id after the next sync.
    func testCreateWithoutAnswerWaitsAndIsSentAfterTheNextSync() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        ScriptedServer.answer("POST /api/items", 503, "")
        let id = try await repo.createItem(Item(name: "Offline note"), vaultId: nil)
        XCTAssertTrue(repo.lastWriteQueued)
        XCTAssertEqual(repo.vault?.get(id)?.pending?.state, .waiting)
        XCTAssertEqual(repo.vault?.get(id)?.item.name, "Offline note")
        XCTAssertEqual(repo.offlineCount(), 1)
        XCTAssertEqual(repo.offlineChanges.first?.sent?.data, writes("POST").first?.body["data"] as? String, "the attempt is remembered")
        guard case .sealed(let sealed) = repo.store.readOfflineChanges("acc") else { return XCTFail("no sealed list") }
        XCTAssertFalse(sealed.contains("Offline note"), "kept sealed with the account key")
        XCTAssertEqual(OfflineText.status(repo.offlineChanges), "1 change waiting to sync")

        // The next save while offline goes straight to the list.
        _ = try await repo.createItem(Item(name: "Second"), vaultId: nil)
        XCTAssertEqual(writes("POST").count, 1)
        XCTAssertEqual(repo.offlineChanges.count, 2)

        try await repo.sync()
        try await until("sent") { repo.offlineChanges.isEmpty }
        let posts = writes("POST")
        XCTAssertEqual(posts.count, 3)
        XCTAssertEqual(posts[1].body["id"] as? String, id, "the app's own item id")
        XCTAssertEqual(try decrypt(f, posts[1]).name, "Offline note")
        XCTAssertEqual(try decrypt(f, posts[2]).name, "Second", "oldest first")
        XCTAssertEqual(repo.offlineCount(), 0)
        XCTAssertEqual(repo.store.readOfflineChanges("acc"), .missing)
    }

    /// Answers other than "no answer" are shown as before; nothing waits.
    func testErrorAnswersAreNotQueued() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        ScriptedServer.answer("POST /api/items", 500, #"{"error":"internal","message":"boom"}"#)
        do {
            _ = try await repo.createItem(Item(name: "X"), vaultId: nil)
            XCTFail("expected an error")
        } catch {}
        XCTAssertTrue(repo.offlineChanges.isEmpty)
        XCTAssertFalse(repo.lastWriteQueued)
    }

    /// Offline (the OS says so): an edit waits without a request; the server's copy changed
    /// meanwhile, so the sender marks a conflict; "Keep both" saves this device's version as a
    /// new item named "… (offline copy)".
    func testEditConflictKeepBoth() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        repo.networkAvailable = false
        let e = try XCTUnwrap(repo.vault?.get(f.itemId))
        var mine = e.item
        mine.login?.password = "mine"
        try await repo.updateItem(e, mine)
        XCTAssertTrue(writes().isEmpty)
        XCTAssertEqual(repo.vault?.get(f.itemId)?.item.login?.password, "mine")
        XCTAssertEqual(repo.offlineChanges.first?.baseRevision, 3)
        XCTAssertEqual(repo.vault?.get(f.itemId)?.item.passwordHistory.first?.password, "pw-1", "history as for any edit")

        var theirs = f.item
        theirs.login?.password = "theirs"
        ScriptedServer.syncBodies = [try syncBody(f, item: theirs, revision: 4)]
        repo.networkAvailable = true
        try await repo.sync()
        try await until("conflict") { repo.offlineChanges.first?.state == .conflict }
        XCTAssertTrue(writes().isEmpty, "nothing is sent until the user decides")
        XCTAssertEqual(repo.vault?.get(f.itemId)?.pending?.label, "Changed on another device")
        XCTAssertEqual(OfflineText.status(repo.offlineChanges), "1 change needs your decision")
        let c = try XCTUnwrap(repo.offlineChanges.first)
        XCTAssertEqual(repo.serverEntry(for: c)?.item.login?.password, "theirs")
        XCTAssertEqual(OfflineQueue.conflictKind(c, serverHasItem: true), .changed)

        try await repo.resolveOffline(c.id, .keepBoth)
        let post = try XCTUnwrap(writes("POST").first)
        XCTAssertNotEqual(post.body["id"] as? String, f.itemId)
        XCTAssertEqual(try decrypt(f, post).name, "Shop (offline copy)")
        XCTAssertEqual(try decrypt(f, post).login?.password, "mine")
        XCTAssertTrue(repo.offlineChanges.isEmpty)
    }

    /// "Keep mine": sent as an edit at the server's current revision.
    func testEditConflictKeepMine() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        repo.networkAvailable = false
        let e = try XCTUnwrap(repo.vault?.get(f.itemId))
        var mine = e.item
        mine.notes = "mine"
        try await repo.updateItem(e, mine)
        ScriptedServer.syncBodies = [try syncBody(f, revision: 6)]
        repo.networkAvailable = true
        try await repo.sync()
        try await until("conflict") { repo.offlineChanges.first?.state == .conflict }
        try await repo.resolveOffline(try XCTUnwrap(repo.offlineChanges.first).id, .keepMine)
        let put = try XCTUnwrap(writes("PUT").first)
        XCTAssertEqual((put.body["revision"] as? NSNumber)?.int64Value, 6)
        XCTAssertEqual(try decrypt(f, put).notes, "mine")
        XCTAssertTrue(repo.offlineChanges.isEmpty)
    }

    /// An edit whose base is still the server's revision goes out as a plain edit.
    func testEditAtTheSameRevisionIsSent() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        repo.networkAvailable = false
        let e = try XCTUnwrap(repo.vault?.get(f.itemId))
        var mine = e.item
        mine.notes = "offline edit"
        try await repo.updateItem(e, mine)
        repo.networkAvailable = true
        try await repo.sync()
        try await until("sent") { repo.offlineChanges.isEmpty }
        let put = try XCTUnwrap(writes("PUT").first)
        XCTAssertEqual((put.body["revision"] as? NSNumber)?.int64Value, 3)
        XCTAssertEqual(try decrypt(f, put).notes, "offline edit")
    }

    // MARK: A server that fails while live sync stays connected

    /// Runs the app's retry loop without its real pauses until `done`; returns the pauses it asked for.
    @discardableResult
    private func retrying(_ repo: VaultRepository, _ what: String, _ done: @escaping @MainActor () -> Bool) async throws -> [Int64] {
        let pauses = Pauses()
        let loop = Task { @MainActor in
            await repo.retryWhileOpen { ms in
                await pauses.add(ms)
                try await Task.sleep(for: .milliseconds(5))
            }
        }
        defer { loop.cancel() }
        try await until(what, done)
        return await pauses.all
    }

    private actor Pauses {
        private(set) var all: [Int64] = []
        func add(_ ms: Int64) { all.append(ms) }
    }

    /// (a) A save whose request got a 5xx or no answer: the socket is still connected and says
    /// nothing, so only this device can send it.
    func testASaveTheServerDidntTakeIsSentAgainByItself() async throws {
        for status in [500, 502, 503] {
            ScriptedServer.reset()
            SecureStore.wipeAll(directory: dir)
            let f = try fixture()
            ScriptedServer.syncBodies = [try syncBody(f)]
            let repo = try await repo(f)
            repo.networkAvailable = true
            let e = try XCTUnwrap(repo.vault?.get(f.itemId))
            var mine = e.item
            mine.notes = "sent later"
            ScriptedServer.answer("PUT /api/items/\(f.itemId)", 503, "{}")
            try await repo.updateItem(e, mine)
            XCTAssertTrue(repo.lastWriteQueued)
            // The sender's own first try fails too: with a 500 the change is held, not only waiting.
            ScriptedServer.answer("PUT /api/items/\(f.itemId)", status, "{}")
            try await retrying(repo, "sent after \(status)") { repo.offlineChanges.isEmpty }
            XCTAssertEqual(try decrypt(f, try XCTUnwrap(writes("PUT").last)).notes, "sent later")
            XCTAssertGreaterThanOrEqual(writes("PUT").count, 3)
            try await until("quiet") { !repo.sendingOffline && !repo.needsServer }
        }
    }

    /// (c) A save made beside a failing sync, and an edit that joins a change already waiting.
    func testASaveBesideAFailingSyncIsSentByItself() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        repo.networkAvailable = false
        let e = try XCTUnwrap(repo.vault?.get(f.itemId))
        var mine = e.item
        mine.notes = "one"
        try await repo.updateItem(e, mine)
        repo.networkAvailable = true
        for _ in 0..<4 { ScriptedServer.answer("GET /api/sync", 503, "{}") }
        async let failing: Void? = try? await repo.sync()
        let waiting = try XCTUnwrap(repo.vault?.get(f.itemId))
        mine.notes = "two"
        try await repo.updateItem(waiting, mine)
        _ = await failing
        XCTAssertTrue(repo.needsServer)
        try await retrying(repo, "sent") { repo.offlineChanges.isEmpty }
        XCTAssertEqual(try decrypt(f, try XCTUnwrap(writes("PUT").last)).notes, "two")
    }

    /// A sync that failed is tried again: the live message that asked for it doesn't come twice.
    func testAFailedSyncIsTriedAgainWithGrowingPauses() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        XCTAssertFalse(repo.needsServer)
        var newer = f.item
        newer.notes = "from elsewhere"
        ScriptedServer.syncBodies = [try syncBody(f, item: newer, revision: 8)]
        for _ in 0..<3 { ScriptedServer.answer("GET /api/sync", 500, "{}") }
        try? await repo.sync()
        let pauses = try await retrying(repo, "synced") { repo.vault?.get(f.itemId)?.item.notes == "from elsewhere" }
        XCTAssertFalse(repo.needsServer)
        XCTAssertEqual(pauses.prefix(3).map { $0 / 5000 }, [1, 2, 4], "5, 10, 20 seconds (plus jitter)")
        XCTAssertEqual(LiveSyncProtocol.retryMillis(attempt: 30), 60_000)
    }

    /// What asking again can't help, or must not: a decision the user has to make, a refusal, a full
    /// disk, no network, a locked vault.
    func testNothingIsAskedAgainWithoutNeed() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        for status in [400, 403, 404, 413, 507] { XCTAssertFalse(VaultRepository.worthRetrying(ApiError(status: status, code: "x", message: "")), "\(status)") }
        for status in [429, 500, 502, 503, 504] { XCTAssertTrue(VaultRepository.worthRetrying(ApiError(status: status, code: "x", message: "")), "\(status)") }
        ScriptedServer.answer("PUT /api/items/\(f.itemId)", 503, "{}")
        let e = try XCTUnwrap(repo.vault?.get(f.itemId))
        var mine = e.item
        mine.notes = "x"
        ScriptedServer.answer("PUT /api/items/\(f.itemId)", 403, #"{"error":"quota_exceeded","message":"x"}"#)
        try await repo.updateItem(e, mine)
        try? await repo.sync()
        try await until("held") { repo.offlineChanges.first?.state == .held && !repo.sendingOffline }
        XCTAssertFalse(repo.needsServer, "held for good until something changes")
        ScriptedServer.answer("GET /api/sync", 503, "{}")
        try? await repo.sync()
        XCTAssertTrue(repo.needsServer)
        repo.networkAvailable = false
        XCTAssertFalse(repo.needsServer, "the network's return syncs")
        repo.networkAvailable = true
        await repo.lockActive()
        XCTAssertFalse(repo.needsServer)
    }

    /// Trash while offline shows the item in the trash and is sent later; a trash of an item
    /// changed meanwhile asks, and "Move to trash anyway" trashes it.
    func testTrashWaitsAndIsSent() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        repo.networkAvailable = false
        try await repo.trashItem(try XCTUnwrap(repo.vault?.get(f.itemId)))
        XCTAssertTrue(repo.lastWriteQueued)
        XCTAssertEqual(repo.vault?.trash.map(\.id), [f.itemId])
        XCTAssertNotNil(repo.vault?.trash.first?.pending)
        // A trashed item can't be edited offline.
        let trashed = try XCTUnwrap(repo.vault?.get(f.itemId))
        do {
            try await repo.updateItem(trashed, trashed.item)
            XCTFail("expected a refusal")
        } catch {}

        ScriptedServer.syncBodies = [try syncBody(f, revision: 9)]
        repo.networkAvailable = true
        try await repo.sync()
        try await until("conflict") { repo.offlineChanges.first?.state == .conflict }
        XCTAssertEqual(OfflineQueue.conflictKind(try XCTUnwrap(repo.offlineChanges.first), serverHasItem: true), .trash)
        try await repo.resolveOffline(try XCTUnwrap(repo.offlineChanges.first).id, .trashAnyway)
        XCTAssertEqual(writes("DELETE").first?.path, "/api/items/\(f.itemId)")
        XCTAssertTrue(repo.offlineChanges.isEmpty)
    }

    /// Edit of an item deleted on another device: "Save mine as a new item".
    func testEditOfADeletedItem() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        repo.networkAvailable = false
        let e = try XCTUnwrap(repo.vault?.get(f.itemId))
        var mine = e.item
        mine.notes = "keep me"
        try await repo.updateItem(e, mine)
        ScriptedServer.syncBodies = [try JSONSerialization.data(withJSONObject: [
            "vaults": [["id": f.vaultId, "wrapped_key": f.wrapped, "key_kind": "account", "key_epoch": 1,
                        "meta": try f.key.encryptMeta(vaultId: f.vaultId, metaJson: #"{"name":"Personal"}"#), "role": "owner"]],
            "items": [], "revision": 20,
        ] as [String: Any])]
        repo.networkAvailable = true
        try await repo.sync()
        try await until("conflict") { repo.offlineChanges.first?.state == .conflict }
        let c = try XCTUnwrap(repo.offlineChanges.first)
        XCTAssertNil(repo.serverEntry(for: c))
        XCTAssertEqual(OfflineQueue.conflictKind(c, serverHasItem: false), .deleted)
        XCTAssertEqual(repo.vault?.get(f.itemId)?.item.notes, "keep me", "still shown from the list")
        try await repo.resolveOffline(c.id, .saveAsNew)
        let post = try XCTUnwrap(writes("POST").first)
        XCTAssertEqual(try decrypt(f, post).notes, "keep me")
        XCTAssertNotEqual(post.body["id"] as? String, f.itemId)
    }

    private static let fileA = "11111111-1111-4111-8111-111111111111", fileB = "22222222-2222-4222-8222-222222222222"

    private func listing(_ item: Item, _ id: String) -> Item {
        AttachmentList.set(item, [["id": .string(id), "name": "scan.pdf", "size": 10, "key": "k"]])
    }

    /// An edit made offline, then `theirs` on the server at another revision: the conflict.
    private func conflict(_ f: Fixture, mine: (inout Item) -> Void, theirs: Item, trashed: Bool = false) async throws -> (VaultRepository, OfflineChange) {
        let repo = try await repo(f)
        repo.networkAvailable = false
        let e = try XCTUnwrap(repo.vault?.get(f.itemId))
        var item = e.item
        mine(&item)
        try await repo.updateItem(e, item)
        ScriptedServer.syncBodies = [try syncBody(f, item: theirs, revision: 6, trashed: trashed)]
        repo.networkAvailable = true
        try await repo.sync()
        try await until("conflict") { repo.offlineChanges.first?.state == .conflict }
        return (repo, try XCTUnwrap(repo.offlineChanges.first))
    }

    /// Files belong to the original: "Keep both" leaves them out, "Keep mine" keeps the list the
    /// item has now, and the password the other device set goes into the history.
    func testConflictAnswersKeepFilesAndPasswordsRight() async throws {
        let f = try fixture()
        for choice in [OfflineChoice.keepBoth, .keepMine] {
            ScriptedServer.reset()
            ScriptedServer.syncBodies = [try syncBody(f, item: listing(f.item, Self.fileA))]
            var theirs = listing(f.item, Self.fileB)
            theirs.login?.password = "pw-2"
            theirs.passwordHistory = [PasswordChange(password: "pw-1", changedAt: 5)]
            let (repo, c) = try await conflict(f, mine: { $0.notes = "mine" }, theirs: theirs)
            try await repo.resolveOffline(c.id, choice)
            let sent = try decrypt(f, try XCTUnwrap(writes(choice == .keepBoth ? "POST" : "PUT").first))
            XCTAssertEqual(sent.notes, "mine")
            if choice == .keepBoth {
                XCTAssertTrue(AttachmentList.read(sent).isEmpty)
            } else {
                XCTAssertEqual(AttachmentList.read(sent).map(\.id), [Self.fileB])
                XCTAssertEqual(sent.login?.password, "pw-1")
                XCTAssertEqual(sent.passwordHistory.map(\.password), ["pw-2", "pw-1"])
            }
            SecureStore.wipeAll(directory: dir)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        }
    }

    /// An edit of an item another device moved to the trash is never saved into the trash.
    func testEditOfATrashedItem() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f, item: listing(f.item, Self.fileA))]
        let (repo, c) = try await conflict(f, mine: { $0.notes = "keep me" }, theirs: listing(f.item, Self.fileA), trashed: true)
        XCTAssertEqual(c.reason, OfflineText.trashedText)
        XCTAssertEqual(repo.vault?.get(f.itemId)?.pending?.label, "Moved to the trash on another device")
        do {
            try await repo.resolveOffline(c.id, .keepMine)
            XCTFail("refused")
        } catch {
            XCTAssertEqual(errorMessage(error), OfflineText.trashedText)
        }
        XCTAssertTrue(writes().isEmpty)
        try await repo.resolveOffline(c.id, .saveAsNew)
        let post = try XCTUnwrap(writes("POST").first)
        XCTAssertNotEqual(post.body["id"] as? String, f.itemId)
        XCTAssertEqual(try decrypt(f, post).notes, "keep me")
        XCTAssertTrue(AttachmentList.read(try decrypt(f, post)).isEmpty)
        XCTAssertTrue(repo.offlineChanges.isEmpty)
    }

    /// The editor's "Keep my version": the other device's password is in the history; an item in
    /// the trash isn't written to.
    func testOverwriteFromTheEditor() async throws {
        let f = try fixture()
        var theirs = f.item
        theirs.login?.password = "pw-2"
        theirs.passwordHistory = [PasswordChange(password: "pw-1", changedAt: 5)]
        ScriptedServer.syncBodies = [try syncBody(f), try syncBody(f, item: theirs, revision: 6), try syncBody(f, item: theirs, revision: 6, trashed: true)]
        let repo = try await repo(f)
        var mine = f.item
        mine.notes = "mine"
        try await repo.overwriteItem(f.itemId, with: mine)
        let put = try decrypt(f, try XCTUnwrap(writes("PUT").first))
        XCTAssertEqual(put.notes, "mine")
        XCTAssertEqual(put.login?.password, "pw-1")
        XCTAssertEqual(put.passwordHistory.map(\.password), ["pw-2", "pw-1"])
        do {
            try await repo.overwriteItem(f.itemId, with: mine)
            XCTFail("refused")
        } catch is TrashedElsewhereError {}
        XCTAssertEqual(writes("PUT").count, 1)
        let trashed = await repo.trashedElsewhere(f.itemId)
        XCTAssertTrue(trashed)
    }

    /// AutoFill saves a new password for a login that is open in the editor, without a connection
    /// (`reload`: the app came back to the front in between; else it stayed there, as beside Safari
    /// on an iPad). The editor's save must ask, and keeping its version keeps the password.
    func testAPasswordAutoFillSavedMeanwhileIsNotLostToAnOpenEditor() async throws {
        for (reload, waiting) in [(true, false), (false, false), (true, true), (false, true)] {
            let what = "reload \(reload), waiting before \(waiting)"
            ScriptedServer.reset()
            SecureStore.wipeAll(directory: dir)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let f = try fixture()
            ScriptedServer.syncBodies = [try syncBody(f)]
            let repo = try await repo(f)
            repo.networkAvailable = false
            if waiting {
                let e = try XCTUnwrap(repo.vault?.get(f.itemId))
                var first = e.item
                first.notes = "first"
                try await repo.updateItem(e, first)
            }
            let editor = try XCTUnwrap(repo.vault?.get(f.itemId))
            // Nobody answers from here on.
            ScriptedServer.handler = { r in r.path.hasPrefix("/api/sync") ? (503, Data("{}".utf8)) : nil }

            // The extension: another process with the same files.
            let store = SecureStore(directory: dir, role: .appExtension)
            store.load()
            let fill = VaultRepository(store: store, api: ApiClient(store: store) { $0.protocolClasses = [ScriptedServer.self] }).allowingOlderServers()
            try await fill.unlock(password: password, secretKey: nil)
            fill.networkAvailable = false
            let there = try XCTUnwrap(fill.vault?.get(f.itemId))
            var changed = there.item
            changed.login?.password = "from-autofill"
            try await fill.updateItem(there, changed)

            if reload { await repo.refreshIfStale() }
            var mine = editor.item
            mine.login?.username = "bob"
            do {
                try await repo.updateItem(editor, mine)
                XCTFail("expected the question: \(what)")
            } catch { XCTAssertTrue(error is ConflictError, "\(what): \(error)") }
            XCTAssertTrue(repo.changeWaitsHere(f.itemId), what)
            XCTAssertEqual(repo.vault?.get(f.itemId)?.item.login?.password, "from-autofill", what)
            let gone = await repo.trashedElsewhere(f.itemId)
            XCTAssertFalse(gone, what)

            // "Keep my version", still without a connection.
            try await repo.overwriteItem(f.itemId, with: mine)
            XCTAssertTrue(repo.lastWriteQueued, what)
            XCTAssertEqual(repo.offlineChanges.count, 1, what)
            let kept = try XCTUnwrap(repo.vault?.get(f.itemId)?.item)
            XCTAssertEqual(kept.login?.username, "bob", what)
            XCTAssertEqual(kept.login?.password, "pw-1", what)
            XCTAssertEqual(kept.passwordHistory.first?.password, "from-autofill", what)
            ScriptedServer.handler = nil
            repo.networkAvailable = true
            try await repo.sync()
            try await until("sent") { repo.offlineChanges.isEmpty }
            XCTAssertEqual(try decrypt(f, try XCTUnwrap(writes("PUT").last)).passwordHistory.first?.password, "from-autofill", what)
        }
    }

    /// The star on a screen that didn't show AutoFill's save yet goes on top of it.
    func testAFavoriteGoesOnTopOfAWaitingChange() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        repo.networkAvailable = false
        let shown = try XCTUnwrap(repo.vault?.get(f.itemId))
        var item = shown.item
        item.login?.password = "pw-2"
        try await repo.updateItem(shown, item)
        try await repo.setFavorite(shown, true)
        let now = try XCTUnwrap(repo.vault?.get(f.itemId)?.item)
        XCTAssertTrue(now.favorite)
        XCTAssertEqual(now.login?.password, "pw-2")
    }

    /// An editor opened on an item that waited, while its change went out: Save goes on from the row
    /// that landed. No second item for a new one, no question about the user's own change.
    func testAnEditorOpenedOnAWaitingChangeSavesAfterItWasSent() async throws {
        let f = try fixture()
        ScriptedServer.keepSaves(try syncBody(f))
        let repo = try await repo(f)
        repo.networkAvailable = false
        let id = try await repo.createItem(Item(name: "Note"), vaultId: nil)
        let old = try XCTUnwrap(repo.vault?.get(f.itemId))
        var first = old.item
        first.notes = "first"
        try await repo.updateItem(old, first)
        // Both editors open now; the draft kept over a lock knows no mark (`EditDraft.entry`).
        let made = try XCTUnwrap(repo.vault?.get(id)), edited = try XCTUnwrap(repo.vault?.get(f.itemId))
        let fromDraft = Entry(id: id, item: made.item, vaultId: made.vaultId, revision: made.revision, enc: made.enc, deletedAt: nil)
        XCTAssertNotNil(made.pending)
        XCTAssertNotNil(edited.pending)

        repo.networkAvailable = true
        try await repo.sync()
        try await until("sent") { repo.offlineChanges.isEmpty && !repo.sendingOffline }
        XCTAssertEqual(writes("POST").count, 1)
        XCTAssertEqual(writes("PUT").count, 1)

        var second = edited.item
        second.notes = "second"
        try await repo.updateItem(edited, second)
        XCTAssertFalse(repo.lastWriteQueued, "sent, nothing waits")
        XCTAssertEqual(try decrypt(f, try XCTUnwrap(writes("PUT").last)).notes, "second")

        var named = made.item
        named.name = "Note 2"
        try await repo.updateItem(made, named)
        XCTAssertEqual(writes("PUT").last?.path, "/api/items/\(id)")
        // The same from a restored draft, whose version is now older than the item: it asks.
        do {
            try await repo.updateItem(fromDraft, named)
            XCTFail("the item changed since")
        } catch is ConflictError {}
        try await until("idle") { !repo.sendingOffline }
        XCTAssertTrue(repo.offlineChanges.isEmpty)
        XCTAssertEqual(writes("POST").count, 1, "the new item isn't added twice")
        XCTAssertEqual(writes("PUT").count, 3)
    }

    /// The same, but another device changed the item after the waiting change went out: it asks.
    func testAnEditorOpenedOnAWaitingChangeStillAsksAboutAnotherDevice() async throws {
        let f = try fixture()
        ScriptedServer.keepSaves(try syncBody(f))
        let repo = try await repo(f)
        repo.networkAvailable = false
        let old = try XCTUnwrap(repo.vault?.get(f.itemId))
        var first = old.item
        first.notes = "first"
        try await repo.updateItem(old, first)
        let edited = try XCTUnwrap(repo.vault?.get(f.itemId))
        repo.networkAvailable = true
        try await repo.sync()
        try await until("sent") { repo.offlineChanges.isEmpty && !repo.sendingOffline }
        // The other device's save, on top of the row that landed.
        var theirs = f.item
        theirs.notes = "theirs"
        let landed = try XCTUnwrap(repo.vault?.get(f.itemId)?.enc)
        let enc = try f.key.updateItem(encrypted: landed, itemJson: ItemCodec.encode(theirs))
        var body = try XCTUnwrap(try JSONSerialization.jsonObject(with: syncBody(f, revision: 50)) as? [String: Any])
        var rows = try XCTUnwrap(body["items"] as? [[String: Any]])
        rows[0]["item_key"] = enc.key
        rows[0]["data"] = enc.data
        body["items"] = rows
        ScriptedServer.keepSaves(try JSONSerialization.data(withJSONObject: body))
        try await repo.sync()
        XCTAssertEqual(repo.vault?.get(f.itemId)?.item.notes, "theirs")
        var second = edited.item
        second.notes = "second"
        do {
            try await repo.updateItem(edited, second)
            XCTFail("asks first")
        } catch is ConflictError {}
        XCTAssertTrue(repo.offlineChanges.isEmpty)
        XCTAssertEqual(writes("PUT").count, 1)
    }

    func testPasswordHistoryRules() {
        func login(_ p: String, _ history: [String]) -> Item {
            var i = Item(name: "x", login: Login(password: p))
            i.passwordHistory = history.map { PasswordChange(password: $0, changedAt: 1) }
            return i
        }
        // Equal histories, and a password that is on top already.
        var a = login("new", ["older"])
        a.keepPassword(of: login("old", ["older"]), at: 9)
        XCTAssertEqual(a.passwordHistory.map(\.password), ["old", "older"])
        a.keepPassword(of: login("old", ["older"]), at: 9)
        XCTAssertEqual(a.passwordHistory.map(\.password), ["old", "older"], "not twice")
        // Over another version with the same history, then saved: added once.
        var b = login("mine", ["older"]).replacing(login("theirs", ["older"]), at: 9)
        b.keepPassword(of: login("theirs", ["older"]), at: 9)
        XCTAssertEqual(b.passwordHistory.map(\.password), ["theirs", "older"])
        let many = login("mine", (0..<20).map { "m\($0)" }).replacing(login("theirs", (0..<20).map { "t\($0)" }), at: 9)
        XCTAssertEqual(many.passwordHistory.count, 20)
        XCTAssertEqual(many.passwordHistory.first?.password, "theirs")
    }

    /// Removing a file needs a connection and no waiting change, and deletes only a file the
    /// server keeps for this item.
    func testRemovingAFile() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f, item: listing(f.item, Self.fileA))]
        let repo = try await repo(f)
        let deletes = { ScriptedServer.recorded().filter { $0.method == "DELETE" && $0.path.hasPrefix("/api/attachments") }.count }
        repo.networkAvailable = false
        do {
            try await repo.removeAttachment(Self.fileA, from: f.itemId)
            XCTFail("needs a connection")
        } catch { XCTAssertEqual(errorMessage(error), OfflineText.needsConnection) }
        XCTAssertTrue(repo.offlineChanges.isEmpty)
        repo.networkAvailable = true

        // The connection goes between the two: the edit waits, the file stays.
        let path = "/api/items/\(f.itemId)/attachments"
        let kept = #"{"attachments":[{"id":"\#(Self.fileA)","size":26,"state":"ready","created_at":1}]}"#
        ScriptedServer.answer("GET \(path)", 200, kept)
        ScriptedServer.answer("PUT /api/items/\(f.itemId)", 503, "")
        try await repo.removeAttachment(Self.fileA, from: f.itemId)
        XCTAssertTrue(repo.lastWriteQueued)
        XCTAssertEqual(deletes(), 0)
        do {
            try await repo.removeAttachment(Self.fileA, from: f.itemId)
            XCTFail("a change waits")
        } catch {}
        try await repo.discardOfflineChange(f.itemId)
        try await repo.sync()

        // A copy made by an earlier version lists the original's file: only the entry goes.
        ScriptedServer.answer("GET \(path)", 200, #"{"attachments":[]}"#)
        try await repo.removeAttachment(Self.fileA, from: f.itemId)
        XCTAssertEqual(deletes(), 0)
        try await repo.sync()
        ScriptedServer.answer("GET \(path)", 200, kept)
        try await repo.removeAttachment(Self.fileA, from: f.itemId)
        XCTAssertEqual(deletes(), 1)
    }

    /// "Discard this change" removes it; restoring an item trashed offline drops that change.
    func testDiscardAndRestore() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        repo.networkAvailable = false
        let e = try XCTUnwrap(repo.vault?.get(f.itemId))
        var mine = e.item
        mine.name = "Changed"
        try await repo.updateItem(e, mine)
        try await repo.discardOfflineChange(f.itemId)
        XCTAssertTrue(repo.offlineChanges.isEmpty)
        XCTAssertEqual(repo.vault?.get(f.itemId)?.item.name, "Shop")

        try await repo.trashItem(try XCTUnwrap(repo.vault?.get(f.itemId)))
        try await repo.restoreItem(try XCTUnwrap(repo.vault?.get(f.itemId)))
        XCTAssertTrue(repo.offlineChanges.isEmpty)
        XCTAssertNil(repo.vault?.get(f.itemId)?.deletedAt)
        XCTAssertTrue(writes().isEmpty)
    }

    /// Lock keeps the list (read again at the next unlock); Log out deletes it.
    func testLockKeepsTheListLogOutDeletesIt() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f, app: false)
        repo.networkAvailable = false
        _ = try await repo.createItem(Item(name: "Waiting"), vaultId: nil)
        await repo.lockActive()
        XCTAssertTrue(repo.offlineChanges.isEmpty)
        XCTAssertEqual(repo.offlineCount(), 1, "the count is known while locked (warnings)")
        try await repo.unlock(password: password, secretKey: nil)
        XCTAssertEqual(repo.offlineChanges.map { $0.decodedItem?.name }, ["Waiting"])
        await repo.logout()
        XCTAssertEqual(repo.store.readOfflineChanges("acc"), .missing)
        XCTAssertEqual(repo.offlineCount("acc"), 0)
    }

    /// What AutoFill saved while offline shows although the server can't be reached.
    func testAutoFillSavesShowWhileOffline() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f), try syncBody(f)]
        let app = try await repo(f)
        let store = SecureStore(directory: dir, role: .app)
        store.load()
        let autofill = VaultRepository(store: store, api: ApiClient(store: store) { $0.protocolClasses = [ScriptedServer.self] }).allowingOlderServers()
        try await autofill.unlock(password: password, secretKey: nil)
        autofill.networkAvailable = false
        _ = try await autofill.createItem(Item(name: "From AutoFill"), vaultId: nil)
        XCTAssertTrue(app.offlineChanges.isEmpty)
        ScriptedServer.answer("GET /api/sync/revision", 503, "")
        await app.refreshIfStale()
        XCTAssertEqual(app.offlineChanges.map { $0.decodedItem?.name }, ["From AutoFill"])
    }

    /// A vault that leaves an AutoFill extension too little memory: what a background refresh kept is
    /// left to the app, and a save waits for the app instead of a sync that iOS would end.
    func testAutoFillWithoutTheMemoryForASyncLeavesItToTheApp() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let app = try await repo(f)
        try await until("synced") { app.vault?.offline == false }
        var newer = f.item
        newer.notes = "from elsewhere"
        await app.store.writeRefreshedInBackground("acc", try syncBody(f, item: newer, revision: 9))
        let copy = app.store.cacheSize("acc")
        XCTAssertGreaterThan(copy, 500)
        await app.lockActive()

        let store = SecureStore(directory: dir, role: .appExtension)
        store.load()
        let autofill = VaultRepository(store: store, api: ApiClient(store: store) { $0.protocolClasses = [ScriptedServer.self] }).allowingOlderServers()
        autofill.preferCache = true
        autofill.availableMemory = { AutofillRoom.margin + copy * 5 - 1 }
        XCTAssertTrue(autofill.copyTooLargeForAutofill)
        autofill.availableMemory = { AutofillRoom.margin + copy * 5 }
        XCTAssertFalse(autofill.copyTooLargeForAutofill)
        try await autofill.unlock(password: password, secretKey: nil)
        XCTAssertEqual(autofill.vault?.get(f.itemId)?.item.notes, "")
        XCTAssertTrue(store.hasRefreshed("acc"), "still there for the app")
        ScriptedServer.requests = []
        let outcome = try await autofill.saveLogin(page: "https://new.example.com", username: "bob", password: "pw", target: SaveLogic.newLogin)
        XCTAssertEqual(outcome, .created)
        XCTAssertTrue(autofill.lastWriteQueued)
        XCTAssertTrue(ScriptedServer.recorded().isEmpty)
        // Without a limit (the app itself, a Mac) nothing is held back.
        autofill.availableMemory = { nil }
        XCTAssertFalse(autofill.copyTooLargeForAutofill || autofill.noRoomToSync)
        app.availableMemory = { 0 }
        XCTAssertFalse(app.copyTooLargeForAutofill)
    }

    /// A save that can't be written on this device fails; it isn't reported as saved.
    func testAFailedWriteIsReported() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        repo.networkAvailable = false
        let vaultDir = dir.appendingPathComponent("vault")
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: vaultDir.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: vaultDir.path) }
        do {
            _ = try await repo.createItem(Item(name: "Lost"), vaultId: nil)
            XCTFail("expected an error")
        } catch {
            XCTAssertEqual(errorMessage(error), OfflineText.notSaved)
        }
        XCTAssertTrue(repo.offlineChanges.isEmpty)
    }

    /// Product review 2026-12-15, "persistence under interruption": the app is killed with changes waiting. A new
    /// process (new store and repository on the same files) keeps them, shows them after unlock and sends them, in
    /// the account's own vault.
    func testChangesWaitingSurviveTheAppBeingKilled() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        var first: VaultRepository? = try await repo(f)
        first?.networkAvailable = false
        let id = try await first!.createItem(Item(name: "Written before the crash"), vaultId: nil)
        XCTAssertEqual(first?.offlineCount(), 1)
        first = nil // the process dies: nothing in memory is kept

        let second = try await repo(f)
        XCTAssertEqual(second.offlineCount(), 1)
        XCTAssertEqual(second.offlineChanges.map { $0.decodedItem?.name }, ["Written before the crash"])
        XCTAssertEqual(second.vault?.get(id)?.item.name, "Written before the crash")
        try await second.sync()
        try await until("sent") { second.offlineChanges.isEmpty }
        let post = try XCTUnwrap(writes("POST").last)
        XCTAssertEqual(post.body["id"] as? String, id)
        XCTAssertEqual(post.body["vault_id"] as? String, f.vaultId, "the account's own vault")
        XCTAssertEqual(try decrypt(f, post).name, "Written before the crash")
        XCTAssertEqual(second.store.readOfflineChanges("acc"), .missing)
    }

    /// The AutoFill extension (not the app) adds to the list but never sends it.
    func testAutoFillAddsButDoesntSend() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f, app: false)
        ScriptedServer.answer("GET /api/sync", 503, "")
        let outcome = try await repo.saveLogin(page: "https://new.example.org/login", username: "bob", password: "s3cret")
        XCTAssertEqual(outcome, .created)
        XCTAssertEqual(repo.offlineChanges.first?.kind, .create)
        XCTAssertEqual(repo.loginsFor("https://new.example.org/").map(\.item.login?.username), ["bob"], "fills show the list too")
        try await repo.sync()
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(repo.offlineChanges.count, 1)
        XCTAssertTrue(writes().isEmpty)
    }

    /// The AutoFill extension merges a newer save into a change while the app's request for it is
    /// on the way: the app keeps the merged change (it doesn't write its stale copy back or
    /// remove it) and sends the newer save as an edit of the row that landed.
    func testAMergeDuringTheRequestIsKeptAndSentAsAnEdit() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let app = try await repo(f)
        let autofill = try await repo(f, app: false)
        ScriptedServer.answer("POST /api/items", 503, "")
        let id = try await app.createItem(Item(name: "Offline note"), vaultId: nil)
        XCTAssertEqual(app.offlineChanges.count, 1)
        var merged = false
        var landed: Data?
        ScriptedServer.handler = { r in
            // After the create, the server's answers hold its row.
            if r.method == "GET", r.path == "/api/sync", let landed { return (200, landed) }
            guard r.method == "POST", r.path == "/api/items", !merged else { return nil }
            merged = true
            landed = try? self.syncBody(f, extra: [["id": id, "vault_id": f.vaultId, "item_key": r.body["key"] as Any,
                                                     "data": r.body["data"] as Any, "revision": 7]])
            DispatchQueue.main.sync {
                MainActor.assumeIsolated {
                    let edit = OfflineChange(kind: .edit, vaultId: f.vaultId, itemId: id, baseRevision: nil,
                                             item: try? JSON.parse(ItemCodec.encode(Item(name: "Merged in AutoFill"))), createdAt: 1)
                    do { try autofill.mutateOffline("acc") { try OfflineQueue.merge($0, edit) } } catch { XCTFail("merge: \(error)") }
                }
            }
            return nil
        }
        try await app.sync()
        try await until("sent") { app.offlineChanges.isEmpty && !app.sendingOffline }
        XCTAssertTrue(merged)
        XCTAssertEqual(writes("POST").count, 2)
        XCTAssertEqual(try decrypt(f, writes("POST")[1]).name, "Offline note")
        let puts = writes("PUT")
        XCTAssertEqual(puts.count, 1, "the merged save goes on as an edit")
        XCTAssertEqual(puts.first?.path, "/api/items/\(id)")
        XCTAssertEqual(puts.first?.body["revision"] as? Int, 7, "at the revision of the row that landed")
        XCTAssertEqual(try puts.first.map { try decrypt(f, $0).name }, "Merged in AutoFill")
        XCTAssertEqual(app.store.readOfflineChanges("acc"), .missing)
    }

    /// A stored list this version can't open (a newer version's) is never written over: saves
    /// can't wait (with a message), nothing is sent, the list stays as it is.
    func testAListThatCantBeOpenedIsNeverOverwritten() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f)]
        let repo = try await repo(f)
        let newer = try f.created.account.sealOfflineChanges(json: #"{"version":2,"changes":[{"id":"x"}]}"#)
        try repo.store.updateOfflineChanges("acc") { _ in newer }
        await repo.lockActive()
        try await repo.unlock(password: password, secretKey: nil)
        XCTAssertTrue(repo.offlineUnreadable)
        XCTAssertTrue(repo.offlineChanges.isEmpty)
        XCTAssertEqual(repo.store.readOfflineChanges("acc"), .sealed(newer), "not wiped at unlock")

        repo.networkAvailable = false
        do {
            _ = try await repo.createItem(Item(name: "Waiting"), vaultId: nil)
            XCTFail("the save can't wait")
        } catch {
            XCTAssertEqual(errorMessage(error), OfflineText.cantOpen)
        }
        XCTAssertThrowsError(try repo.mutateOffline("acc") { _ in [] })
        repo.networkAvailable = nil
        await repo.sendOfflineChanges()
        XCTAssertTrue(writes().isEmpty)
        XCTAssertEqual(repo.store.readOfflineChanges("acc"), .sealed(newer), "left as it is")
    }
}
