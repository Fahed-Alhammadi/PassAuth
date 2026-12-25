import PassAuthCore
@testable import PassAuthKit
import XCTest
@testable import PassAuth

/// What the app does with the unlocked account, against the scripted server: an unfinished edit
/// over a lock, the kept Secret Key, the profile name, sign-in requests of other accounts.
@MainActor
final class OpenAccountTests: XCTestCase {
    private var dir: URL!
    private let password = "correct horse battery staple"
    private let server = "https://fake.passauth.test"

    override func setUp() async throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("pa-open-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        ScriptedServer.reset()
    }

    override func tearDown() async throws {
        SecureStore.wipeAll(directory: dir)
        try? FileManager.default.removeItem(at: dir)
        ScriptedServer.reset()
    }

    private struct Made {
        let repo: VaultRepository
        let created: NewAccount
        let itemId: String
        let sync: (_ name: String, _ revision: Int64) throws -> Data
    }

    /// An unlocked account "acc" with one login, and a signed-in, locked account "work".
    private func made(withSecretKey: Bool = false, trashDays: Int? = nil) async throws -> Made {
        let created = try createAccount(accountId: try newId(), password: password, withSecretKey: withSecretKey)
        let vaultId = try newId(), itemId = try newId()
        let k = try created.account.newVaultKey(vaultId: vaultId)
        let meta = try k.key.encryptMeta(vaultId: vaultId, metaJson: #"{"name":"Personal"}"#)
        func sync(_ name: String, _ revision: Int64) throws -> Data {
            var item = Item.empty(.login, now: 1_700_000_000)
            item.name = name
            item.login?.password = "pw-1"
            let enc = try k.key.encryptItem(itemJson: ItemCodec.encode(item), id: itemId, vaultId: vaultId)
            var body: [String: Any] = [
                "vaults": [["id": vaultId, "wrapped_key": k.wrapped, "key_kind": "account", "key_epoch": 1, "meta": meta, "role": "owner"] as [String: Any]],
                "items": [["id": itemId, "vault_id": vaultId, "item_key": enc.key, "data": enc.data, "revision": revision, "deleted_at": NSNull()] as [String: Any]],
                "revision": 5 + revision,
            ]
            if let trashDays { body["trash_days"] = trashDays }
            return try JSONSerialization.data(withJSONObject: body)
        }
        let store = SecureStore(directory: dir, role: .app)
        store.load()
        store.update { s in
            var acc = AccountData(server: self.server, email: "home@example.com")
            acc.bundle = created.bundleJson
            s.file.accounts["acc"] = acc
            var work = AccountData(server: self.server, email: "work@example.com")
            work.features = [DeviceLogin.feature]
            s.file.accounts["work"] = work
            s.file.activeId = "acc"
            s.secrets.tokens["acc"] = Tokens(access: "A", refresh: "R")
            s.secrets.tokens["work"] = Tokens(access: "W", refresh: "WR")
            if let key = created.secretKey { s.secrets.secretKeys["home@example.com"] = key }
        }
        let repo = VaultRepository(store: store, api: ApiClient(store: store) { $0.protocolClasses = [ScriptedServer.self] }).allowingOlderServers()
        repo.isApp = true
        ScriptedServer.config = #"{"name":"PassAuth","api":2,"features":["login_with_device"]}"#
        ScriptedServer.syncBodies = [try sync("Shop", 3)]
        try await repo.unlock(password: password, secretKey: nil)
        return Made(repo: repo, created: created, itemId: itemId, sync: sync)
    }

    /// The app's wiring (`AppModel`).
    private func wire(_ repo: VaultRepository, _ drafts: DraftKeeper) {
        repo.onVaultClosing = { [weak repo] id in
            guard let repo else { return }
            drafts.seal(id) { try repo.sealForLock($0, account: id) }
        }
    }

    private func draft(_ repo: VaultRepository, _ itemId: String, password: String) throws -> EditDraft {
        let entry = try XCTUnwrap(repo.vault?.get(itemId))
        var item = entry.item
        item.login?.password = password
        return EditDraft(entry: entry, original: entry.item, item: item, vaultId: entry.vaultId, newItemId: "new", fromLink: false)
    }

    // MARK: Unfinished edits

    func testAnUnfinishedEditSurvivesALockOnlySealed() async throws {
        let m = try await made()
        let drafts = DraftKeeper()
        wire(m.repo, drafts)
        let d = try draft(m.repo, m.itemId, password: "typed-in-safari")
        let base = try XCTUnwrap(m.repo.vault?.get(m.itemId))

        // Both ways to lock.
        for lock in [m.repo.lockActive, m.repo.lockAll] {
            let editor = UUID()
            drafts.edited(editor, account: "acc", d)
            await lock()
            XCTAssertNil(drafts.open, "nothing readable stays while locked")
            XCTAssertThrowsError(try m.repo.openAfterLock("x"))
            ScriptedServer.syncBodies = [try m.sync("Shop, changed elsewhere", 4)]
            try await m.repo.unlock(password: password, secretKey: nil)
            guard case .back(let back, let sameEditor) = drafts.take("acc", open: { try m.repo.openAfterLock($0) }) else { return XCTFail("the draft is gone") }
            XCTAssertEqual(back, d)
            XCTAssertEqual(sameEditor, editor)
            XCTAssertEqual(try ItemCodec.decode(back.item).login?.password, "typed-in-safari")
            XCTAssertEqual(back.newItemId, "new", "saving twice can't add a new item twice")
            // Changed on another device meanwhile: saving still starts from the version editing did.
            let entry = try XCTUnwrap(back.entry(in: m.repo.vault))
            XCTAssertEqual(entry.revision, base.revision)
            XCTAssertEqual(entry.item, base.item)
            XCTAssertEqual(entry.enc, base.enc)
            XCTAssertEqual(drafts.take("acc", open: { $0 }), .none, "once")
            // Locked again before the editor was back on screen: it still waits.
            await lock()
            try await m.repo.unlock(password: password, secretKey: nil)
            XCTAssertEqual(drafts.take("acc", open: { try m.repo.openAfterLock($0) }), .back(d, editor: editor))
            drafts.closed(editor)
        }
    }

    /// The item was new and waited when its editor was kept over a lock, and went out before the
    /// editor is back: Save changes that item, it neither fails nor adds a second one.
    func testADraftOfAWaitingNewItemSavesAfterItWasSent() async throws {
        let m = try await made()
        ScriptedServer.keepSaves(try m.sync("Shop", 3))
        m.repo.networkAvailable = false
        let id = try await m.repo.createItem(Item(name: "Note"), vaultId: nil)
        let entry = try XCTUnwrap(m.repo.vault?.get(id))
        var typed = entry.item
        typed.notes = "typed"
        let d = EditDraft(entry: entry, original: entry.item, item: typed, vaultId: entry.vaultId, newItemId: "new", fromLink: false)
        m.repo.networkAvailable = true
        try await m.repo.sync()
        for _ in 0..<250 where !m.repo.offlineChanges.isEmpty || m.repo.sendingOffline { try await Task.sleep(for: .milliseconds(20)) }
        XCTAssertTrue(m.repo.offlineChanges.isEmpty)

        try await m.repo.updateItem(try XCTUnwrap(d.entry(in: m.repo.vault)), typed)
        XCTAssertFalse(m.repo.lastWriteQueued)
        let writes = ScriptedServer.recorded().filter { $0.path.hasPrefix("/api/items") }
        XCTAssertEqual(writes.map { "\($0.method) \($0.path)" }, ["POST /api/items", "PUT /api/items/\(id)"])
        XCTAssertEqual(m.repo.vault?.get(id)?.item.notes, "typed")
    }

    func testADraftIsSealedForItsAccountOnly() async throws {
        let m = try await made()
        let drafts = DraftKeeper()
        var sealed = ""
        drafts.edited(UUID(), account: "acc", try draft(m.repo, m.itemId, password: "secret-typed"))
        drafts.seal("work") { _ in XCTFail("another account"); return "" }
        XCTAssertNotNil(drafts.open)
        drafts.seal("acc") { text in
            sealed = try m.repo.sealForLock(text, account: "acc")
            return sealed
        }
        XCTAssertFalse(sealed.contains("secret-typed"))
        let other = try createAccount(accountId: try newId(), password: password, withSecretKey: false)
        XCTAssertThrowsError(try other.account.openOfflineChanges(sealed: sealed))
        XCTAssertEqual(drafts.take("work", open: { $0 }), .none)
        XCTAssertEqual(drafts.take("acc", open: { try other.account.openOfflineChanges(sealed: $0) }), .gone)
    }

    func testADraftIsDroppedWhenSavedSignedOutOrOld() async throws {
        let m = try await made()
        let d = try draft(m.repo, m.itemId, password: "x")
        let drafts = DraftKeeper()
        var time: TimeInterval = 1000
        drafts.now = { time }
        let editor = UUID()
        let seal: (String) throws -> String = { $0 }

        drafts.edited(editor, account: "acc", d)
        drafts.closed(UUID())
        XCTAssertNotNil(drafts.open, "another editor")
        XCTAssertTrue(drafts.editing)
        // The screen went while the vault stayed open (two-step login became required).
        XCTAssertEqual(drafts.take("acc", open: seal), .none, "its editor is still on screen")
        drafts.left(editor)
        XCTAssertFalse(drafts.editing)
        XCTAssertEqual(drafts.take("work", open: seal), .none)
        XCTAssertEqual(drafts.take("acc", open: seal), .back(d, editor: editor))
        XCTAssertTrue(drafts.editing)
        drafts.edited(editor, account: "acc", nil)
        XCTAssertNil(drafts.open, "changed back")

        drafts.edited(editor, account: "acc", d)
        drafts.seal("acc", with: seal)
        drafts.saved(editor)
        XCTAssertEqual(drafts.take("acc", open: seal), .none, "the save went through while the vault closed")

        drafts.edited(editor, account: "acc", d)
        drafts.seal("acc", with: seal)
        drafts.forget("acc")
        XCTAssertEqual(drafts.take("acc", open: seal), .none)

        drafts.edited(editor, account: "acc", d)
        drafts.seal("acc", with: seal)
        time += 599
        XCTAssertEqual(drafts.take("acc", open: seal), .back(d, editor: editor))
        drafts.closed(editor)

        drafts.edited(editor, account: "acc", d)
        drafts.seal("acc", with: seal)
        time += 600
        XCTAssertEqual(drafts.take("acc", open: seal), .gone, "said, not silent")
        XCTAssertEqual(drafts.take("acc", open: seal), .none)
    }

    // MARK: Secret Key, name, trash

    func testTheKeptSecretKeyNeedsTheMasterPassword() async throws {
        let m = try await made(withSecretKey: true)
        do {
            _ = try await m.repo.keptSecretKey(password: "wrong")
            XCTFail("wrong password")
        } catch { XCTAssertEqual(errorMessage(error), "Wrong master password, or the Secret Key kept on this device is out of date.") }
        XCTAssertTrue(m.repo.state.secretKeyKept, "a mistyped password doesn't make the page say that no key is here")
        let key = try await m.repo.keptSecretKey(password: password)
        XCTAssertEqual(key, m.created.secretKey)
        XCTAssertTrue(m.repo.state.secretKeyStored, "it works")
        await m.repo.lockActive()
        do {
            _ = try await m.repo.keptSecretKey(password: password)
            XCTFail("locked")
        } catch {}
    }

    func testNameIsSavedOnTheServer() async throws {
        let m = try await made()
        ScriptedServer.syncBodies = [try m.sync("Shop", 3)]
        try await m.repo.setName("  Alex Morgan ")
        let put = try XCTUnwrap(ScriptedServer.recorded().last { $0.path == "/api/account/profile" })
        XCTAssertEqual(put.method, "PUT")
        XCTAssertEqual(put.body["name"] as? String, "Alex Morgan")
        XCTAssertEqual(m.repo.state.name, "Alex Morgan")
        do {
            try await m.repo.setName(String(repeating: "a", count: 101))
            XCTFail("too long")
        } catch {}
        XCTAssertEqual(ScriptedServer.recorded().filter { $0.path == "/api/account/profile" }.count, 1)
    }

    func testTrashDaysAreKnownOnlyWhenTheServerSaidThem() async throws {
        let m = try await made(trashDays: 30)
        XCTAssertEqual(m.repo.trashDays, 30)
        await m.repo.lockActive()
        XCTAssertNil(m.repo.trashDays)
    }

    // MARK: Sign-in requests of other accounts

    private func requests(_ body: @escaping @Sendable (String) -> (status: Int, body: Data)?) {
        ScriptedServer.handler = { r in r.path == "/api/account/auth-requests" ? body(r.headers["Authorization"] ?? "") : nil }
    }

    func testATapFindsTheAccountWithTheRequest() async throws {
        let m = try await made()
        let key = try LoginRequestKey.generate().publicKey()
        let now = Int(Date().timeIntervalSince1970)
        let open = Data(#"{"requests":[{"id":"3f6c1a7e-9b2d-4c1a-8f00-000000000001","public_key":"\#(key)","challenge":"c","created_at":\#(now),"expires_at":\#(now + 900)}]}"#.utf8)
        requests { $0 == "Bearer W" ? (200, open) : (200, Data(#"{"requests":[]}"#.utf8)) }
        let asked = ScriptedServer.recorded().count
        var found = await SignInElsewhere.find(m.repo)
        XCTAssertEqual(found.waiting.map(\.email), ["work@example.com"])
        XCTAssertTrue(try XCTUnwrap(found.message).contains("work@example.com"))
        XCTAssertEqual(found.offered.map(\.id), ["work"])
        let sent = ScriptedServer.recorded().dropFirst(asked)
        XCTAssertTrue(sent.allSatisfy { $0.method == "GET" }, "only asked, nothing answered")
        XCTAssertFalse(sent.contains { $0.path == "/api/account/auth-requests" && $0.headers["Authorization"] == "Bearer A" })

        // Nothing open anywhere.
        requests { _ in (200, Data(#"{"requests":[]}"#.utf8)) }
        found = await SignInElsewhere.find(m.repo)
        XCTAssertNil(found.message)

        // It can't be asked: said without naming a request.
        requests { _ in (503, Data(#"{"error":"unavailable"}"#.utf8)) }
        found = await SignInElsewhere.find(m.repo)
        XCTAssertTrue(found.waiting.isEmpty)
        XCTAssertEqual(found.offered.map(\.id), ["work"])
        XCTAssertTrue(try XCTUnwrap(found.message).contains("Switch account to look for the request"))

        // Nor can the active account: nothing is claimed about it, and switching wouldn't help.
        found.activeAsked = false
        XCTAssertNil(found.message)
        XCTAssertEqual(found.notice, SignInElsewhere.notAsked)
        requests { _ in (503, Data(#"{"error":"unavailable"}"#.utf8)) }
        let inbox = AuthRequestInbox(source: m.repo)
        m.repo.store.update { $0.file.accounts["acc"]?.features = [DeviceLogin.feature] }
        let unanswered = await inbox.refresh()
        XCTAssertFalse(unanswered)
        requests { _ in (200, Data(#"{"requests":[]}"#.utf8)) }
        let answered = await inbox.refresh()
        XCTAssertTrue(answered)
    }
}
