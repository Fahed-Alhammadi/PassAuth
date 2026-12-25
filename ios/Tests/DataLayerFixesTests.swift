import Foundation
import PassAuthCore
@testable import PassAuthKit
import XCTest
@testable import PassAuth

/// Accounts, sessions and Secret Keys on this device against the scripted server: which record a
/// sign-in uses, what is kept and what goes, and what happens when the server doesn't answer.
@MainActor
final class DataLayerFixesTests: XCTestCase {
    private var dir: URL!
    private let password = "correct horse battery staple"
    private let server = "https://fake.passauth.test"
    private let email = "a@example.com"
    private let requestId = "3f6c1a7e-9b2d-4c1a-8f00-000000000001"

    override func setUp() async throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("pa-data-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        ScriptedServer.reset()
    }

    override func tearDown() async throws {
        SecureStore.wipeAll(directory: dir)
        try? FileManager.default.removeItem(at: dir)
        ScriptedServer.reset()
    }

    // MARK: Fixtures

    private struct Fixture {
        let created: NewAccount
        let accountId: String
        let vaultId: String
        let key: VaultKey
        let wrapped: String
        let itemId: String
    }

    private func fixture(secretKey: Bool = false) throws -> Fixture {
        let id = try newId()
        let created = try createAccount(accountId: id, password: password, withSecretKey: secretKey)
        let v = try newId()
        let k = try created.account.newVaultKey(vaultId: v)
        return Fixture(created: created, accountId: id, vaultId: v, key: k.key, wrapped: k.wrapped, itemId: try newId())
    }

    private func sync(_ f: Fixture, revision: Int64 = 3, extra: [String: Any] = [:]) throws -> Data {
        var item = Item.empty(.login, now: 1_700_000_000)
        item.name = "Shop"
        let enc = try f.key.encryptItem(itemJson: ItemCodec.encode(item), id: f.itemId, vaultId: f.vaultId)
        var body: [String: Any] = [
            "vaults": [["id": f.vaultId, "wrapped_key": f.wrapped, "key_kind": "account", "key_epoch": 1, "role": "owner",
                        "meta": try f.key.encryptMeta(vaultId: f.vaultId, metaJson: #"{"name":"Personal"}"#)] as [String: Any]],
            "items": [["id": f.itemId, "vault_id": f.vaultId, "item_key": enc.key, "data": enc.data, "revision": revision] as [String: Any]],
            "revision": revision,
        ]
        body.merge(extra) { _, new in new }
        return try JSONSerialization.data(withJSONObject: body)
    }

    private func repo(_ configure: (inout Stored) -> Void) -> VaultRepository {
        let store = SecureStore(directory: dir, role: .app)
        store.load()
        store.update(configure)
        let repo = VaultRepository(store: store, api: ApiClient(store: store) { $0.protocolClasses = [ScriptedServer.self] }).allowingOlderServers()
        repo.deviceLoginSleep = { _ in }
        return repo
    }

    private func record(_ f: Fixture?, server: String? = nil, accountId: String? = nil) -> AccountData {
        var a = AccountData(server: server ?? self.server, email: email)
        a.bundle = f?.created.bundleJson
        a.accountId = accountId ?? f?.accountId
        return a
    }

    private func signedIn(_ f: Fixture) -> VaultRepository {
        repo { s in
            s.file.accounts["acc"] = self.record(f)
            s.file.activeId = "acc"
            s.secrets.tokens["acc"] = Tokens(access: "A", refresh: "R")
        }
    }

    /// A whole sign-in on the active record (with another device's approval: the only one a fake
    /// server can answer).
    private func signIn(_ repo: VaultRepository, _ f: Fixture, secretKey: String? = nil) async throws {
        let now = Int(Date().timeIntervalSince1970)
        ScriptedServer.answer("POST /api/auth/requests", 200, #"{"id":"\#(requestId)","fingerprint_phrase":"x","expires_at":\#(now + 900)}"#)
        _ = try await repo.beginDeviceLogin(email: email)
        let pub = try XCTUnwrap(ScriptedServer.recorded().last { $0.path == "/api/auth/requests" }?.body["public_key"] as? String)
        let approval = try f.created.account.approveLoginRequest(requesterPublicKey: pub, requestId: requestId, chosenPhrase: try loginPhrase(publicKey: pub), secretKey: secretKey)
        ScriptedServer.answer("GET /api/auth/requests/\(requestId)", 200,
                              #"{"status":"approved","sealed_key":"\#(approval.sealed)","access_token":"A2","refresh_token":"R2","user_id":"\#(f.accountId)","email":"\#(email)","bundle":\#(f.created.bundleJson)}"#)
        _ = try await repo.awaitDeviceLogin()
        try await repo.confirmDeviceLogin(code: approval.code)
    }

    private func logouts() -> [String?] {
        ScriptedServer.recorded().filter { $0.path == "/api/auth/logout" }.map { $0.headers["Authorization"] }
    }

    private func assertFails(_ message: String, _ body: () async throws -> Void) async {
        do {
            try await body()
            XCTFail("expected: \(message)")
        } catch {
            XCTAssertEqual((error as? UserError)?.message ?? errorMessage(error), message)
        }
    }

    // MARK: Secret Keys per server and email

    /// The key an earlier version kept for the email opens the account and becomes its own; the
    /// same email on another server isn't touched by it.
    func testAnEarlierVersionsSecretKeyMovesToTheAccountItOpens() async throws {
        let f = try fixture(secretKey: true)
        let key = try XCTUnwrap(f.created.secretKey)
        ScriptedServer.syncBodies = [try sync(f)]
        let repo = repo { s in
            s.file.accounts["acc"] = self.record(f)
            s.file.accounts["work"] = self.record(nil, server: "https://work.passauth.test", accountId: "other")
            s.file.activeId = "acc"
            s.secrets.tokens["acc"] = Tokens(access: "A", refresh: "R")
            s.secrets.secretKeys[self.email] = key
            s.secrets.secretKeys["https://work.passauth.test|\(self.email)"] = "PA1-WORK"
        }
        XCTAssertTrue(repo.state.secretKeyStored)
        try await repo.unlock(password: password, secretKey: nil)
        XCTAssertEqual(repo.store.get().secrets.secretKeys, ["\(server)|\(email)": key, "https://work.passauth.test|\(email)": "PA1-WORK"])
    }

    /// An earlier version's key that isn't this account's stays: it may be another server's.
    func testAKeyThatOpenedNothingIsNeverDropped() async throws {
        let f = try fixture(secretKey: true)
        let key = try XCTUnwrap(f.created.secretKey)
        let other = try XCTUnwrap(try fixture(secretKey: true).created.secretKey)
        ScriptedServer.syncBodies = [try sync(f)]
        let repo = repo { s in
            s.file.accounts["acc"] = self.record(f)
            s.file.activeId = "acc"
            s.secrets.tokens["acc"] = Tokens(access: "A", refresh: "R")
            s.secrets.secretKeys[self.email] = other
        }
        await assertFails(storedSecretKeyRejectedMessage) { try await repo.unlock(password: password, secretKey: nil) }
        XCTAssertTrue(repo.state.secretKeyRequired)
        XCTAssertFalse(repo.state.secretKeyStored, "every screen shows the Secret Key field now")
        // A wrong typed key replaces nothing.
        await assertFails("Wrong master password or Secret Key.") { try await repo.unlock(password: password, secretKey: other) }
        XCTAssertEqual(repo.store.get().secrets.secretKeys, [email: other])
        // The right one opens the vault, is kept, and the field is gone.
        try await repo.unlock(password: password, secretKey: key)
        XCTAssertTrue(repo.state.secretKeyStored)
        XCTAssertEqual(repo.store.get().secrets.secretKeys, ["\(server)|\(email)": key, email: other])
        // Also checked before an export.
        try await repo.verifyMasterPassword(password)
        await repo.lockActive()
        try await repo.unlock(password: password, secretKey: nil)
    }

    /// An account without a Secret Key isn't told about one.
    func testAWrongPasswordNamesTheSecretKeyOnlyWhenThereIsOne() async throws {
        let f = try fixture(secretKey: false)
        let repo = repo { s in
            s.file.accounts["acc"] = self.record(f)
            s.file.activeId = "acc"
            s.secrets.tokens["acc"] = Tokens(access: "A", refresh: "R")
        }
        await assertFails("Wrong master password.") { try await repo.unlock(password: "wrong", secretKey: nil) }
    }

    /// Signing in with an out-of-date key says so (the field appears); every kept key is tried.
    func testSignInRejectedWithTheKeptKeyAsksForIt() async throws {
        let f = try fixture(secretKey: true)
        let kdf = try XCTUnwrap(try JSON.parse(f.created.bundleJson)["kdf"]).text
        let pre = #"{"account_id":"\#(f.accountId)","secret_key_required":true,"kdf":\#(kdf)}"#
        let old = try XCTUnwrap(try fixture(secretKey: true).created.secretKey)
        let older = try XCTUnwrap(f.created.secretKey)
        let repo = repo { s in
            s.file.accounts["acc"] = AccountData(server: self.server)
            s.file.activeId = "acc"
            s.secrets.secretKeys["\(self.server)|\(self.email)"] = old
            s.secrets.secretKeys[self.email] = older
        }
        ScriptedServer.answer("POST /api/auth/prelogin", 200, pre)
        do {
            _ = try await repo.login(email: email, password: "wrong", secretKey: nil)
            XCTFail("rejected")
        } catch {
            XCTAssertTrue(needsTypedSecretKey(error))
            XCTAssertTrue(errorMessage(error).contains("Secret Key kept on this device"))
        }
        XCTAssertEqual(ScriptedServer.recorded().filter { $0.path == "/api/auth/login/start" }.count, 2)
        ScriptedServer.answer("POST /api/auth/prelogin", 200, pre)
        await assertFails("Wrong email, master password or Secret Key.") { _ = try await repo.login(email: self.email, password: "wrong", secretKey: old) }
        XCTAssertEqual(repo.store.get().secrets.secretKeys.count, 2, "nothing is lost by a failed sign-in")
    }

    // MARK: Which record a sign-in uses

    /// Signing in again through "Add account": the listed record, its waiting changes and its
    /// memory of shared vaults stay, and the session it had ends on the server.
    func testSigningInAgainKeepsTheRecordAndItsWaitingChanges() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try sync(f)]
        let repo = signedIn(f)
        try await repo.unlock(password: password, secretKey: nil)
        repo.networkAvailable = false
        _ = try await repo.createItem(Item(name: "Offline note"), vaultId: nil)
        repo.networkAvailable = nil
        var replaced: [String] = []
        repo.onSessionReplaced = { replaced.append($0) }
        ScriptedServer.config = #"{"name":"PassAuth","api":2,"features":[]}"#
        try await repo.addAccount()
        try await repo.setServer(server)
        let temporary = repo.activeId
        XCTAssertNotEqual(temporary, "acc")

        try await signIn(repo, f)
        XCTAssertEqual(repo.activeId, "acc")
        XCTAssertEqual(Array(repo.store.get().file.accounts.keys), ["acc"], "the temporary record is gone")
        XCTAssertNil(repo.store.get().file.previousId)
        XCTAssertEqual(repo.offlineChanges.map { $0.decodedItem?.name }, ["Offline note"])
        XCTAssertNil(repo.pendingNotice)
        XCTAssertNotNil(repo.vault)
        XCTAssertEqual(repo.store.get().tokens("acc"), Tokens(access: "A2", refresh: "R2"))
        await repo.remoteSignOut?.value
        XCTAssertEqual(logouts(), ["Bearer A"], "only the earlier session ends")
        XCTAssertEqual(replaced, ["acc"])
    }

    /// The server ended the session under an open editor: after signing in again to the same account,
    /// also through "Add account", the unfinished edit is back.
    func testAnUnfinishedEditSurvivesALostSessionAndANewSignIn() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try sync(f)]
        let repo = signedIn(f)
        repo.isApp = true
        let drafts = DraftKeeper()
        repo.onVaultClosing = { [weak repo] id in
            guard let repo else { return }
            drafts.seal(id) { try repo.sealForLock($0, account: id) }
        }
        try await repo.unlock(password: password, secretKey: nil)
        let entry = try XCTUnwrap(repo.vault?.get(f.itemId))
        var typed = entry.item
        typed.login?.password = "typed-in-safari"
        let draft = EditDraft(entry: entry, original: entry.item, item: typed, vaultId: entry.vaultId, newItemId: "new", fromLink: false)
        let editor = UUID()
        drafts.edited(editor, account: "acc", draft)
        ScriptedServer.answer("GET /api/sync/revision", 401, #"{"error":"unauthorized"}"#)
        ScriptedServer.answer("POST /api/auth/refresh", 401, #"{"error":"unauthorized"}"#)
        await repo.refreshIfStale()
        for _ in 0..<100 where drafts.open != nil { try await Task.sleep(for: .milliseconds(20)) }
        XCTAssertNil(drafts.open, "sealed with the vault")
        XCTAssertEqual(repo.state.status, .loggedOut)

        ScriptedServer.config = #"{"name":"PassAuth","api":2,"features":[]}"#
        try await repo.addAccount()
        XCTAssertEqual(repo.store.get().file.previousId, "acc")
        try await repo.setServer(server)
        try await signIn(repo, f)
        XCTAssertEqual(repo.activeId, "acc")
        XCTAssertNil(repo.store.get().file.previousId)
        XCTAssertEqual(drafts.take("acc", open: { try repo.openAfterLock($0) }), .back(draft, editor: editor))
    }

    func testRecordForASignIn() {
        var file = StoredFile()
        file.accounts = ["old": record(nil, accountId: "me"), "new": AccountData(server: server)]
        file.order = ["old", "new"]
        func pick(_ id: String, _ given: String = "new") -> String {
            VaultRepository.recordFor(id, email: "A@example.com", server: server, given: given, file)
        }
        XCTAssertEqual(pick("me"), "old")
        XCTAssertEqual(pick("someone-else"), "new", "the same email with another id is another account")
        file.accounts["old"]?.accountId = nil
        XCTAssertEqual(pick("me"), "old", "a record without an id: by its email")
        file.accounts["old"]?.server = "https://work.passauth.test"
        XCTAssertEqual(pick("me"), "new", "another server is another account")
    }

    /// The account was deleted on the server and made again with the same email: the old record
    /// goes, and the app says that its waiting changes went.
    func testAnotherAccountWithTheSameEmailReplacesTheOldRecord() async throws {
        let old = try fixture(), new = try fixture()
        ScriptedServer.syncBodies = [try sync(old), try sync(new)]
        let repo = signedIn(old)
        try await repo.unlock(password: password, secretKey: nil)
        repo.networkAvailable = false
        _ = try await repo.createItem(Item(name: "Offline note"), vaultId: nil)
        repo.networkAvailable = nil
        ScriptedServer.config = #"{"name":"PassAuth","api":2,"features":[]}"#
        try await repo.addAccount()
        try await repo.setServer(server)
        let id = repo.activeId
        ScriptedServer.syncBodies = [try sync(new)]
        try await signIn(repo, new)
        XCTAssertEqual(repo.activeId, id)
        XCTAssertNil(repo.store.get().file.accounts["acc"])
        XCTAssertEqual(repo.store.readOfflineChanges("acc"), .missing)
        XCTAssertEqual(repo.pendingNotice, OfflineText.otherAccount)
    }

    /// Someone else signs in on a signed-out record: the earlier account's name, picture and copy go.
    func testSomeoneElseOnTheRecordSeesNothingOfTheEarlierAccount() async throws {
        let old = try fixture(), new = try fixture()
        let pictures = dir.appendingPathComponent("avatars")
        AvatarCache(directory: pictures).write("acc", Data([1, 2, 3]))
        let repo = repo { s in
            var a = self.record(old)
            a.name = "Earlier"
            a.avatarSeq = 1
            s.file.accounts["acc"] = a
            s.file.activeId = "acc"
        }
        repo.avatarCache = AvatarCache(directory: pictures)
        await repo.store.writeCacheInBackground("acc", try sync(old))
        XCTAssertNotNil(repo.avatars["acc"])
        ScriptedServer.answer("GET /api/sync", 502, "")
        try await signIn(repo, new)
        XCTAssertNil(repo.avatars["acc"])
        let onDisk1 = await repo.store.readCacheInBackground("acc")
        XCTAssertNil(onDisk1)
        let a = try XCTUnwrap(repo.store.get().file.accounts["acc"])
        XCTAssertEqual(a.name, "")
        XCTAssertNil(a.avatarSeq)
        XCTAssertEqual(a.accountId, new.accountId)
    }

    // MARK: The first sync

    /// A sign-in whose first sync fails says why, and coming back to the app repairs it.
    func testAFailedFirstSyncIsShownAndRepaired() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try sync(f)]
        ScriptedServer.answer("GET /api/sync", 502, "")
        let repo = repo { s in
            s.file.accounts["acc"] = AccountData(server: self.server)
            s.file.activeId = "acc"
        }
        try await signIn(repo, f)
        XCTAssertEqual(repo.state.status, .unlocked)
        XCTAssertNil(repo.vault)
        XCTAssertNotNil(repo.firstSyncError)
        await repo.refreshIfStale()
        XCTAssertEqual(repo.vault?.entries.map(\.item.name), ["Shop"])
        XCTAssertNil(repo.firstSyncError)
        // With the vault there, coming back only asks for the revision.
        let before = ScriptedServer.recorded().filter { $0.path == "/api/sync" }.count
        ScriptedServer.answer("GET /api/sync/revision", 200, #"{"revision":3}"#)
        await repo.refreshIfStale()
        XCTAssertEqual(ScriptedServer.recorded().filter { $0.path == "/api/sync" }.count, before)
    }

    // MARK: Signing out

    /// Sign out clears this device without waiting for a server that doesn't answer.
    func testSignOutForgetsBeforeTheServerAnswers() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try sync(f)]
        let repo = signedIn(f)
        try await repo.unlock(password: password, secretKey: nil)
        ScriptedServer.handler = { r in
            guard r.path == "/api/auth/logout" else { return nil }
            Thread.sleep(forTimeInterval: 1.5)
            return (200, Data("{}".utf8))
        }
        let start = Date()
        await repo.logout()
        XCTAssertLessThan(Date().timeIntervalSince(start), 1)
        XCTAssertNil(repo.store.get().tokens("acc"))
        XCTAssertNil(repo.vault)
        let onDisk2 = await repo.store.readCacheInBackground("acc")
        XCTAssertNil(onDisk2)
        await repo.remoteSignOut?.value
        XCTAssertEqual(logouts(), ["Bearer A"], "the session still ends on the server")
    }

    /// With a second account open whose server doesn't answer, the session of the one signed out of
    /// still ends at once: its tokens are gone here, so nothing could end it later.
    func testSigningOutDoesntWaitForTheNextAccountsServer() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try sync(f)]
        let repo = repo { s in
            s.file.accounts["acc"] = self.record(f)
            s.file.activeId = "acc"
            s.secrets.tokens["acc"] = Tokens(access: "A", refresh: "R")
            var second = AccountData(server: "https://other.passauth.test", email: "second@example.com")
            second.bundle = f.created.bundleJson
            s.file.accounts["second"] = second
            s.secrets.tokens["second"] = Tokens(access: "B", refresh: "RB")
        }
        try await repo.unlock(password: password, secretKey: nil)
        try await repo.switchAccount("second")
        try await repo.unlock(password: password, secretKey: nil)
        try await repo.switchAccount("acc")
        XCTAssertTrue(repo.isUnlocked)
        // The sync that follows an open copy is over.
        try await Task.sleep(for: .milliseconds(500))
        ScriptedServer.delay = ("/api/sync", 3)
        let before = logouts().count
        let start = Date()
        let out = Task { @MainActor in await repo.logout() }
        while logouts().count == before, Date().timeIntervalSince(start) < 5 { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertLessThan(Date().timeIntervalSince(start), 1.5)
        XCTAssertEqual(logouts().last, "Bearer A")
        XCTAssertNil(repo.store.get().tokens("acc"))
        await out.value
        XCTAssertEqual(repo.activeId, "second")
        XCTAssertEqual(logouts().count, before + 1, "ended once")
    }

    nonisolated(unsafe) private static var refreshing = false

    /// The server answers a token refresh slowly; `meanwhile` runs before the answer arrives.
    private func refreshWhile(_ status: Int, _ body: String, _ meanwhile: (SecureStore) -> Void) async -> (SecureStore, lost: Int, ok: Bool) {
        let repo = repo { s in
            s.file.accounts["acc"] = AccountData(server: self.server, email: self.email)
            s.file.activeId = "acc"
            s.secrets.tokens["acc"] = Tokens(access: "A", refresh: "R")
        }
        Self.refreshing = false
        ScriptedServer.handler = { r in
            if r.path == "/api/auth/refresh" {
                DataLayerFixesTests.refreshing = true
                Thread.sleep(forTimeInterval: 0.5)
                return (status, Data(body.utf8))
            }
            if r.path == "/api/account", r.headers["Authorization"] == "Bearer A" { return (401, Data(#"{"error":"unauthorized"}"#.utf8)) }
            return nil
        }
        var lost = 0
        repo.api.onSessionLost = { _ in lost += 1 }
        let call = Task { @MainActor in try await repo.api.call("acc", "/account") }
        for _ in 0..<200 where !Self.refreshing { try? await Task.sleep(for: .milliseconds(5)) }
        meanwhile(repo.store)
        let ok = (try? await call.value) != nil
        return (repo.store, lost, ok)
    }

    /// Signed out while the server renewed the tokens: they aren't written back, and the session ends.
    func testARefreshThatFinishesAfterSignOutWritesNothing() async throws {
        let r = await refreshWhile(200, #"{"access_token":"A9","refresh_token":"R9"}"#) { $0.update { $0.secrets.tokens["acc"] = nil } }
        XCTAssertFalse(r.ok)
        XCTAssertNil(r.0.get().tokens("acc"))
        for _ in 0..<100 where logouts().isEmpty { try await Task.sleep(for: .milliseconds(20)) }
        XCTAssertEqual(logouts(), ["Bearer A9"])
    }

    /// Signed in again meanwhile: the refusal of the old session doesn't end the new one, and the
    /// request goes through with it.
    func testARefusedRefreshNeverSignsOutANewerSession() async {
        let r = await refreshWhile(401, #"{"error":"unauthorized"}"#) { $0.update { $0.secrets.tokens["acc"] = Tokens(access: "NEW", refresh: "NEW-R") } }
        XCTAssertTrue(r.ok)
        XCTAssertEqual(r.lost, 0)
        XCTAssertEqual(r.0.get().tokens("acc"), Tokens(access: "NEW", refresh: "NEW-R"))
    }

    func testARefusedRefreshStillEndsItsOwnSession() async {
        let r = await refreshWhile(401, #"{"error":"unauthorized"}"#) { _ in }
        XCTAssertFalse(r.ok)
        XCTAssertEqual(r.lost, 1)
        XCTAssertNil(r.0.get().tokens("acc"))
    }

    // MARK: Emergency access requests

    /// `/sync` counts the waiting requests; every answer replaces the number, also with 0.
    func testWaitingEmergencyRequestsComeWithTheSync() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try sync(f, extra: ["emergency_waiting": 2]), try sync(f, revision: 4, extra: ["emergency_waiting": 0])]
        let repo = signedIn(f)
        try await repo.unlock(password: password, secretKey: nil)
        XCTAssertEqual(repo.emergencyRequests, 2)
        // Read again on the Emergency access page: one was rejected.
        ScriptedServer.answer("GET /api/emergency-access", 200, grants(["requested", "rejected"]))
        _ = try await repo.emergency.listGrants()
        XCTAssertEqual(repo.emergencyRequests, 1)
        try await repo.sync()
        XCTAssertEqual(repo.emergencyRequests, 0)
        await repo.lockActive()
        XCTAssertEqual(repo.emergencyRequests, 0)
    }

    /// A server that doesn't count them: from the list, only requests for access.
    func testWaitingEmergencyRequestsFromTheListOnOlderServers() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try sync(f)]
        let repo = signedIn(f)
        try await repo.unlock(password: password, secretKey: nil)
        XCTAssertEqual(repo.emergencyRequests, 0)
        ScriptedServer.answer("GET /api/emergency-access", 200, grants(["requested", "accepted", "invited"]))
        _ = try await repo.emergency.listGrants()
        XCTAssertEqual(repo.emergencyRequests, 1)
        await repo.lockActive()
        XCTAssertEqual(repo.emergencyRequests, 0)
    }

    /// Older servers: the list is also read when a failed first sync is repaired, and for an
    /// unlocked account that is switched to (its number went with the vault that was closed).
    func testTheEmergencyListIsReadAfterARepairAndASwitch() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try sync(f)]
        ScriptedServer.config = #"{"name":"PassAuth","api":2,"features":["emergency_access","emergency_vault_keys"]}"#
        let list = Data(grants(["requested"]).utf8)
        ScriptedServer.handler = { $0.path == "/api/emergency-access" ? (200, list) : nil }
        ScriptedServer.answer("GET /api/sync", 502, "")
        let repo = repo { s in
            s.file.accounts["acc"] = AccountData(server: self.server)
            s.file.accounts["other"] = AccountData(server: "https://work.passauth.test", email: self.email)
            s.file.activeId = "acc"
        }
        repo.isApp = true
        try await signIn(repo, f)
        XCTAssertNotNil(repo.firstSyncError)
        XCTAssertEqual(repo.emergencyRequests, 0)
        await repo.refreshIfStale()
        for _ in 0..<200 where repo.emergencyRequests == 0 { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(repo.emergencyRequests, 1)
        try await repo.switchAccount("other")
        XCTAssertEqual(repo.emergencyRequests, 0)
        try await repo.switchAccount("acc")
        for _ in 0..<200 where repo.emergencyRequests == 0 { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(repo.emergencyRequests, 1)
    }

    /// Another device approved, but the address isn't confirmed: the error keeps its code, so the
    /// waiting screen can offer a new link.
    func testAnApprovalForAnUnconfirmedAddressIsRecognised() async throws {
        let repo = repo { s in
            s.file.accounts["acc"] = AccountData(server: self.server)
            s.file.activeId = "acc"
        }
        ScriptedServer.answer("POST /api/auth/requests", 200, #"{"id":"\#(requestId)","fingerprint_phrase":"x","expires_at":\#(Int(Date().timeIntervalSince1970) + 900)}"#)
        _ = try await repo.beginDeviceLogin(email: email)
        ScriptedServer.answer("GET /api/auth/requests/\(requestId)", 403, #"{"error":"email_not_verified","message":"email_not_verified"}"#)
        do {
            _ = try await repo.awaitDeviceLogin()
            XCTFail("refused")
        } catch {
            XCTAssertTrue(isEmailUnconfirmed(error))
            XCTAssertEqual(errorMessage(error), "Confirm your email address first, then sign in.")
        }
    }

    /// iOS has no page to compare a member's new fingerprint: the text says where there is one.
    func testAChangedMemberKeySaysWhereToCompareIt() {
        let text = SharingText.memberKeyChanged("bo@example.com")
        XCTAssertTrue(text.contains("in the web vault or the desktop app, under the vault's members"), text)
    }

    private func grants(_ statuses: [String]) -> String {
        let list = statuses.enumerated().map { i, s in
            #"{"id":"g\#(i)","status":"\#(s)","wait_days":1,"created_at":1,"updated_at":1,"grantor":{"id":"me","email":"me@example.com","name":"Me","public_key":"pk"},"grantee":{"id":"u\#(i)","email":"u@example.com","name":"U","public_key":"pk"}}"#
        }
        return #"{"as_grantor":[\#(list.joined(separator: ","))],"as_grantee":[]}"#
    }

    func testDeltaAnswersReplaceTheNumberOfRequests() throws {
        func answer(_ extra: String) throws -> SyncResponse {
            try DeltaSync.decode(Data(#"{"revision":5,"vaults":[],"items":[]\#(extra)}"#.utf8))
        }
        let full = try XCTUnwrap(SyncMerge.apply(try answer(#","emergency_waiting":3"#), to: nil))
        XCTAssertEqual(full.emergencyWaiting, 3)
        XCTAssertEqual(SyncMerge.apply(try answer(#","delta":true,"emergency_waiting":1"#), to: full)?.emergencyWaiting, 1)
        XCTAssertNil(SyncMerge.apply(try answer(#","delta":true"#), to: full)?.emergencyWaiting, "never kept from the answer before")
        // Something else there never makes the answer unreadable.
        XCTAssertNil(SyncMerge.apply(try answer(#","emergency_waiting":"many""#), to: nil)?.emergencyWaiting)
        XCTAssertNil(SyncMerge.apply(try answer(#","emergency_waiting":-1"#), to: nil)?.emergencyWaiting)
    }

    // MARK: Export, confirmation email

    func testExportSaysWhatItLeavesOut() {
        XCTAssertNil(VaultExport.leftOut(items: 0, vaults: 0))
        XCTAssertEqual(VaultExport.leftOut(items: 1, vaults: 0), "1 item can't be read by this app and isn't in the file.")
        XCTAssertEqual(VaultExport.leftOut(items: 3, vaults: 1),
                       "3 items can't be read by this app and aren't in the file. 1 shared vault didn't pass PassAuth's checks. Its items aren't in the file.")
    }

    /// Items that don't open are counted, trashed ones not (an export never has the trash).
    func testExportCountsUnreadableItems() async throws {
        let f = try fixture()
        var body = try XCTUnwrap(JSONSerialization.jsonObject(with: try sync(f)) as? [String: Any])
        var items = try XCTUnwrap(body["items"] as? [[String: Any]])
        items.append(["id": try newId(), "vault_id": f.vaultId, "item_key": "AAAA", "data": "AAAA", "revision": 3])
        items.append(["id": try newId(), "vault_id": f.vaultId, "item_key": "AAAA", "data": "AAAA", "revision": 3, "deleted_at": 1_700_000_100])
        body["items"] = items
        ScriptedServer.syncBodies = [try JSONSerialization.data(withJSONObject: body)]
        let repo = signedIn(f)
        try await repo.unlock(password: password, secretKey: nil)
        XCTAssertEqual(try repo.itemsJsonForExport().count, 1)
        XCTAssertEqual(repo.exportLeftOut, "1 item can't be read by this app and isn't in the file.")
    }

    func testAsksForANewConfirmationLinkWithoutASession() async throws {
        let repo = repo { s in
            s.file.accounts["acc"] = AccountData(server: self.server)
            s.file.activeId = "acc"
        }
        XCTAssertTrue(isEmailUnconfirmed(ApiError(status: 403, code: "email_not_verified", message: "")))
        XCTAssertFalse(isEmailUnconfirmed(UserError("Confirm your email address first, then sign in.")))
        try await repo.resendConfirmation(email: " a@example.com ")
        let r = try XCTUnwrap(ScriptedServer.recorded().last)
        XCTAssertEqual("\(r.method) \(r.path)", "POST /api/auth/verify-email/resend")
        XCTAssertEqual(r.body["email"] as? String, "a@example.com")
        XCTAssertNil(r.headers["Authorization"])
        ScriptedServer.answer("POST /api/auth/verify-email/resend", 429, "{}", headers: ["Retry-After": "120"])
        do {
            try await repo.resendConfirmation(email: email)
            XCTFail("limited")
        } catch {
            XCTAssertEqual(errorMessage(error), "Too many attempts. Try again in 2 minutes.")
        }
    }
}
