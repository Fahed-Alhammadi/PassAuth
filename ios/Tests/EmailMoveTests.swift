import Foundation
import PassAuthCore
@testable import PassAuthKit
import XCTest
@testable import PassAuth

/// The account's email changed elsewhere (docs/ARCHITECTURE.md "Changing the email address",
/// `adoptEmail`): the record takes the address a live `/sync` names, and what this device keeps
/// under the old one goes along, so no app asks for the Secret Key again. Signing in with either
/// address stays one record.
@MainActor
final class EmailMoveTests: XCTestCase {
    private var dir: URL!
    private let password = "correct horse battery staple"
    private let server = "https://fake.passauth.test"
    private let other = "https://other.passauth.test"
    private let old = "a@example.com", new = "b@new.example"

    override func setUp() async throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("pa-email-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        ScriptedServer.reset()
    }

    override func tearDown() async throws {
        SecureStore.wipeAll(directory: dir)
        try? FileManager.default.removeItem(at: dir)
        ScriptedServer.reset()
    }

    // MARK: The rule (`Stored.adoptEmail`)

    private func stored(_ records: [String: (server: String, email: String)]) -> Stored {
        var s = Stored()
        for (id, r) in records { s.file.accounts[id] = AccountData(server: r.server, email: r.email) }
        s.file.activeId = "acc"
        return s
    }

    private func fill(_ s: inout Stored, _ server: String, _ email: String, _ mark: String) {
        s.secrets.secretKeys["\(server)|\(email)"] = "key-\(mark)"
        s.secrets.rememberTokens["\(server)|\(email)"] = "token-\(mark)"
        s.secrets.setPending(PendingSecretKey(key: "pending-\(mark)", wrapped: mark), server: server, email: email)
    }

    private func assertHas(_ s: Stored, _ server: String, _ email: String, _ mark: String?, line: UInt = #line) {
        let k = "\(server)|\(email)"
        XCTAssertEqual(s.secrets.secretKeys[k], mark.map { "key-\($0)" }, line: line)
        XCTAssertEqual(s.secrets.rememberTokens[k], mark.map { "token-\($0)" }, line: line)
        XCTAssertEqual(s.secrets.pendingSecretKeys?[k]?.key, mark.map { "pending-\($0)" }, line: line)
    }

    func testEverythingKeptUnderTheOldAddressMovesAndReplacesAStaleEntry() {
        var s = stored(["acc": (server, "A@Example.com")])
        fill(&s, server, old, "mine")
        fill(&s, server, new, "stale")
        s.adoptEmail("acc", " B@New.example ")
        XCTAssertEqual(s.file.accounts["acc"]?.email, "B@New.example")
        assertHas(s, server, new, "mine")
        assertHas(s, server, old, nil)
        // Twice changes nothing.
        let once = s
        s.adoptEmail("acc", "B@New.example")
        XCTAssertEqual(s, once)
    }

    func testWithoutAnOldEntryTheOneUnderTheNewAddressStays() {
        var s = stored(["acc": (server, old)])
        fill(&s, server, new, "there")
        s.adoptEmail("acc", new)
        XCTAssertEqual(s.file.accounts["acc"]?.email, new)
        assertHas(s, server, new, "there")
    }

    func testNothingHappensWhileAnotherRecordOnTheSameServerUsesTheNewAddress() {
        var s = stored(["acc": (server, old), "second": (server, "B@new.example")])
        fill(&s, server, old, "mine")
        fill(&s, server, new, "theirs")
        let before = s
        s.adoptEmail("acc", new)
        XCTAssertEqual(s, before)
    }

    /// The same address on another server is no reason to keep the old one: everything is kept per
    /// server, and nothing of the other account changes.
    func testTheSameAddressOnAnotherServerIsNotInTheWay() {
        var s = stored(["acc": (server, old), "second": (other, "B@new.example")])
        fill(&s, server, old, "mine")
        fill(&s, other, new, "theirs")
        s.adoptEmail("acc", new)
        XCTAssertEqual(s.file.accounts["acc"]?.email, new)
        assertHas(s, server, new, "mine")
        assertHas(s, server, old, nil)
        assertHas(s, other, new, "theirs")
        XCTAssertEqual(s.file.accounts["second"]?.email, "B@new.example")
        // Both accounts move to the same new address, one after the other.
        s = stored(["acc": (server, old), "second": (other, old)])
        fill(&s, server, old, "mine")
        fill(&s, other, old, "theirs")
        s.adoptEmail("acc", new)
        s.adoptEmail("second", new)
        assertHas(s, server, new, "mine")
        assertHas(s, other, new, "theirs")
        XCTAssertEqual(s.secrets.secretKeys.count, 2)
        // An account without a Secret Key moves as well.
        s = stored(["acc": (server, old), "second": (other, new)])
        s.secrets.secretKeys["\(other)|\(new)"] = "theirs"
        s.adoptEmail("acc", new)
        XCTAssertEqual(s.file.accounts["acc"]?.email, new)
        XCTAssertEqual(s.secrets.secretKeys, ["\(other)|\(new)": "theirs"])
        XCTAssertNil(s.secrets.secretKey(server: server, email: new))
    }

    /// A Secret Key an earlier version kept by email alone doesn't say whose it is: while one is
    /// involved, an account on any server that uses the new address is still in the way.
    func testAnEarlierVersionsSecretKeyKeepsTheWiderRule() {
        // For the new address: it may be the other account's only one.
        var s = stored(["acc": (server, old), "second": (other, new)])
        fill(&s, server, old, "mine")
        s.secrets.secretKeys[new] = "theirs"
        var before = s
        s.adoptEmail("acc", new)
        XCTAssertEqual(s, before)
        // The other account opened with it: it is its own now, and the address moves.
        s.secrets.keepSecretKey("theirs", server: other, email: new, others: s.others("second"))
        s.adoptEmail("acc", new)
        XCTAssertEqual(s.secrets.secretKeys, ["\(server)|\(new)": "key-mine", "\(other)|\(new)": "theirs"])
        // The only one this account has.
        s = stored(["acc": (server, old), "second": (other, new)])
        s.secrets.secretKeys = [old: "mine", "\(other)|\(new)": "theirs"]
        before = s
        s.adoptEmail("acc", new)
        XCTAssertEqual(s, before)
        s.secrets.keepSecretKey("mine", server: server, email: old, others: s.others("acc"))
        s.adoptEmail("acc", new)
        XCTAssertEqual(s.secrets.secretKeys, ["\(server)|\(new)": "mine", "\(other)|\(new)": "theirs"])
    }

    func testAnEntryAnotherRecordUsesIsKept() {
        // The same account listed twice on one server.
        var s = stored(["acc": (server, old), "second": (server, old)])
        fill(&s, server, old, "mine")
        s.adoptEmail("acc", new)
        assertHas(s, server, new, "mine")
        assertHas(s, server, old, "mine")
        // The same email on two servers: only this server's entries move.
        s = stored(["acc": (server, old), "second": (other, old)])
        fill(&s, server, old, "mine")
        fill(&s, other, old, "theirs")
        s.adoptEmail("acc", new)
        assertHas(s, server, new, "mine")
        assertHas(s, server, old, nil)
        assertHas(s, other, old, "theirs")
        XCTAssertEqual(s.file.accounts["second"]?.email, old)
    }

    /// Versions up to 0.18.1 kept one Secret Key per email, whatever the server.
    func testAnEarlierVersionsSecretKeyMovesToo() {
        var s = stored(["acc": (server, old)])
        s.secrets.secretKeys[old] = "legacy"
        s.adoptEmail("acc", new)
        XCTAssertEqual(s.secrets.secretKeyCandidates(server: server, email: new), ["legacy"])
        // It may be the key of an account on another server that is signed out: it stays until it
        // has opened this one, or is forgotten with it.
        XCTAssertEqual(s.secrets.secretKeys[old], "legacy")
        var opened = s
        opened.secrets.keepSecretKey("legacy", server: server, email: new, others: [])
        XCTAssertEqual(opened.secrets.secretKeys, ["\(server)|\(new)": "legacy"])
        opened = s
        opened.secrets.keepSecretKey("typed", server: server, email: new, others: [])
        XCTAssertEqual(opened.secrets.secretKeys, ["\(server)|\(new)": "typed", old: "legacy"])
        s.secrets.forgetSecretKeyByChoice(server: server, email: new, others: [])
        XCTAssertEqual(s.secrets.secretKeys, [:])
        // Another server's account still needs it.
        s = stored(["acc": (server, old), "second": (other, old)])
        s.secrets.secretKeys[old] = "legacy"
        s.adoptEmail("acc", new)
        XCTAssertEqual(s.secrets.secretKey(server: server, email: new), "legacy")
        XCTAssertEqual(s.secrets.secretKey(server: other, email: old), "legacy")
    }

    /// An older entry goes only with the account it belongs to, and never while another record has
    /// nothing else (the same account on a server that moved to another address).
    func testAnEarlierVersionsSecretKeyOfAnotherServerIsNeverLost() {
        // The other server's account is signed out: no record is left, only its older entry.
        var s = stored(["acc": (server, old)])
        s.secrets.secretKeys = ["\(server)|\(old)": "mine", old: "theirs"]
        var deleted = s
        deleted.forgetSecretsOfDeleted("acc")
        XCTAssertEqual(deleted.secrets.secretKeys, [old: "theirs"])
        s.secrets.forgetSecretKeyByChoice(server: server, email: old, others: [])
        XCTAssertEqual(s.secrets.secretKeys, [old: "theirs"])
        // Two records, one key.
        s = stored(["acc": (server, old), "second": (other, old)])
        s.secrets.secretKeys = [old: "both"]
        s.secrets.keepSecretKey("both", server: server, email: old, others: s.others("acc"))
        XCTAssertEqual(s.secrets.secretKey(server: other, email: old), "both")
        s.secrets.keepSecretKey("both", server: other, email: old, others: s.others("second"))
        XCTAssertEqual(s.secrets.secretKeys, ["\(server)|\(old)": "both", "\(other)|\(old)": "both"])
    }

    /// The account was deleted after its address had moved: nothing of it stays, and the same email
    /// on another server keeps what is its own.
    func testDeletingTheAccountForgetsWhatIsUnderItsPresentAddress() {
        var s = stored(["acc": (server, old), "second": (other, "c@example.com")])
        fill(&s, server, old, "mine")
        s.adoptEmail("acc", new)
        s.file.accounts["second"]?.email = new
        fill(&s, other, new, "theirs")
        s.secrets.secretKeys[new] = "from before"
        s.forgetSecretsOfDeleted("acc")
        assertHas(s, server, new, nil)
        assertHas(s, server, old, nil)
        assertHas(s, other, new, "theirs")
        XCTAssertEqual(s.secrets.secretKeys[new], "from before", "the other account may need it")
        s.file.accounts["second"] = nil
        s.forgetSecretsOfDeleted("acc")
        XCTAssertNil(s.secrets.secretKeys[new])
    }

    // MARK: Through the repository

    private struct Fixture {
        let id: String
        let created: NewAccount
        let vault: [String: Any]
        var key: String { created.secretKey ?? "" }
    }

    private func fixture() throws -> Fixture {
        let id = try newId()
        let created = try createAccount(accountId: id, password: password, withSecretKey: true)
        let vid = try newId()
        let k = try created.account.newVaultKey(vaultId: vid)
        return Fixture(id: id, created: created, vault: ["id": vid, "wrapped_key": k.wrapped, "key_kind": "account", "key_epoch": 1, "role": "owner",
                                                         "meta": try k.key.encryptMeta(vaultId: vid, metaJson: #"{"name":"Personal"}"#)])
    }

    private func syncBody(_ f: Fixture, email: String, userId: String? = nil, revision: Int = 5) throws -> Data {
        try JSONSerialization.data(withJSONObject: [
            "user": ["id": userId ?? f.id, "email": email, "name": "Alex"], "vaults": [f.vault], "items": [], "revision": revision,
            "bundle": try JSONSerialization.jsonObject(with: Data(f.created.bundleJson.utf8)),
        ] as [String: Any])
    }

    private func repo(_ f: Fixture, _ configure: (inout Stored) -> Void = { _ in }) -> VaultRepository {
        let store = SecureStore(directory: dir, role: .app)
        store.load()
        store.update { s in
            var acc = AccountData(server: server, email: old)
            acc.bundle = f.created.bundleJson
            acc.accountId = f.id
            s.file.accounts["acc"] = acc
            s.file.activeId = "acc"
            s.secrets.tokens["acc"] = Tokens(access: "A", refresh: "R")
            s.secrets.secretKeys["\(server)|\(old)"] = f.key
            s.secrets.rememberTokens["\(server)|\(old)"] = "REM"
            configure(&s)
        }
        let repo = VaultRepository(store: store, api: ApiClient(store: store) { $0.protocolClasses = [ScriptedServer.self] }).allowingOlderServers()
        repo.isApp = true
        repo.deviceLoginSleep = { _ in }
        return repo
    }

    private func email(_ r: VaultRepository) -> String? { r.store.get().file.accounts["acc"]?.email }

    func testALiveSyncMovesTheAddressAndTheNextUnlockFindsTheSecretKey() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f, email: new)]
        let repo = repo(f)
        try await repo.unlock(password: password, secretKey: nil)
        XCTAssertEqual(repo.state.email, new)
        XCTAssertEqual(repo.store.get().secrets.secretKeys, ["\(server)|\(new)": f.key])
        XCTAssertEqual(repo.store.get().secrets.rememberTokens, ["\(server)|\(new)": "REM"])
        await repo.lockActive()
        XCTAssertTrue(repo.state.secretKeyStored)
        try await repo.unlock(password: password, secretKey: nil)
        XCTAssertTrue(repo.isUnlocked)
        XCTAssertEqual(repo.store.get().secrets.secretKeys, ["\(server)|\(new)": f.key], "nothing left under the old name")
        try await repo.verifyMasterPassword(password)
        XCTAssertEqual(repo.store.get().secrets.secretKeys, ["\(server)|\(new)": f.key])
    }

    func testAnotherAccountsAnswerTheOfflineCopyAndALockedPhoneMoveNothing() async throws {
        let f = try fixture()
        // An answer that names no account, or another one.
        for id in ["", try newId()] {
            ScriptedServer.syncBodies = [try syncBody(f, email: new, userId: id)]
            let repo = repo(f)
            try? await repo.unlock(password: password, secretKey: nil)
            XCTAssertEqual(email(repo), old, "user id \(id)")
            await repo.logout()
        }
        // Background App Refresh while locked: kept for the unlock, the address stays.
        ScriptedServer.syncBodies = [try syncBody(f, email: new, revision: 9)]
        let repo = repo(f)
        try await repo.refreshCacheLocked(accountId: "acc")
        XCTAssertTrue(repo.store.hasRefreshed("acc"))
        XCTAssertEqual(email(repo), old)
        // The stored copy names the new address and the server can't be reached.
        await repo.store.writeCacheInBackground("acc", try XCTUnwrap(SyncSnapshot.decode(try syncBody(f, email: new))).encoded())
        for _ in 0..<20 { ScriptedServer.answer("GET /api/sync", 503, "{}") }
        try await repo.unlock(password: password, secretKey: nil)
        for _ in 0..<100 where repo.vault?.offline != true { try await Task.sleep(for: .milliseconds(20)) }
        XCTAssertEqual(repo.vault?.offline, true)
        XCTAssertEqual(email(repo), old, "an offline copy never moves it")
        XCTAssertEqual(repo.store.get().secrets.secretKeys, ["\(server)|\(old)": f.key])
    }

    /// The new address reaches the Emergency Kit offered for a key whose change got no answer.
    func testARecoveredSecretKeyNamesTheNewAddress() async throws {
        let f = try fixture()
        let wrapped = try JSON.parse(f.created.bundleJson).str("wrapped_account_key")
        ScriptedServer.syncBodies = [try syncBody(f, email: new)]
        let repo = repo(f) { $0.secrets.setPending(PendingSecretKey(key: f.key, wrapped: wrapped), server: self.server, email: self.old) }
        try await repo.unlock(password: password, secretKey: nil)
        XCTAssertEqual(repo.recoveredSecretKey?.key, f.key)
        XCTAssertEqual(repo.recoveredSecretKey?.email, new)
        XCTAssertEqual(repo.store.get().secrets.pendingSecretKeys?["\(server)|\(new)"]?.key, f.key, "still not confirmed as saved")
        repo.secretKeySaved(f.key)
        XCTAssertNil(repo.store.get().secrets.pendingSecretKeys)
    }

    // MARK: Signing in with either address

    /// What a password sign-in does once the core opened the account (`login` keeps the Secret Key
    /// under the address typed; the server answers with that address), without the OPAQUE rounds a
    /// scripted server can't answer.
    private func signIn(_ repo: VaultRepository, _ f: Fixture, typed: String, given: String = "acc", token: String? = nil) async throws {
        repo.store.update { $0.secrets.keepSecretKey(f.key, server: self.server, email: typed, others: []) }
        var answer: [String: JSON] = ["email": .string(typed), "access_token": "A2", "refresh_token": "R2", "bundle": try JSON.parse(f.created.bundleJson)]
        if let token {
            answer["remember_token"] = .string(token)
            repo.store.update { $0.secrets.rememberTokens["\(self.server)|\(typed)"] = token }
        }
        repo.finishSession(given, account: f.created.account, .object(answer), newKey: true)
        await repo.firstSync()
    }

    func testSigningInWithTheOldAddressFindsTheSecretKeyAfterALock() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f, email: new)]
        let repo = repo(f) { s in
            // Signed out before; the record already had the new address.
            s.secrets = Secrets()
            s.file.accounts["acc"]?.email = self.new
            s.file.accounts["acc"]?.bundle = nil
        }
        try await signIn(repo, f, typed: old)
        XCTAssertEqual(email(repo), new)
        await repo.lockActive()
        try await repo.unlock(password: password, secretKey: nil)
        XCTAssertTrue(repo.isUnlocked)
        XCTAssertEqual(repo.store.get().secrets.secretKeys, ["\(server)|\(new)": f.key])
    }

    func testSigningInWithTheNewAddressLeavesOneRecordAndNothingUnderTheOldOne() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f, email: new)]
        // "Add account" while the account is listed (twice, from before) under its old address.
        let repo = repo(f) { s in
            s.secrets.secretKeys["\(self.server)|\(self.old)"] = "outdated"
            var twin = s.file.accounts["acc"] ?? AccountData()
            twin.email = "c@older.example"
            s.file.accounts["twin"] = twin
            s.secrets.secretKeys["\(self.server)|c@older.example"] = "outdated too"
            s.file.accounts["added"] = AccountData(server: self.server)
            s.file.activeId = "added"
        }
        try await signIn(repo, f, typed: new, given: "added", token: "FRESH")
        let s = repo.store.get()
        XCTAssertEqual(s.file.accounts.count, 1)
        XCTAssertEqual(s.active?.email, new)
        XCTAssertEqual(s.secrets.secretKeys, ["\(server)|\(new)": f.key], "the key that just worked, not an outdated one")
        XCTAssertEqual(s.secrets.rememberTokens, ["\(server)|\(new)": "FRESH"], "the token that came with this sign-in")
        XCTAssertTrue(repo.isUnlocked)
    }

    /// A second record of the account with changes that wait to be sent isn't dropped with them.
    func testASecondRecordWithWaitingChangesStays() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f, email: new)]
        let repo = repo(f) { s in
            var twin = s.file.accounts["acc"] ?? AccountData()
            twin.email = "c@older.example"
            s.file.accounts["twin"] = twin
        }
        try repo.store.updateOfflineChanges("twin") { _ in "sealed" }
        try await signIn(repo, f, typed: new)
        XCTAssertEqual(repo.store.get().file.accounts.keys.sorted(), ["acc", "twin"])
        XCTAssertNotEqual(repo.store.readOfflineChanges("twin"), .missing)
    }

    /// Another account's record is not this one's: its entries stay where they are.
    func testAnotherAccountsRecordKeepsItsEntries() async throws {
        let f = try fixture(), g = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f, email: new)]
        let repo = repo(g) { s in
            s.file.accounts["added"] = AccountData(server: self.server)
            s.file.activeId = "added"
        }
        try await signIn(repo, f, typed: new, given: "added")
        let s = repo.store.get()
        XCTAssertEqual(s.file.accounts.count, 2)
        XCTAssertEqual(s.secrets.secretKeys, ["\(server)|\(old)": g.key, "\(server)|\(new)": f.key])
        XCTAssertEqual(s.secrets.rememberTokens, ["\(server)|\(old)": "REM"])
    }

    /// Another device approved the sign-in and had no Secret Key to send: the one this phone keeps
    /// under the old address is found again.
    func testASignInAnotherDeviceApprovedMovesTheKeptSecretKey() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f, email: new)]
        let repo = repo(f) { $0.secrets.tokens["acc"] = nil }
        let code = try await approvedSignIn(repo, f)
        try await repo.confirmDeviceLogin(code: code)
        XCTAssertEqual(repo.store.get().secrets.secretKeys, ["\(server)|\(new)": f.key])
        XCTAssertEqual(repo.store.get().secrets.rememberTokens, ["\(server)|\(new)": "REM"])
        await repo.lockActive()
        try await repo.unlock(password: password, secretKey: nil)
        XCTAssertTrue(repo.isUnlocked)
    }

    /// Asks to sign in to the new address and has another device approve it without a Secret Key;
    /// returns the code to confirm.
    private func approvedSignIn(_ repo: VaultRepository, _ f: Fixture) async throws -> String {
        let requestId = "3f6c1a7e-9b2d-4c1a-8f00-000000000001"
        ScriptedServer.answer("POST /api/auth/requests", 200, #"{"id":"\#(requestId)","expires_at":\#(Int(Date().timeIntervalSince1970) + 900)}"#)
        _ = try await repo.beginDeviceLogin(email: new)
        let pub = try XCTUnwrap(ScriptedServer.recorded().first { $0.path == "/api/auth/requests" }?.body["public_key"] as? String)
        let approval = try f.created.account.approveLoginRequest(requesterPublicKey: pub, requestId: requestId, chosenPhrase: try loginPhrase(publicKey: pub),
                                                                 secretKey: nil)
        ScriptedServer.answer("GET /api/auth/requests/\(requestId)", 200,
                              #"{"status":"approved","sealed_key":"\#(approval.sealed)","access_token":"A2","refresh_token":"R2","remember_token":null,"#
                                  + #""user_id":"\#(f.id)","email":"\#(new)","bundle":\#(f.created.bundleJson)}"#)
        _ = try await repo.awaitDeviceLogin()
        return approval.code
    }

    // MARK: Leaving the app while a sign-in or an unlock is under way

    /// "Lock after: Immediately": the app leaves the screen before the account is open. It must end
    /// locked, not open for whoever takes the phone next.
    func testLeavingDuringASignInOrUnlockLocks() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f, email: new)]
        let repo = repo(f) {
            $0.secrets.tokens["acc"] = nil
            $0.file.settings.vaultTimeout = .immediately
        }
        let locks = LockManager(repo: repo)
        /// Leaves as soon as `work` has begun, and comes back when it is done.
        func leaving(_ what: String, _ work: @escaping @MainActor () async throws -> Void) async throws {
            let running = Task { @MainActor in try await work() }
            for _ in 0..<200 where !repo.isOpening { await Task.yield() }
            XCTAssertTrue(repo.isOpening, what)
            XCTAssertFalse(repo.anyUnlocked, what)
            locks.scenePhaseChanged(.background)
            _ = try? await running.value
            for _ in 0..<250 where repo.anyUnlocked { try await Task.sleep(for: .milliseconds(20)) }
            XCTAssertFalse(repo.anyUnlocked, what)
            XCTAssertFalse(repo.isOpening, what)
            locks.scenePhaseChanged(.active)
        }
        let code = try await approvedSignIn(repo, f)
        try await leaving("sign-in") { try await repo.confirmDeviceLogin(code: code) }
        XCTAssertEqual(repo.state.status, .locked, "signed in, and locked")
        try await leaving("unlock") { try await repo.unlock(password: self.password, secretKey: nil) }
        XCTAssertEqual(repo.state.status, .locked)
        // A password sign-in counts from its first request on, and so does its second step.
        ScriptedServer.answer("POST /api/auth/prelogin", 401, "{}")
        try await leaving("password sign-in") { _ = try await repo.login(email: "x@example.com", password: "p", secretKey: nil) }
        ScriptedServer.answer("POST /api/auth/2fa/verify", 401, "{}")
        try await leaving("second step") { try await repo.verifyTwoFactor(token: "T", provider: "totp", code: "1", remember: false) }
        // On screen, it stays open.
        try await repo.unlock(password: password, secretKey: nil)
        XCTAssertTrue(repo.anyUnlocked)
    }

    /// The time was up while the phone was away, then Face ID opens the vault: its prompt makes the
    /// app inactive and active again, before or after the vault is open, and nobody touched the screen.
    func testTheTimeStartsAgainWithAnUnlock() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f, email: old)]
        for action in [TimeoutAction.lock, .logout] {
            for early in [true, false] {
                let what = "\(action), active again before the vault is open \(early)"
                let repo = repo(f) {
                    $0.file.settings.vaultTimeout = .min15
                    $0.file.settings.timeoutAction = action
                }
                try await repo.unlock(password: password, secretKey: nil)
                await repo.lockActive()
                repo.store.updateAccount("acc") { $0.biometric = true }
                let clock = Clock()
                let locks = LockManager(repo: repo, now: { clock.now })
                func pass(_ minutes: UInt64) { clock.now += minutes * 60_000_000_000 }
                let bytes = f.created.account.toSessionBytes()
                repo.askBiometrics = { _, _, _ in
                    await MainActor.run {
                        // The prompt is up: the time has been over for long.
                        locks.scenePhaseChanged(.inactive)
                        if early { locks.scenePhaseChanged(.active) }
                    }
                    return .ok(bytes)
                }
                pass(20)
                locks.scenePhaseChanged(.active)
                let opened = try await repo.unlockWithBiometric(reason: "x")
                XCTAssertTrue(opened, what)
                locks.scenePhaseChanged(.active)
                try await Task.sleep(for: .milliseconds(200))
                XCTAssertTrue(repo.isUnlocked, what)
                XCTAssertNotNil(repo.store.get().tokens("acc"), what)

                // The time still counts from there.
                pass(16)
                locks.scenePhaseChanged(.active)
                for _ in 0..<100 where repo.anyUnlocked { try await Task.sleep(for: .milliseconds(20)) }
                XCTAssertFalse(repo.anyUnlocked, what)
                if action == .logout { continue }

                // The same for the master password, whose time also was up.
                try await repo.unlock(password: password, secretKey: nil)
                locks.scenePhaseChanged(.active)
                try await Task.sleep(for: .milliseconds(200))
                XCTAssertTrue(repo.isUnlocked, what)

                // Left alone for the whole time while an unlock was going on: it ends locked.
                await repo.lockActive()
                let running = Task { @MainActor in try await repo.unlock(password: self.password, secretKey: nil) }
                for _ in 0..<200 where !repo.isOpening { await Task.yield() }
                pass(16)
                locks.scenePhaseChanged(.active)
                _ = try? await running.value
                for _ in 0..<100 where repo.anyUnlocked { try await Task.sleep(for: .milliseconds(20)) }
                XCTAssertFalse(repo.anyUnlocked, what)
            }
        }
    }

    @MainActor private final class Clock { var now: UInt64 = 1_000_000_000_000 }

    // MARK: Signing out and the Secret Key

    func testSignOutKeepsTheSecretKeyUnlessTheUserHasItForgotten() async throws {
        let f = try fixture()
        ScriptedServer.syncBodies = [try syncBody(f, email: old)]
        var repo = repo(f)
        try await repo.unlock(password: password, secretKey: nil)
        XCTAssertEqual(repo.secretKeyAtSignOut, .kept)
        await repo.logout()
        XCTAssertEqual(repo.store.get().secrets.secretKeys, ["\(server)|\(old)": f.key], "off by default")
        // Signed out by "When time is up": nobody was there to answer.
        repo = self.repo(f)
        await repo.logoutAll()
        XCTAssertEqual(repo.store.get().secrets.secretKeys, ["\(server)|\(old)": f.key])

        repo = self.repo(f) { $0.secrets.secretKeys[self.old] = f.key }
        await repo.logout(forgetSecretKey: true)
        XCTAssertEqual(repo.store.get().secrets.secretKeys, [:], "an earlier version's entry too")
        XCTAssertFalse(repo.state.secretKeyStored)
        XCTAssertEqual(repo.secretKeyAtSignOut, .none, "nothing to ask when none is kept")
    }

    func testANewSecretKeyNeverConfirmedAsSavedIsntForgotten() async throws {
        let f = try fixture()
        let repo = repo(f) { $0.secrets.setPending(PendingSecretKey(key: "NEW", wrapped: "w"), server: self.server, email: self.old) }
        XCTAssertEqual(repo.secretKeyAtSignOut, .unsaved)
        // Even if a screen from a moment ago still asks for it.
        await repo.logout(forgetSecretKey: true)
        XCTAssertEqual(repo.store.get().secrets.secretKeys, ["\(server)|\(old)": f.key])
        XCTAssertEqual(repo.store.get().secrets.pendingSecretKeys?["\(server)|\(old)"]?.key, "NEW")
        // Confirmed as saved: it can go.
        repo.secretKeySaved("NEW")
        XCTAssertEqual(repo.secretKeyAtSignOut, .kept)
    }

    func testForgettingLeavesEveryOtherAccountsKey() async throws {
        let f = try fixture()
        // The same email on another server.
        var repo = repo(f) { s in
            s.file.accounts["second"] = AccountData(server: self.other, email: self.old)
            s.secrets.secretKeys["\(self.other)|\(self.old)"] = "theirs"
            s.secrets.secretKeys[self.old] = "from before"
        }
        await repo.logout(only: "acc", forgetSecretKey: true)
        // The older entry has another key than this account: it is one of an account signed out of.
        XCTAssertEqual(repo.store.get().secrets.secretKeys, ["\(other)|\(old)": "theirs", old: "from before"])
        // Both only have the one entry a version up to 0.18.1 kept: forgotten here, kept for the other.
        SecureStore.wipeAll(directory: dir)
        repo = self.repo(f) { s in
            s.file.accounts["second"] = AccountData(server: self.other, email: self.old)
            s.secrets.secretKeys = [self.old: "both"]
        }
        XCTAssertEqual(repo.secretKeyAtSignOut, .kept)
        await repo.logout(only: "acc", forgetSecretKey: true)
        XCTAssertEqual(repo.store.get().secrets.secretKeys, ["\(other)|\(old)": "both"])
        // Another record of the same account: its key stays, so it isn't offered.
        SecureStore.wipeAll(directory: dir)
        repo = self.repo(f) { $0.file.accounts["second"] = AccountData(server: self.server, email: self.old) }
        XCTAssertEqual(repo.secretKeyAtSignOut, .none)
        await repo.logout(only: "acc", forgetSecretKey: true)
        XCTAssertEqual(repo.store.get().secrets.secretKeys, ["\(server)|\(old)": f.key])
    }
}
