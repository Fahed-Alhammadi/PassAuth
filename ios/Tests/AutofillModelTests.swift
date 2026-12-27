import AuthenticationServices
import Foundation
import PassAuthCore
@testable import PassAuthKit
import XCTest

/// Records what the system was answered.
private final class RecordingContext: ASCredentialProviderExtensionContext, @unchecked Sendable {
    var password: ASPasswordCredential?
    var assertion: ASPasskeyAssertionCredential?
    var registration: ASPasskeyRegistrationCredential?
    var cancelled: (any Error)?

    override func completeRequest(withSelectedCredential credential: ASPasswordCredential, completionHandler: ((Bool) -> Void)? = nil) { password = credential }
    override func completeAssertionRequest(using credential: ASPasskeyAssertionCredential, completionHandler: ((Bool) -> Void)? = nil) { assertion = credential }
    override func completeRegistrationRequest(using credential: ASPasskeyRegistrationCredential, completionHandler: ((Bool) -> Void)? = nil) { registration = credential }
    override func cancelRequest(withError error: any Error) { cancelled = error }
}

/// The AutoFill extension's flow (`ios/AutoFill/AutofillModel.swift`, compiled into this target)
/// against a scripted server.
@MainActor
final class AutofillModelTests: XCTestCase {
    private var dir: URL!
    private let password = "correct horse battery staple"
    private let page = "https://shop.example.com/login"

    override func setUp() async throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("pa-autofill-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        ScriptedServer.reset()
    }

    override func tearDown() async throws {
        SecureStore.wipeAll(directory: dir)
        try? FileManager.default.removeItem(at: dir)
        ScriptedServer.reset()
    }

    private final class World: @unchecked Sendable {
        let created: NewAccount
        let vaultId: String
        let key: VaultKey
        let wrapped: String
        /// Item rows as the server lists them.
        var rows: [[String: Any]] = []
        var revision = 5

        init(password: String) throws {
            created = try createAccount(accountId: try newId(), password: password, withSecretKey: false)
            vaultId = try newId()
            let k = try created.account.newVaultKey(vaultId: vaultId)
            key = k.key
            wrapped = k.wrapped
        }

        func add(_ item: Item, id: String) throws {
            let enc = try key.encryptItem(itemJson: ItemCodec.encode(item), id: id, vaultId: vaultId)
            rows.removeAll { $0["id"] as? String == id }
            rows.append(["id": id, "vault_id": vaultId, "item_key": enc.key, "data": enc.data, "revision": revision, "deleted_at": NSNull()])
        }

        func sync() throws -> Data {
            let vault: [String: Any] = ["id": vaultId, "wrapped_key": wrapped, "key_kind": "account", "key_epoch": 1,
                                        "meta": try key.encryptMeta(vaultId: vaultId, metaJson: #"{"name":"Personal"}"#), "role": "owner"]
            return try JSONSerialization.data(withJSONObject: ["vaults": [vault], "items": rows, "revision": revision] as [String: Any])
        }
    }

    private func login(_ name: String, url: String, user: String = "alice", passkey: Passkey? = nil) -> Item {
        var item = Item.empty(.login, now: 1_700_000_000)
        item.name = name
        item.login?.username = user
        item.login?.password = "pw-1"
        item.login?.urls = [LoginUrl(url: url, match: .default)]
        item.login?.passkeys = passkey.map { [$0] } ?? []
        return item
    }

    private func world() throws -> World {
        let w = try World(password: password)
        try w.add(login("Shop", url: "https://shop.example.com"), id: try newId())
        ScriptedServer.syncBodies = [try w.sync()]
        return w
    }

    private func model(_ w: World, _ request: AutofillRequest, asksToUnlock: Bool = true) async throws -> (AutofillModel, RecordingContext) {
        let store = SecureStore(directory: dir, role: .app)
        store.load()
        store.update { s in
            var acc = AccountData(server: "https://fake.passauth.test", email: "a@example.com")
            acc.bundle = w.created.bundleJson
            s.file.accounts["acc"] = acc
            s.file.activeId = "acc"
            s.secrets.tokens["acc"] = Tokens(access: "A", refresh: "R")
        }
        let repo = VaultRepository(store: store, api: ApiClient(store: store) { $0.protocolClasses = [ScriptedServer.self] }).allowingOlderServers()
        repo.identities.sink = { _ in }
        repo.queuesOffline = false
        let model = AutofillModel(request: request, repo: repo)
        let context = RecordingContext()
        model.context = context
        await model.start()
        if asksToUnlock { XCTAssertEqual(model.screen, .unlock) }
        return (model, context)
    }

    /// A vault that doesn't fit in what iOS gives AutoFill is said before the unlock, instead of the
    /// extension disappearing during it.
    func testAVaultTooLargeForAutofillSaysSo() async throws {
        let w = try world()
        let (first, _) = try await model(w, .list(pages: [page], passkey: nil))
        try await unlock(first)
        first.repo.preferCache = true
        await first.repo.lockActive()
        first.repo.availableMemory = { 12 << 20 }
        await first.start()
        XCTAssertEqual(first.screen, .unlock, "a small vault fits")
        first.repo.availableMemory = { 1 << 20 }
        await first.start()
        XCTAssertEqual(first.screen, .message(title: "Your vault is too large for AutoFill",
                                              body: "It needs more memory than iOS gives AutoFill. Open PassAuth and copy what you need from there."))
    }

    private func unlock(_ m: AutofillModel) async throws {
        m.unlock(password: password, secretKey: "")
        try await until("unlocked") { m.screen != .unlock && !m.busy }
    }

    private func until(_ what: String, _ check: @MainActor () -> Bool) async throws {
        for _ in 0..<400 {
            if check() { return }
            try await Task.sleep(for: .milliseconds(20))
        }
        XCTFail("timed out waiting for: \(what)")
    }

    // MARK: The session ended

    private func refuseSession() {
        ScriptedServer.answer("GET /api/sync/revision", 401, #"{"error":"unauthorized"}"#)
        ScriptedServer.answer("POST /api/auth/refresh", 401, #"{"error":"unauthorized"}"#)
    }

    /// The server refuses the refresh while the list is shown: the sheet says that the session
    /// ended instead of showing an empty list with "No login saved for this site".
    func testEndedSessionIsSaidInsteadOfAnEmptyList() async throws {
        let (m, _) = try await model(try world(), .list(pages: [page], passkey: nil))
        refuseSession()
        try await unlock(m)
        try await until("the ended session is shown") { m.screen != .list }
        guard case .message(let title, let body) = m.screen else { return XCTFail("\(m.screen)") }
        XCTAssertEqual(title, "Your session ended")
        XCTAssertEqual(body, "Open the PassAuth app and sign in again.")
    }

    func testEndedSessionOnTheSaveSheet() async throws {
        let info = SaveInfo(page: page, username: "bob", password: "pw-2", event: .userInitiated)
        let (m, _) = try await model(try world(), .save(info))
        refuseSession()
        try await unlock(m)
        try await until("the ended session is shown") { m.screen != .confirmSave }
        guard case .message = m.screen else { return XCTFail("\(m.screen)") }
    }

    /// The session ended while a passkey was being used (busy: nothing is said then). When that
    /// didn't answer the request, the sheet says it instead of going back to a list without logins.
    func testEndedSessionIsSaidAfterAPasskeyThatCouldNotBeUsed() async throws {
        let made = try passkeyCreate(rpId: "shop.example.com")
        var p = PasskeyLogic.record(rpId: "shop.example.com", userName: "alice", userHandle: Data("u1".utf8), created: made, now: 1_700_000_000)
        p.privateKey = "*"
        let w = try World(password: password)
        try w.add(login("Shop", url: "https://shop.example.com", passkey: p), id: try newId())
        ScriptedServer.syncBodies = [try w.sync()]
        let query = PasskeyQuery(rpId: "shop.example.com", allowed: [], clientDataHash: Data(repeating: 7, count: 32))
        let (m, context) = try await model(w, .list(pages: [page], passkey: query))
        refuseSession()
        ScriptedServer.delay = (path: "/api/sync/revision", seconds: 0.5)
        try await unlock(m)
        let (e, found) = try XCTUnwrap(m.passkeyChoices.first)
        m.busy = true
        try await until("the check ended") { m.checkedServer }
        XCTAssertEqual(m.screen, .list, "not in the middle of an action")
        m.busy = false
        m.pickPasskey(e, found)
        try await until("the passkey was tried") { !m.busy }
        guard case .message(let title, _) = m.screen else { return XCTFail("\(m.screen)") }
        XCTAssertEqual(title, "Your session ended")
        XCTAssertNil(context.assertion)
    }

    /// The copy on the device is only called that once the server didn't answer.
    func testDeviceCopyIsSaidOnlyAfterTheCheckFailed() async throws {
        let w = try world()
        let (m, _) = try await model(w, .list(pages: [page], passkey: nil))
        try await unlock(m)
        XCTAssertEqual(m.suggestions.map(\.item.name), ["Shop"])
        try await until("checked") { m.checkedServer }
        XCTAssertFalse(m.showsDeviceCopy)

        let (offline, _) = try await model(w, .list(pages: [page], passkey: nil))
        offline.repo.preferCache = true
        for _ in 0..<4 { ScriptedServer.answer("GET /api/sync/revision", 503, "") }
        offline.unlock(password: password, secretKey: "")
        try await until("listed") { offline.screen == .list }
        XCTAssertTrue(offline.repo.vault?.offline == true)
        if !offline.checkedServer { XCTAssertFalse(offline.showsDeviceCopy) }
        try await until("checked") { offline.checkedServer }
        XCTAssertTrue(offline.showsDeviceCopy)
    }

    // MARK: Several accounts

    func testNamesTheAccountOnlyWhenThereAreSeveral() async throws {
        let (m, _) = try await model(try world(), .list(pages: ["https://other.example.org/"], passkey: nil))
        XCTAssertNil(m.accountNote)
        XCTAssertFalse(m.noMatchText.contains("a@example.com"))
        m.repo.store.update { s in
            s.file.accounts["work"] = AccountData(server: "https://work.passauth.test", email: "w@example.com")
        }
        XCTAssertEqual(m.accountNote, "Logins of a@example.com. To use another account, switch to it in the PassAuth app.")
        XCTAssertTrue(m.noMatchText.hasPrefix("No login saved for this site in a@example.com."))
    }

    // MARK: Passkeys

    private func identity(user: String = "alice", credential: Data = Data()) -> ASPasskeyCredentialIdentity {
        ASPasskeyCredentialIdentity(relyingPartyIdentifier: "shop.example.com", userName: user, credentialID: credential, userHandle: Data("u1".utf8), recordIdentifier: nil)
    }

    private func registration() -> AutofillRequest {
        .registerPasskey(ASPasskeyCredentialRequest(credentialIdentity: identity(), clientDataHash: Data(repeating: 7, count: 32),
                                                    userVerificationPreference: .required, supportedAlgorithms: [ASCOSEAlgorithmIdentifier.ES256]))
    }

    private func posts() -> [ScriptedServer.Request] {
        ScriptedServer.recorded().filter { $0.method == "POST" && $0.path == "/api/items" }
    }

    /// The browser extension's own unlock passkey: refused before anything is unlocked, with the right place to save it.
    func testThePasskeyThatUnlocksPassAuthIsNotKeptInPassAuth() async throws {
        let id = ASPasskeyCredentialIdentity(relyingPartyIdentifier: "chrome-extension://abcdefghijklmnop", userName: "PassAuth quick unlock",
                                             credentialID: Data(), userHandle: Data("u1".utf8), recordIdentifier: nil)
        let (m, context) = try await model(try World(password: password), .registerPasskey(
            ASPasskeyCredentialRequest(credentialIdentity: id, clientDataHash: Data(repeating: 7, count: 32), userVerificationPreference: .required, supportedAlgorithms: [.ES256])),
                                           asksToUnlock: false)
        guard case .message(let title, let text) = m.screen else { return XCTFail("\(m.screen)") }
        XCTAssertEqual(title, "Save this one in Passwords")
        XCTAssertTrue(text.contains("AutoFill & Passwords"))
        XCTAssertNil(context.registration)
    }

    /// The server stored the new login but its answer was lost: pressing Save again finishes
    /// that save. One login, one key pair, and the website gets the key that was stored.
    func testSavingAPasskeyAgainAfterALostAnswerMakesNoSecondLogin() async throws {
        let w = try World(password: password)
        ScriptedServer.syncBodies = [try w.sync()]
        let (m, context) = try await model(w, registration())
        try await unlock(m)
        XCTAssertEqual(m.screen, .confirmPasskey)
        XCTAssertEqual(m.passkeyTarget, PasskeyLogic.newLogin)
        ScriptedServer.answer("POST /api/items", 503, "")
        m.savePasskey()
        try await until("the error is shown") { m.error != nil && !m.busy }
        XCTAssertNil(context.registration)
        let first = try XCTUnwrap(posts().first)
        // It had landed: the next sync has it.
        w.revision += 1
        w.rows.append(["id": first.body["id"]!, "vault_id": w.vaultId, "item_key": first.body["key"]!, "data": first.body["data"]!, "revision": w.revision, "deleted_at": NSNull()])
        ScriptedServer.syncBodies = [try w.sync()]
        m.savePasskey()
        try await until("answered") { context.registration != nil || (!m.busy && m.error != nil) }
        XCTAssertEqual(posts().count, 1, "no second login")
        let saved = try XCTUnwrap(m.repo.vault?.entries.first?.item.login?.passkeys.first)
        XCTAssertEqual(PasskeyLogic.b64urlDecode(saved.credentialId), context.registration?.credentialID)
        XCTAssertEqual(m.repo.vault?.entries.count, 1)
    }

    /// The login chosen under "Save in" is gone after the sync: nothing is written, the choices
    /// are shown again, and the user confirms once more.
    func testAChosenLoginThatIsGoneIsAskedAgain() async throws {
        let w = try world()
        let (m, context) = try await model(w, registration())
        try await unlock(m)
        XCTAssertEqual(m.passkeyTargets.map(\.item.name), ["Shop"])
        XCTAssertEqual(m.passkeyTarget, m.passkeyTargets.first?.id)
        w.rows = []
        w.revision += 1
        ScriptedServer.syncBodies = [try w.sync()]
        m.savePasskey()
        try await until("asked again") { m.error != nil && !m.busy }
        XCTAssertEqual(m.error, "Your vault changed while this was open. Check “Save in”, then confirm again.")
        XCTAssertTrue(posts().isEmpty)
        XCTAssertNil(context.registration)
        XCTAssertTrue(m.passkeyTargets.isEmpty)
        XCTAssertEqual(m.passkeyTarget, PasskeyLogic.newLogin)
        m.savePasskey()
        try await until("saved") { context.registration != nil }
        XCTAssertEqual(posts().count, 1)
    }

    private func passkeyWorld() throws -> (World, Passkey, Data) {
        let made = try passkeyCreate(rpId: "shop.example.com")
        let p = PasskeyLogic.record(rpId: "shop.example.com", userName: "alice", userHandle: Data("u1".utf8), created: made, now: 1_700_000_000)
        let w = try World(password: password)
        try w.add(login("Shop", url: "https://shop.example.com", passkey: p), id: try newId())
        ScriptedServer.syncBodies = [try w.sync()]
        return (w, p, made.credentialId)
    }

    /// Two quick presses of "Sign in": the second one does nothing.
    func testPasskeySignInIsBusyFromTheFirstPress() async throws {
        let (w, p, _) = try passkeyWorld()
        let query = PasskeyQuery(rpId: "shop.example.com", allowed: [], clientDataHash: Data(repeating: 7, count: 32))
        let (m, context) = try await model(w, .list(pages: [page], passkey: query))
        try await unlock(m)
        let (e, found) = try XCTUnwrap(m.passkeyChoices.first)
        XCTAssertEqual(found, p)
        m.pickPasskey(e, found)
        XCTAssertTrue(m.busy, "a second press finds it busy")
        try await until("signed in") { context.assertion != nil }
    }

    /// A passkey picked in the system's sheet from a vault that carries a warning: the warning is
    /// shown first, and the passkey is used after one more press.
    func testPasskeyFromAWarnedVaultIsNotUsedUnseen() async throws {
        let (w, _, credential) = try passkeyWorld()
        let request = ASPasskeyCredentialRequest(credentialIdentity: identity(credential: credential), clientDataHash: Data(repeating: 7, count: 32),
                                                 userVerificationPreference: .required, supportedAlgorithms: [ASCOSEAlgorithmIdentifier.ES256])
        let (m, context) = try await model(w, .credential(request))
        m.repo.sharingMemory = InMemorySharingMemory()
        // The device remembers a newer edit of this item than the server sends.
        let id = try XCTUnwrap(w.rows.first?["id"] as? String)
        var memory = ItemRevMemory()
        memory.items[id] = ItemRevMemory.Entry(rev: 9, vault: w.vaultId, seen: 1)
        m.repo.store.writeItemRevMemory("acc", memory)
        try await unlock(m)
        XCTAssertNotNil(m.repo.vault?.fillWarning)
        XCTAssertEqual(m.screen, .reviewPasskey)
        XCTAssertNil(context.assertion)
        m.confirmPasskeyReview()
        try await until("signed in") { context.assertion != nil }
        XCTAssertEqual(context.assertion?.credentialID, credential)
    }

    // MARK: A token refresh under way

    /// The login is picked while the refresh waits for its answer: iOS is answered at once, the
    /// time for the refresh is asked for and given back only when the new tokens are stored.
    func testFillingDoesNotCutOffARefresh() async throws {
        let (m, context) = try await model(try world(), .list(pages: [page], passkey: nil))
        var begun = 0, ended = 0
        m.repo.api.beginBackgroundWork = { begun += 1; return { ended += 1 } }
        ScriptedServer.answer("GET /api/sync/revision", 401, #"{"error":"unauthorized"}"#)
        ScriptedServer.answer("POST /api/auth/refresh", 200, #"{"access_token":"A2","refresh_token":"R2"}"#)
        ScriptedServer.delay = (path: "/api/auth/refresh", seconds: 1)
        try await unlock(m)
        try await until("the refresh is under way") { ScriptedServer.recorded().contains { $0.path == "/api/auth/refresh" } }
        m.pick(try XCTUnwrap(m.suggestions.first))
        #if os(iOS)
        XCTAssertEqual(context.password?.user, "alice", "filled at once")
        XCTAssertEqual(m.repo.store.get().tokens("acc")?.refresh, "R")
        #endif
        XCTAssertEqual(begun, 1)
        XCTAssertEqual(ended, 0)
        await m.repo.api.settleRefreshes(timeout: .seconds(5))
        XCTAssertEqual(m.repo.store.get().tokens("acc"), Tokens(access: "A2", refresh: "R2"))
        try await until("the time is given back") { ended == 1 }
    }

    /// The login is picked before the server said that the access token ran out: no refresh starts
    /// any more, so no refresh token is used up whose successor nobody would store.
    func testNoRefreshStartsAfterFilling() async throws {
        let (m, context) = try await model(try world(), .list(pages: [page], passkey: nil))
        ScriptedServer.answer("GET /api/sync/revision", 401, #"{"error":"unauthorized"}"#)
        ScriptedServer.delay = (path: "/api/sync/revision", seconds: 0.5)
        try await unlock(m)
        m.pick(try XCTUnwrap(m.suggestions.first))
        try await until("filled") { context.password != nil }
        try await until("the check ended") { m.checkedServer }
        XCTAssertFalse(ScriptedServer.recorded().contains { $0.path == "/api/auth/refresh" })
        XCTAssertEqual(m.repo.store.get().tokens("acc"), Tokens(access: "A", refresh: "R"), "still signed in")
    }

    func testWaitingForARefreshIsBounded() async throws {
        let (m, _) = try await model(try world(), .list(pages: [page], passkey: nil))
        let clock = ContinuousClock()
        let nothing = await clock.measure { await m.repo.api.settleRefreshes(timeout: .seconds(5)) }
        XCTAssertLessThan(nothing, .seconds(1), "nothing under way: no wait, and none is started")
        ScriptedServer.answer("POST /api/auth/refresh", 200, #"{"access_token":"A2","refresh_token":"R2"}"#)
        ScriptedServer.delay = (path: "/api/auth/refresh", seconds: 2)
        let api = m.repo.api
        let running = Task { @MainActor in await api.refresh("acc", rejected: "A") }
        try await until("under way") { ScriptedServer.recorded().contains { $0.path == "/api/auth/refresh" } }
        let waited = await clock.measure { await api.settleRefreshes(timeout: .milliseconds(200)) }
        XCTAssertLessThan(waited, .seconds(1.5))
        _ = await running.value
    }
}
