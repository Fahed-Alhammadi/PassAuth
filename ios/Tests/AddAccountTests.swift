import Foundation
@testable import PassAuthKit
import XCTest

/// "Add account" left unfinished: AutoFill goes on with the account used before, and the next
/// start of the app drops the empty record.
@MainActor
final class AddAccountTests: XCTestCase {
    private var dir: URL!

    override func setUp() async throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("pa-add-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        ScriptedServer.reset()
    }

    override func tearDown() async throws {
        SecureStore.wipeAll(directory: dir)
        try? FileManager.default.removeItem(at: dir)
        ScriptedServer.reset()
    }

    private func repo(_ role: SecureStore.Role = .app) -> VaultRepository {
        let store = SecureStore(directory: dir, role: role)
        store.load()
        let r = VaultRepository(store: store, api: ApiClient(store: store) { $0.protocolClasses = [ScriptedServer.self] })
        r.identities.sink = { _ in }
        r.isApp = role == .app
        return r
    }

    /// Two signed-in accounts, the second one ("work") active.
    private func signedIn() -> VaultRepository {
        let app = repo()
        app.store.update { s in
            for id in ["home", "work"] {
                s.file.accounts[id] = AccountData(server: "https://fake.passauth.test", email: "\(id)@example.com")
                s.secrets.tokens[id] = Tokens(access: "A", refresh: "R")
            }
            s.file.activeId = "work"
        }
        return app
    }

    func testAutoFillKeepsTheAccountUsedBefore() async throws {
        let app = signedIn()
        try await app.addAccount()
        XCTAssertEqual(app.state.status, .setup)
        let unfinished = app.state.activeId
        let ext = repo(.appExtension)
        XCTAssertEqual(ext.state.activeId, "work")
        XCTAssertEqual(ext.state.status, .locked)
        XCTAssertEqual(ext.state.email, "work@example.com")
        // The extension's own writes leave the app's choice alone.
        await ext.updateSettings { $0.askToSave = false }
        app.store.reload()
        XCTAssertEqual(app.store.get().file.activeId, unfinished)
        XCTAssertFalse(app.state.settings.askToSave)
        // With the server set, the record is still unfinished.
        app.store.updateAccount(unfinished) { $0.server = "https://new.passauth.test" }
        ext.store.reload()
        XCTAssertEqual(ext.state.activeId, "work")
        // The account used before was signed out meanwhile: the first signed-in one.
        app.store.update { $0.secrets.tokens["work"] = nil }
        ext.store.reload()
        XCTAssertEqual(ext.state.activeId, "home")
        // Cancelled: both see the same account again.
        await app.cancelAddAccount(to: "home")
        ext.store.reload()
        XCTAssertEqual(ext.state.activeId, "home")
        XCTAssertNil(app.store.get().file.previousId)
    }

    func testTheNextStartGoesBackToTheAccountUsedBefore() async throws {
        let app = signedIn()
        try await app.addAccount()
        let next = repo()
        await next.start()
        XCTAssertEqual(next.state.activeId, "work")
        XCTAssertEqual(Set(next.store.get().file.accounts.keys), ["home", "work"])
        // Started again in the same run (an account is being added now): left alone.
        try await next.addAccount()
        let adding = next.state.activeId
        await next.start()
        XCTAssertEqual(next.state.activeId, adding)
    }

    /// The app already emptied the suggestions, and the extension may have filled them again:
    /// signing out empties them whatever the app believes, also with the timeout's sign-out.
    func testSigningOutAlwaysEmptiesTheSuggestions() async throws {
        for all in [false, true] {
            let app = signedIn()
            var emptied = 0
            app.identities.sink = { if $0 == nil { emptied += 1 } }
            app.refreshIdentities()
            let before = emptied
            app.refreshIdentities()
            XCTAssertEqual(emptied, before, "nothing to do")
            if all { await app.logoutAll() } else { await app.logout() }
            XCTAssertGreaterThan(emptied, before)
        }
    }

    /// A first set-up that only has its server: nothing to go back to, so it stays.
    func testAFirstSetUpStays() async throws {
        let app = repo()
        app.store.update { s in
            s.file.accounts["new"] = AccountData(server: "https://fake.passauth.test")
            s.file.activeId = "new"
        }
        let next = repo()
        await next.start()
        XCTAssertEqual(next.state.activeId, "new")
        XCTAssertEqual(next.state.server, "https://fake.passauth.test")
    }
}
