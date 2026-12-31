import Foundation
import PassAuthCore
@testable import PassAuthKit
import XCTest

/// The app's data layer with a real server, which no other test here has: an account and a login made on one phone are
/// there on a second one. Run every night by .github/workflows/nightly.yml with the released server and the one from
/// main; skipped without `TEST_RUNNER_PA_SERVER`. No screens: GitHub's Macs are too slow for a long walk through them.
@MainActor
final class NightlyServerTests: XCTestCase {
    private var dirs: [URL] = []

    override func tearDown() async throws {
        for dir in dirs {
            SecureStore.wipeAll(directory: dir)
            try? FileManager.default.removeItem(at: dir)
        }
        dirs = []
    }

    /// A phone on which PassAuth was just installed. It takes the place of the one before (there is one Keychain).
    private func phone(_ server: String) async throws -> VaultRepository {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("pa-nightly-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        dirs.append(dir)
        let store = SecureStore(directory: dir, role: .app)
        store.load()
        let repo = VaultRepository(store: store, api: ApiClient(store: store))
        repo.isApp = true
        try await repo.setServer(server)
        return repo
    }

    private func signIn(_ repo: VaultRepository, _ email: String, _ password: String) async throws {
        guard case .done = try await repo.login(email: email, password: password, secretKey: nil) else { return XCTFail("asked for a second step") }
    }

    func testALoginSavedOnOnePhoneIsOnTheNext() async throws {
        guard let server = ProcessInfo.processInfo.environment["PA_SERVER"] else { throw XCTSkip("needs a server (PA_SERVER)") }
        let email = "iphone\(Int(Date().timeIntervalSince1970))@example.com", password = "harbor-violet-tandem-ladder-7"

        let first = try await phone(server)
        _ = try await first.register(email: email, name: "Alex Morgan", password: password, withSecretKey: false)
        try await signIn(first, email, password)
        var item = Item.empty(.login, now: Int64(Date().timeIntervalSince1970))
        item.name = "Copperleaf"
        item.login?.username = "alex@example.com"
        item.login?.password = "Kestrel-41"
        let id = try await first.createItem(item, vaultId: nil)
        XCTAssertFalse(first.lastWriteQueued, "the server took it")

        let second = try await phone(server)
        try await signIn(second, email, password)
        let found = try XCTUnwrap(second.vault?.get(id), "the login isn't on the second phone").item
        XCTAssertEqual(found.name, "Copperleaf")
        XCTAssertEqual(found.login?.password, "Kestrel-41")
    }
}
