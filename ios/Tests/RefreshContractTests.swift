import Foundation
import PassAuthKit
import XCTest

/// Product review 2026-12-15, "share a refresh contract": the same cases as the extension's api.test.ts and Android's
/// ReviewFixesTest, here through `ApiClient.call` against a scripted server. Tokens are replaced only by a valid pair;
/// only an explicit refusal (400/401/403) signs the account out. Concurrent requests: TokenRefreshTests.
@MainActor
final class RefreshContractTests: XCTestCase {
    private var dir: URL!
    private let id = "acc"
    private let start = Tokens(access: "A1", refresh: "R1")

    override func setUp() async throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("pa-refresh-contract-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        ScriptedServer.reset()
    }

    override func tearDown() async throws {
        SecureStore.wipeAll(directory: dir)
        try? FileManager.default.removeItem(at: dir)
        ScriptedServer.reset()
    }

    private func signedIn() -> (SecureStore, ApiClient) {
        let store = SecureStore(directory: dir, role: .app)
        store.load()
        store.update { s in
            s.file.accounts[id] = AccountData(server: "https://fake.passauth.test", email: "a@example.com")
            s.file.activeId = id
            s.secrets.tokens[id] = start
        }
        return (store, ApiClient(store: store) { $0.protocolClasses = [ScriptedServer.self] })
    }

    /// One request whose access token is refused, then the refresh gets `status` / `body`.
    private func expire(refresh status: Int, _ body: String) {
        ScriptedServer.answer("GET /api/sync/revision", 401, #"{"error":"unauthorized"}"#)
        ScriptedServer.answer("POST /api/auth/refresh", status, body)
    }

    func testTemporaryFailuresAndMalformedAnswersKeepTheSession() async {
        let cases: [(String, Int, String)] = [
            ("500", 500, #"{"error":"internal"}"#),
            ("503", 503, "{}"),
            ("429", 429, #"{"error":"rate_limited"}"#),
            ("missing access", 200, #"{"refresh_token":"R2"}"#),
            ("missing refresh", 200, #"{"access_token":"A2"}"#),
            ("empty access", 200, #"{"access_token":"","refresh_token":"R2"}"#),
            ("empty refresh", 200, #"{"access_token":"A2","refresh_token":""}"#),
            ("number", 200, #"{"access_token":7,"refresh_token":"R2"}"#),
            ("null", 200, #"{"access_token":"A2","refresh_token":null}"#),
            ("array", 200, "[]"),
            ("not json", 200, "<html>"),
            // A proxy or firewall in front of the server, not the server refusing the session.
            ("proxy 401", 401, "<html>Sign in</html>"),
            ("proxy 403", 403, "<html>Blocked</html>"),
            ("proxy 403 json", 403, #"{"message":"Forbidden"}"#),
        ]
        for (name, status, body) in cases {
            ScriptedServer.reset()
            let (store, api) = signedIn()
            var lost = false
            api.onSessionLost = { _ in lost = true }
            expire(refresh: status, body)
            do {
                _ = try await api.call(id, "/sync/revision")
                XCTFail("\(name): expected an error")
            } catch {
                XCTAssertFalse(error is ApiError, "\(name): reported as can't reach, not as signed out")
            }
            XCTAssertEqual(store.get().tokens(id), start, name)
            XCTAssertFalse(lost, name)
        }
    }

    /// 503 `busy` (the server saves a large change): the session stays, the reason is said, and the next try works.
    func testABusyServerKeepsTheSessionAndSaysSo() async throws {
        let (store, api) = signedIn()
        api.onSessionLost = { _ in XCTFail("signed out") }
        expire(refresh: 503, #"{"error":"busy","message":"from the server"}"#)
        do {
            _ = try await api.call(id, "/sync/revision")
            XCTFail("expected an error")
        } catch {
            XCTAssertEqual(errorMessage(error), "Your PassAuth server is busy saving a large change. Try again in a moment.")
            XCTAssertTrue(OfflineQueue.waits(error), "a save waits, as without an answer")
        }
        XCTAssertEqual(store.get().tokens(id), start)
        // The same for a file.
        ScriptedServer.answer("GET /api/attachments/f1", 401, #"{"error":"unauthorized"}"#)
        ScriptedServer.answer("POST /api/auth/refresh", 503, #"{"error":"busy"}"#)
        do {
            _ = try await api.downloadFile(id, "/attachments/f1", into: dir)
            XCTFail("expected an error")
        } catch {
            XCTAssertEqual((error as? ApiError)?.code, "busy")
        }
        XCTAssertEqual(store.get().tokens(id), start)
        expire(refresh: 200, #"{"access_token":"A2","refresh_token":"R2"}"#)
        ScriptedServer.answer("GET /api/sync/revision", 200, #"{"revision":7}"#)
        _ = try await api.call(id, "/sync/revision")
        XCTAssertEqual(store.get().tokens(id), Tokens(access: "A2", refresh: "R2"))
    }

    func testRotationReplacesThePairAndRetries() async throws {
        let (store, api) = signedIn()
        expire(refresh: 200, #"{"access_token":"A2","refresh_token":"R2","expires_in":900}"#)
        ScriptedServer.answer("GET /api/sync/revision", 200, #"{"revision":7}"#)
        let r = try await api.call(id, "/sync/revision")
        XCTAssertEqual(r["revision"]?.int, 7)
        XCTAssertEqual(store.get().tokens(id), Tokens(access: "A2", refresh: "R2"))
        let retried = ScriptedServer.recorded().filter { $0.path == "/api/sync/revision" }.last
        XCTAssertEqual(retried?.headers["Authorization"], "Bearer A2")
    }

    /// Logging out with an access token that ran out: refreshed once, so the session really ends.
    func testLogoutRefreshesAnExpiredToken() async {
        let (_, api) = signedIn()
        ScriptedServer.answer("POST /api/auth/logout", 401, #"{"error":"unauthorized"}"#)
        ScriptedServer.answer("POST /api/auth/refresh", 200, #"{"access_token":"A2","refresh_token":"R2"}"#)
        ScriptedServer.answer("POST /api/auth/logout", 200, "{}")
        await api.logoutRemote(server: "https://fake.passauth.test", tokens: start)
        let calls = ScriptedServer.recorded()
        XCTAssertEqual(calls.map(\.path), ["/api/auth/logout", "/api/auth/refresh", "/api/auth/logout"])
        XCTAssertEqual(calls.last?.headers["Authorization"], "Bearer A2")
    }

    func testExplicitRefusalSignsOut() async {
        for status in [400, 401, 403] {
            ScriptedServer.reset()
            let (store, api) = signedIn()
            var lost: String?
            api.onSessionLost = { lost = $0 }
            expire(refresh: status, #"{"error":"unauthorized"}"#)
            do {
                _ = try await api.call(id, "/sync/revision")
                XCTFail("\(status): expected an error")
            } catch let e as ApiError {
                XCTAssertEqual(e.status, 401, "\(status)")
            } catch {
                XCTFail("\(status): \(error)")
            }
            XCTAssertNil(store.get().tokens(id), "\(status)")
            XCTAssertEqual(lost, id, "\(status)")
        }
    }
}
