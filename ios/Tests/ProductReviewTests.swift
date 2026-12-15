import Foundation
@testable import PassAuthKit
import XCTest

/// Fixes from the 2026-12-15 product review: a refresh answer replaces tokens only as a valid pair (same cases as the
/// Android ReviewFixesTest), and a failed download's error answer is read only up to its limit.
final class ProductReviewTests: XCTestCase {
    func testRefreshAnswerReplacesTokensOnlyAsAValidPair() {
        func of(_ text: String) -> Tokens? { ApiClient.refreshedTokens(Data(text.utf8)) }
        XCTAssertEqual(of(#"{"access_token":"a2","refresh_token":"r2","expires_in":900}"#), Tokens(access: "a2", refresh: "r2"))
        for bad in [
            #"{"access_token":"a2"}"#,
            #"{"refresh_token":"r2"}"#,
            #"{"access_token":"","refresh_token":"r2"}"#,
            #"{"access_token":"a2","refresh_token":""}"#,
            #"{"access_token":7,"refresh_token":"r2"}"#,
            #"{"access_token":"a2","refresh_token":null}"#,
            #"{"access_token":["a2"],"refresh_token":"r2"}"#,
            "[]",
            "not json",
        ] {
            XCTAssertNil(of(bad), bad)
        }
    }

    func testReadsAFailedDownloadsErrorAnswerOnlyUpToItsLimit() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let small = dir.appendingPathComponent("small")
        try Data(#"{"error":"forbidden"}"#.utf8).write(to: small)
        XCTAssertEqual(ApiClient.errorBody(small), Data(#"{"error":"forbidden"}"#.utf8))
        let exact = dir.appendingPathComponent("exact")
        try Data(count: ApiClient.errorBodyLimit).write(to: exact)
        XCTAssertEqual(ApiClient.errorBody(exact).count, ApiClient.errorBodyLimit)
        let large = dir.appendingPathComponent("large")
        try Data(count: 8 * 1024 * 1024).write(to: large)
        XCTAssertEqual(ApiClient.errorBody(large), Data(), "a proxy's large page is not kept")
        XCTAssertEqual(ApiClient.errorBody(dir.appendingPathComponent("missing")), Data())
    }
}
