@testable import PassAuthKit
import XCTest

/// A Send server's answers for `ReceivedSend.request`: scripted per test.
final class SendServer: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var respond: ((URLRequest) -> (Int, [String: String], Data))?
    nonisolated(unsafe) static var seen: [URL] = []
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.seen.append(request.url!)
        let (status, headers, body) = Self.respond!(request)
        let resp = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
        if let loc = headers["Location"], (300..<400).contains(status) {
            client?.urlProtocol(self, wasRedirectedTo: URLRequest(url: URL(string: loc)!), redirectResponse: resp)
            client?.urlProtocolDidFinishLoading(self)
            return
        }
        client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class ReceivedSendNetworkTests: XCTestCase {
    let parts = SendLinkParts(base: "https://send.example", id: "AbCdEfGhIjKlMnOpQrStUv", key: "k")

    override func setUp() { SendServer.seen = [] }

    func session() -> URLSession { ReceivedSend.makeSession(protocols: [SendServer.self]) }

    /// A redirect (which would re-post the password verifier elsewhere) is never followed.
    func testDoesNotFollowRedirects() async {
        SendServer.respond = { _ in (307, ["Location": "https://evil.example/api/public/sends/x/access"], Data()) }
        do {
            _ = try await ReceivedSend.request(parts, "/access", body: .object([:]), session: session())
            XCTFail("redirect must fail")
        } catch {}
        XCTAssertFalse(SendServer.seen.contains { $0.host == "evil.example" })
    }

    /// An answer larger than any text Send is refused instead of read whole.
    func testRefusesAHugeAnswer() async {
        SendServer.respond = { _ in (200, ["Content-Type": "application/json"], Data(repeating: 0x20, count: ReceivedSend.maxAnswerBytes + 1)) }
        do {
            _ = try await ReceivedSend.request(parts, "", body: nil, session: session())
            XCTFail("huge answer must fail")
        } catch {}
    }

    func testReadsANormalAnswer() async throws {
        SendServer.respond = { _ in (200, [:], Data(#"{"ok":true}"#.utf8)) }
        let json = try await ReceivedSend.request(parts, "", body: nil, session: session())
        XCTAssertEqual(json["ok"]?.bool, true)
    }
}
