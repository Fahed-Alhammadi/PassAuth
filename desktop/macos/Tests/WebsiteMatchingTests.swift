@testable import PassAuthKit
import PassAuthCore
import XCTest

/// Website matching: the same rules as the web vault's `matching.test.ts`.
final class WebsiteMatchingTests: XCTestCase {
    func entry(_ id: String, _ urls: [(String, UrlMatch)], name: String? = nil, vault: String = "v1", deleted: Int64? = nil) -> Entry {
        var item = Item()
        item.name = name ?? id
        var l = Login()
        l.urls = urls.map { var u = LoginUrl(); u.url = $0.0; u.match = $0.1; return u }
        item.login = l
        return Entry(id: id, item: item, vaultId: vault, revision: 1, enc: EncryptedItem(id: id, vaultId: vault, key: "", data: ""), deletedAt: deleted)
    }

    func report(_ e: [Entry]) -> MatchReport {
        WebsiteMatching.find(e, baseDomain: { baseDomain(host: $0) }, writable: { $0 == "v1" })
    }

    func testGroupsOwnMatchesByBaseDomainAndCountsDeliberateOnes() {
        let r = report([
            entry("b", [("https://signin.apple.com", .host), ("https://apple.com/x", .exact)], name: "Zed"),
            entry("a", [("apple.com", .domain), ("https://example.com", .default)], name: "alpha"),
            entry("c", [("^https://x", .regex), ("https://never.com", .never)]),
            entry("d", [("androidapp://com.Example", .startsWith)]),
            entry("e", [("https://apple.com", .host)], vault: "v2"),
            entry("f", [("https://apple.com", .host)], deleted: 3),
        ])
        XCTAssertEqual(r.groups.map(\.domain), ["androidapp://com.example", "apple.com"])
        XCTAssertEqual(r.groups[1].logins.map(\.id), ["a", "b"])
        XCTAssertEqual(r.groups[1].websites, 3)
        XCTAssertEqual(r.left, 2)
        XCTAssertFalse(r.groups[1].onlyBaseDomain)
    }

    func testSetsOnlyTheChosenDomainsToDefault() {
        let e = entry("a", [("https://apple.com", .host), ("https://example.com", .exact), ("https://apple.com/r", .regex)])
        let next = WebsiteMatching.withDefaultMatch(e.item, domains: ["apple.com"], baseDomain: { baseDomain(host: $0) })
        XCTAssertEqual(next?.login?.urls.map(\.match), [.default, .exact, .regex])
        XCTAssertNil(WebsiteMatching.withDefaultMatch(e.item, domains: ["other.com"], baseDomain: { baseDomain(host: $0) }))
        XCTAssertEqual(WebsiteMatching.label(.startsWith), "Starts with")
    }
}
