import AuthenticationServices
import CryptoKit
import PassAuthCore
@testable import PassAuthKit
import XCTest

/// AutoFill extension logic: service identifier matching, identity store mapping, passkeys.
@MainActor
final class AutofillTests: XCTestCase {
    private func entry(_ id: String, name: String, user: String, password: String = "pw", urls: [(String, UrlMatch)], totp: String? = nil, passkeys: [Passkey] = [], vault: String = "v1") -> Entry {
        var login = Login(username: user, password: password, urls: urls.map { LoginUrl(url: $0.0, match: $0.1) }, totp: totp)
        login.passkeys = passkeys
        let item = Item(name: name, login: login)
        return Entry(id: id, item: item, vaultId: vault, revision: 1, enc: EncryptedItem(id: id, vaultId: vault, key: "", data: ""), deletedAt: nil)
    }

    private func vault(_ entries: [Entry], role: Role = .owner) -> VaultData {
        var v = VaultData()
        v.entries = entries
        v.vaults = [VaultInfo(id: "v1", name: "Personal", role: role), VaultInfo(id: "ro", name: "Shared", role: .read)]
        return v
    }

    // MARK: Service identifiers

    func testPasskeySaveTargetsMatchTheSiteNotTheBaseDomain() throws {
        let cloudy = entry("c", name: "Cloudy", user: "fahed", urls: [("https://cloudy.example.com", .default)])
        let bazarr = entry("b", name: "Bazarr", user: "fahed", urls: [("https://bazarr.example.com", .default)])
        let gh = entry("g", name: "GitHub", user: "fahed@example.com", urls: [("github.com", .default)])
        let ghOther = entry("g2", name: "GitHub work", user: "other", urls: [("https://github.com/login", .default)])
        let apex = entry("a", name: "Apex", user: "x", urls: [("https://example.com", .default)])
        let v = vault([bazarr, cloudy, gh, ghOther, apex])

        // Another subdomain of the same base domain is never offered.
        let c = PasskeyLogic.saveChoices(v, rpId: "cloudy.example.com", userName: "fahed")
        XCTAssertEqual(c.map(\.id), ["c"])
        XCTAssertEqual(PasskeyLogic.defaultTarget(c), "c")
        // No login for this host: nothing to pick, a new login is preselected.
        let n = PasskeyLogic.saveChoices(v, rpId: "new.example.com", userName: "fahed")
        XCTAssertTrue(n.isEmpty)
        XCTAssertEqual(PasskeyLogic.defaultTarget(n), PasskeyLogic.newLogin)
        // RP ID = the base domain: its subdomains are offered, the exact host first.
        let e = PasskeyLogic.saveChoices(v, rpId: "example.com", userName: "fahed")
        XCTAssertEqual(e.first?.id, "a")
        XCTAssertEqual(Set(e.map(\.id)), ["a", "b", "c"])
        // GitHub sends the GitHub user name, the login has the email: still preselected (user part of the email).
        let g = PasskeyLogic.saveChoices(v, rpId: "github.com", userName: "fahed")
        XCTAssertEqual(g.map(\.id), ["g", "g2"])
        XCTAssertEqual(PasskeyLogic.defaultTarget(g), "g")
        // A stale choice for another site isn't used.
        var p = Passkey()
        p.rpId = "cloudy.example.com"
        XCTAssertThrowsError(try PasskeyLogic.storePlan(v, p, target: "b"), "bazarr must not get cloudy's passkey") { XCTAssertTrue($0 is VaultRepository.SaveChoiceChanged) }
        guard case .attach(let t, _) = try PasskeyLogic.storePlan(v, p, target: "c") else { return XCTFail("expected cloudy") }
        XCTAssertEqual(t.id, "c")
    }

    /// A login for the exact host in a vault somebody shared (anyone can share one and put a
    /// login in it) is never the preselected place for a new passkey; it can still be chosen,
    /// and the row names its vault. A login in the user's own vault is preselected as before.
    func testPasskeyDefaultTargetIsNeverInASharedVault() throws {
        func vault(_ entries: [Entry]) -> VaultData {
            var v = VaultData()
            v.entries = entries
            v.vaults = [VaultInfo(id: "v1", name: "Personal", role: .owner), VaultInfo(id: "team", name: "Team", role: .write, keyKind: "sealed")]
            return v
        }
        let planted = entry("planted", name: "Cloudy", user: "fahed", urls: [("https://cloudy.example.com", .default)], vault: "team")
        // Only the planted login: listed (with its vault), but "New login" is preselected.
        var v = vault([planted])
        var t = PasskeyLogic.saveChoices(v, rpId: "cloudy.example.com", userName: "fahed")
        XCTAssertEqual(t.map(\.id), ["planted"])
        XCTAssertEqual(PasskeyLogic.defaultTarget(t), PasskeyLogic.newLogin)
        XCTAssertEqual(v.sharedVaultName(planted), "Team")
        // The user's own login for the host is preselected and listed first, even when the
        // planted one matches the user name and the own one doesn't.
        let mine = entry("mine", name: "Cloudy (mine)", user: "other", urls: [("https://cloudy.example.com", .default)])
        v = vault([planted, mine])
        t = PasskeyLogic.saveChoices(v, rpId: "cloudy.example.com", userName: "fahed")
        XCTAssertEqual(t.map(\.id), ["mine", "planted"])
        XCTAssertEqual(PasskeyLogic.defaultTarget(t), "mine")
        XCTAssertNil(v.sharedVaultName(mine))
        // An own login for a subdomain only isn't the exact host: still "New login", not the shared one.
        let sub = entry("sub", name: "Files", user: "fahed", urls: [("https://files.cloudy.example.com", .default)])
        v = vault([planted, sub])
        t = PasskeyLogic.saveChoices(v, rpId: "cloudy.example.com", userName: "fahed")
        XCTAssertEqual(t.map(\.id), ["sub", "planted"])
        XCTAssertEqual(PasskeyLogic.defaultTarget(t), PasskeyLogic.newLogin)
        // Choosing it shows the warning (the sheets' WarningNote); the own login and a new login don't.
        XCTAssertEqual(PasskeyLogic.sharedWarning(planted, in: v), "Saving here shares this passkey with everyone in Team.")
        XCTAssertNil(PasskeyLogic.sharedWarning(sub, in: v))
        XCTAssertNil(PasskeyLogic.sharedWarning(nil, in: v))
        // The shared login remains an explicit choice.
        var p = Passkey()
        p.rpId = "cloudy.example.com"
        guard case .attach(let chosen, _) = try PasskeyLogic.storePlan(v, p, target: "planted") else { return XCTFail("an explicit choice of the shared login is kept") }
        XCTAssertEqual(chosen.id, "planted")
        guard case .create = try PasskeyLogic.storePlan(v, p, target: PasskeyLogic.defaultTarget(t)) else {
            return XCTFail("the default is a new login")
        }
    }

    func testPagesFromServiceIdentifiers() {
        XCTAssertEqual(AutofillMatcher.page("https://login.example.com/signin?x=1", isURL: true), "https://login.example.com/signin?x=1")
        XCTAssertEqual(AutofillMatcher.page("Example.COM.", isURL: false), "https://example.com/")
        XCTAssertNil(AutofillMatcher.page("ftp://example.com/", isURL: true))
        XCTAssertNil(AutofillMatcher.page("", isURL: false))
        let ids = [
            ASCredentialServiceIdentifier(identifier: "http://localhost:8099/login.html", type: .URL),
            ASCredentialServiceIdentifier(identifier: "example.com", type: .domain),
            ASCredentialServiceIdentifier(identifier: "example.com", type: .domain),
        ]
        XCTAssertEqual(AutofillMatcher.pages(ids), ["http://localhost:8099/login.html", "https://example.com/"])
    }

    func testDomainVersusUrlMatching() {
        let domain = entry("1", name: "Domain", user: "a", urls: [("https://www.example.com/login", .default)])
        let host = entry("2", name: "Host", user: "b", urls: [("https://www.example.com", .host)])
        let exact = entry("3", name: "Exact", user: "c", urls: [("https://example.com/signin", .exact)])
        let starts = entry("4", name: "Starts", user: "d", urls: [("https://example.com/", .startsWith)])
        let app = entry("5", name: "App", user: "e", urls: [("androidapp://com.example", .default)])
        let other = entry("6", name: "Other", user: "f", urls: [("https://example.org", .default)])
        let all = [domain, host, exact, starts, app, other]
        // Safari: the full page URL.
        let url = AutofillMatcher.candidates(["https://example.com/signin"], in: vault(all), defaultMatch: .domain)
        XCTAssertEqual(url.map(\.id), ["1", "3", "4"])
        // An app's associated domain: only scheme and host, so "exact" sees https://example.com/.
        let dom = AutofillMatcher.candidates([AutofillMatcher.page("example.com", isURL: false)!], in: vault(all), defaultMatch: .domain)
        XCTAssertEqual(dom.map(\.id), ["1", "4"])
        let www = AutofillMatcher.candidates([AutofillMatcher.page("www.example.com", isURL: false)!], in: vault(all), defaultMatch: .host)
        XCTAssertEqual(www.map(\.id), ["1", "2"], "default match = host: both www logins, not the bare-domain ones")
    }

    func testDowngradeRefusedAndVaultPageFilled() {
        let https = entry("1", name: "Secure", user: "a", urls: [("https://example.com", .default)])
        let local = entry("2", name: "Local", user: "b", urls: [("http://localhost:8099", .default)])
        XCTAssertTrue(AutofillMatcher.candidates(["http://example.com/login"], in: vault([https]), defaultMatch: .domain).isEmpty, "https login never on an http page")
        XCTAssertEqual(AutofillMatcher.candidates(["http://localhost:8099/login.html"], in: vault([local]), defaultMatch: .domain).map(\.id), ["2"])
        // The PassAuth server's own web vault is an ordinary website.
        let vaultLogin = entry("3", name: "Vault", user: "c", urls: [("https://vault.example.net", .default)])
        XCTAssertEqual(AutofillMatcher.candidates(["https://vault.example.net/login"], in: vault([vaultLogin]), defaultMatch: .domain).map(\.id), ["3"])
    }

    /// A website that is a regular expression counts only in the user's own vaults: anyone can
    /// share a vault with the user and plant a slow or catch-all pattern there (the extension's
    /// `allowRegex`). Lists, one-time codes and the save rule all go through `candidates`.
    func testRegexWebsitesOnlyFromOwnVaults() {
        let mine = entry("mine", name: "Mine", user: "a", urls: [("^https://example\\.com/", .regex)])
        let ownDefault = entry("ownDefault", name: "Own default", user: "e", urls: [("^https://example\\.com", .default)])
        let planted = entry("planted", name: "Planted", user: "b", urls: [(".*", .regex)], vault: "team")
        let viaDefault = entry("viaDefault", name: "Via default", user: "c", urls: [("example\\.com", .default)], vault: "team")
        let sharedDomain = entry("domain", name: "Team login", user: "d", urls: [("https://example.com", .default)], vault: "team")
        var v = VaultData()
        v.entries = [mine, ownDefault, planted, viaDefault, sharedDomain]
        v.vaults = [VaultInfo(id: "v1", name: "Personal", role: .owner), VaultInfo(id: "team", name: "Team", role: .write, keyKind: "sealed")]
        XCTAssertTrue(v.isPersonal(mine))
        XCTAssertFalse(v.isPersonal(planted))
        let page = ["https://example.com/login"]
        // The own pattern matches, the shared catch-all doesn't; a shared login's other websites still do.
        XCTAssertEqual(AutofillMatcher.candidates(page, in: v, defaultMatch: .domain).map(\.id), ["mine", "domain"])
        // "Default" resolved to a regular expression by the user's setting: patterns only for the
        // own logins; a plain address isn't a pattern there, it matches by its domain (core M2),
        // in a shared vault too.
        XCTAssertEqual(AutofillMatcher.candidates(page, in: v, defaultMatch: .regex).map(\.id), ["mine", "ownDefault", "domain"])
        XCTAssertTrue(AutofillMatcher.matches(page[0], planted.item.login!, defaultMatch: .domain, allowRegex: true), "the pattern itself would match")
        XCTAssertFalse(AutofillMatcher.matches(page[0], planted.item.login!, defaultMatch: .domain, allowRegex: false))
        // A login whose vault is unknown counts as somebody else's.
        var orphan = v
        orphan.vaults = []
        XCTAssertEqual(AutofillMatcher.candidates(page, in: orphan, defaultMatch: .domain).map(\.id), ["domain"])
        // The repository's own query follows the same rule.
        XCTAssertEqual(v.entries.filter { e in UrlMatcher.matchesAny(page[0], e.item.login!, fallback: .domain, allowRegex: v.isPersonal(e)) }.map(\.id), ["mine", "domain"])
        // The save rule never sees the planted login: typing its user name saves a new login.
        XCTAssertFalse(SaveLogic.targets(page: page[0], username: "b", password: "new", vault: v, defaultMatch: .domain).contains { $0.id == "planted" })
        guard case .create = SaveLogic.plan(page: page[0], username: "b", password: "new", vault: v, defaultMatch: .domain) else {
            return XCTFail("a planted shared login must not be a save candidate")
        }
    }

    func testSearch() {
        let a = entry("1", name: "Mail", user: "alice@example.com", urls: [("https://mail.example.com", .default)])
        let b = entry("2", name: "Bank", user: "bob", urls: [("https://bank.test", .default)])
        XCTAssertEqual(AutofillMatcher.search("ALICE", [a, b]).map(\.id), ["1"])
        XCTAssertEqual(AutofillMatcher.search("bank.test", [a, b]).map(\.id), ["2"])
        XCTAssertEqual(AutofillMatcher.search(" ", [a, b]).count, 2)
    }

    // MARK: Identity store

    func testIdentityRecordsMapping() {
        var pk = Passkey()
        pk.credentialId = PasskeyLogic.b64url(Data([1, 2, 3, 4]))
        pk.rpId = "Example.com"
        pk.userName = "alice"
        pk.userHandle = PasskeyLogic.b64url(Data("user-1".utf8))
        let entries = [
            entry("1", name: "Example", user: "alice", password: "s3cret-pass", urls: [("https://www.example.com/login", .default), ("https://example.com", .domain)], totp: "JBSWY3DPEHPK3PXP", passkeys: [pk]),
            entry("2", name: "Exact", user: "bob", password: "other-secret", urls: [("https://shop.test/account", .exact), ("https://shop.test", .host)]),
            entry("3", name: "Skipped", user: "carol", password: "x", urls: [("^https://.*", .regex), ("androidapp://com.x", .default), ("https://never.test", .never), ("ssh://host", .default)]),
            entry("4", name: "Server", user: "dave", password: "x", urls: [("https://pa.example.org", .default), ("https://pa.example.org/login", .host)]),
        ]
        let r = IdentityMapper.records(entries, defaultMatch: .domain)
        let passwords = r.filter { $0.kind == .password }
        XCTAssertEqual(passwords.map(\.service), ["example.com", "example.org"],
                       "deduplicated; Host/Exact (the system would offer them on the whole domain), regex/never/app/non-web left out; the server's own address is written like any site")
        XCTAssertEqual(passwords.map(\.serviceType), [.domain, .domain])
        XCTAssertEqual(passwords.map(\.recordId), ["1", "4"])
        XCTAssertEqual(passwords.first?.user, "alice")
        XCTAssertEqual(r.filter { $0.kind == .oneTimeCode }.map(\.service), ["example.com"])
        let passkeys = r.filter { $0.kind == .passkey }
        XCTAssertEqual(passkeys.count, 1)
        XCTAssertEqual(passkeys.first?.service, "example.com")
        XCTAssertEqual(passkeys.first?.credentialId, Data([1, 2, 3, 4]))
        XCTAssertEqual(passkeys.first?.userHandle, Data("user-1".utf8))
        // Never a secret in the store.
        for rec in r {
            XCTAssertFalse("\(rec)".contains("s3cret-pass") || "\(rec)".contains("other-secret") || "\(rec)".contains("JBSWY3DP"))
        }
        // The system objects carry the same data.
        let ids = IdentityMapper.identities(r)
        let pw = ids.compactMap { $0 as? ASPasswordCredentialIdentity }
        XCTAssertEqual(pw.first?.serviceIdentifier.type, .domain)
        XCTAssertEqual(pw.first?.recordIdentifier, "1")
        XCTAssertEqual(ids.compactMap { $0 as? ASPasskeyCredentialIdentity }.first?.relyingPartyIdentifier, "example.com")
        if #available(iOS 18.0, macOS 15.0, *) {
            XCTAssertEqual(ids.compactMap { $0 as? ASOneTimeCodeCredentialIdentity }.first?.label, "Example")
        }
    }

    /// Several logins under one base domain with the same user name would collapse into one
    /// suggestion in the system's list, and the system offers any login of the domain on every
    /// subdomain: they're left out, so the system shows "PassAuth…", whose list picks by the page.
    func testSameUserUnderOneBaseDomainIsLeftOut() {
        let e = [
            entry("1", name: "Cloudy", user: "fahed", password: "a", urls: [("https://cloudy.example.com/login", .domain)], totp: "JBSWY3DPEHPK3PXP"),
            entry("2", name: "Radarr", user: "Fahed", password: "b", urls: [("https://radarr.example.com", .domain)]),
            entry("3", name: "Gitea", user: "admin", password: "c", urls: [("https://gitea.example.com", .domain)]),
            entry("4", name: "Mail", user: "fahed", password: "d", urls: [("https://mail.other.test", .domain)]),
        ]
        let pw = IdentityMapper.records(e, defaultMatch: .domain).filter { $0.kind == .password }
        XCTAssertEqual(pw.map(\.service), ["example.com", "other.test"])
        XCTAssertEqual(pw.map(\.recordId), ["3", "4"])
        // The code of a login left out goes with it.
        XCTAssertTrue(IdentityMapper.records(e, defaultMatch: .domain).filter { $0.kind == .oneTimeCode }.isEmpty)
        // One login with the same user name on two websites of one base domain stays as it is.
        let one = [entry("1", name: "A", user: "fahed", password: "a", urls: [("https://a.example.com", .domain), ("https://b.example.com", .domain)])]
        XCTAssertEqual(IdentityMapper.records(one, defaultMatch: .domain).map(\.service), ["example.com"])
    }

    /// "Suggest every login above the keyboard" (off by default): Host/Exact/Starts with websites are
    /// registered by their address, and same-name logins under one base domain by their full host, so
    /// each still has its own row (the system may still offer it on other sites of the domain).
    func testSuggestEveryLoginRegistersThemAgain() {
        let e = [
            entry("1", name: "Cloudy", user: "fahed", password: "a", urls: [("https://cloudy.example.com/login", .domain)]),
            entry("2", name: "Radarr", user: "fahed", password: "b", urls: [("https://radarr.example.com", .domain)]),
            entry("3", name: "Shop", user: "bob", password: "c", urls: [("https://shop.test/account", .exact), ("https://pay.test", .host)]),
            entry("4", name: "Gitea", user: "admin", password: "d", urls: [("https://gitea.example.com", .domain)]),
        ]
        let on = IdentityMapper.records(e, defaultMatch: .domain, suggestAll: true).filter { $0.kind == .password }
        XCTAssertEqual(on.map(\.service), ["https://cloudy.example.com", "https://radarr.example.com", "https://shop.test/account", "https://pay.test", "example.com"])
        XCTAssertEqual(on.map(\.serviceType), [.url, .url, .url, .url, .domain])
        let off = IdentityMapper.records(e, defaultMatch: .domain).filter { $0.kind == .password }
        XCTAssertEqual(off.map(\.service), ["example.com"])
    }

    /// "Suggest every login": rows carry the item name, as the system shows one row per user name on a base domain.
    func testSuggestEveryLoginLabelsRowsWithTheItemName() {
        let e = [
            entry("1", name: "Cloudy", user: "admin", password: "a", urls: [("https://cloudy.example.com", .host)]),
            entry("2", name: "Portainer", user: "admin", password: "b", urls: [("https://portainer.example.com", .host)]),
            entry("3", name: "bob", user: "bob", password: "c", urls: [("https://shop.test", .domain)]),
            entry("4", name: "", user: "carol", password: "d", urls: [("https://mail.test", .domain)]),
        ]
        let on = IdentityMapper.records(e, defaultMatch: .domain, suggestAll: true).filter { $0.kind == .password }
        XCTAssertEqual(on.map(\.user), ["admin · Cloudy", "admin · Portainer", "bob", "carol"])
        // Off: the plain user name (each row is the only one for its base domain).
        let off = IdentityMapper.records(e, defaultMatch: .domain).filter { $0.kind == .password }
        XCTAssertEqual(off.map(\.user), ["bob", "carol"])
        // iOS (as 0.15.2): every login is suggested, rows show the user name only.
        let ios = IdentityMapper.records(e, defaultMatch: .domain, suggestAll: true, itemNames: false).filter { $0.kind == .password }
        XCTAssertEqual(ios.map(\.user), ["admin", "admin", "bob", "carol"])
        XCTAssertEqual(ios.map(\.recordId), ["1", "2", "3", "4"])
    }

    /// A base domain with logins on two or more hosts gets no system suggestions (the system would offer
    /// any of them on every host); one-host domains, other domains and passkeys are kept.
    func testSharedDomainsAreLeftOut() {
        var pk = Passkey()
        pk.credentialId = "AQID"; pk.rpId = "git.example.com"; pk.userHandle = "AQ"; pk.userName = "dan"
        let e = [
            entry("1", name: "Cloudy", user: "fahed", urls: [("https://cloudy.example.com", .host)], totp: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"),
            entry("2", name: "Radarr", user: "admin", urls: [("https://radarr.example.com", .domain)]),
            entry("3", name: "Radarr 2", user: "bob", urls: [("https://radarr.example.com", .domain)]),
            entry("4", name: "Shop", user: "bob", urls: [("https://www.shop.test", .domain), ("https://shop.test/login", .host)]),
            entry("5", name: "Mail", user: "carol", urls: [("https://mail.other.test", .default)]),
            entry("6", name: "Key", user: "dan", password: "", urls: [("https://git.example.com", .domain)],
                  passkeys: [pk]),
        ]
        let r = IdentityMapper.records(e, defaultMatch: .domain, suggestAll: true, itemNames: false, skipSharedDomains: true)
        XCTAssertEqual(r.filter { $0.kind != .passkey }.map(\.service), ["shop.test", "https://shop.test", "other.test"])
        XCTAssertEqual(r.filter { $0.kind == .passkey }.map(\.service), ["git.example.com"])
        // Without the rule: example.com logins are registered as before.
        let mac = IdentityMapper.records(e, defaultMatch: .domain, suggestAll: true, itemNames: false)
        XCTAssertTrue(mac.contains { $0.kind == .password && $0.recordId == "2" })
        XCTAssertEqual(IdentityMapper.sharedDomains(e, defaultMatch: .domain), ["example.com"])
    }

    /// Different ports on one address are different services, and code-only logins count too.
    func testSharedDomainsCountPortsAndCodeOnlyLogins() {
        let ports = [
            entry("r", name: "Radarr", user: "admin", urls: [("http://192.168.1.10:7878", .default)]),
            entry("s", name: "Sonarr", user: "admin", urls: [("http://192.168.1.10:8989", .default)]),
            entry("n", name: "NAS", user: "me", urls: [("https://nas.test", .default), ("https://nas.test:443/login", .host)]),
        ]
        XCTAssertEqual(IdentityMapper.sharedDomains(ports, defaultMatch: .domain), ["192.168.1.10"])
        let r = IdentityMapper.records(ports, defaultMatch: .domain, suggestAll: true, skipSharedDomains: true)
        XCTAssertEqual(Set(r.map(\.recordId)), ["n"])
        let totp = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"
        let codes = [
            entry("p", name: "Proxmox", user: "", password: "", urls: [("https://pve.example.com", .default)], totp: totp),
            entry("g", name: "Grafana", user: "", password: "", urls: [("https://grafana.example.com", .default)], totp: totp),
        ]
        XCTAssertEqual(IdentityMapper.sharedDomains(codes, defaultMatch: .domain), ["example.com"])
        XCTAssertTrue(IdentityMapper.records(codes, defaultMatch: .domain, skipSharedDomains: true).isEmpty)
    }

    /// "PassAuth…" fills at once only when exactly one login with a password matches the page itself.
    func testOnlyMatchIsTheOneLoginForThePage() {
        let cloudy = entry("c", name: "Cloudy", user: "admin", urls: [("https://cloudy.example.com", .host)])
        let portainer = entry("p", name: "Portainer", user: "admin", urls: [("https://portainer.example.com", .host)])
        let radarrA = entry("r1", name: "Radarr", user: "a", urls: [("https://radarr.example.com", .host)])
        let radarrB = entry("r2", name: "Radarr 2", user: "b", urls: [("https://radarr.example.com", .host)])
        let noPassword = entry("n", name: "Wiki", user: "x", password: "", urls: [("https://wiki.example.com", .host)])
        let base = entry("b", name: "Shop", user: "s", urls: [("https://shop.test", .domain)])
        let v = vault([cloudy, portainer, radarrA, radarrB, noPassword, base])
        XCTAssertEqual(AutofillMatcher.onlyMatch("https://portainer.example.com/#!/auth", in: v, defaultMatch: .domain)?.id, "p")
        XCTAssertNil(AutofillMatcher.onlyMatch("https://radarr.example.com/login", in: v, defaultMatch: .domain))
        XCTAssertNil(AutofillMatcher.onlyMatch("https://wiki.example.com", in: v, defaultMatch: .domain))
        XCTAssertNil(AutofillMatcher.onlyMatch("https://new.example.com", in: v, defaultMatch: .domain))
        XCTAssertEqual(AutofillMatcher.onlyMatch("https://www.shop.test/cart", in: v, defaultMatch: .domain)?.id, "b")
        XCTAssertTrue(Settings().fillSingleMatch)
        XCTAssertTrue((try? JSONDecoder().decode(Settings.self, from: Data("{}".utf8)))?.fillSingleMatch ?? false)
    }

    /// On by default since 0.15.10, also for installs that stored the old default (false) without choosing it.
    func testSuggestEveryLoginIsOnUnlessChosenOff() throws {
        func decode(_ j: String) throws -> Settings { try JSONDecoder().decode(Settings.self, from: Data(j.utf8)) }
        XCTAssertTrue(Settings().suggestAllLogins)
        XCTAssertTrue(try decode(#"{"defaultMatch":"host"}"#).suggestAllLogins)
        XCTAssertTrue(try decode(#"{"suggestAllLogins":false}"#).suggestAllLogins)
        XCTAssertFalse(try decode(#"{"suggestAllLogins":false,"suggestAllLoginsChosen":true}"#).suggestAllLogins)
        var s = Settings()
        s.suggestAllLogins = false
        s.suggestAllLoginsChosen = true
        XCTAssertFalse(try JSONDecoder().decode(Settings.self, from: JSONEncoder().encode(s)).suggestAllLogins)
    }

    func testDefaultMatchChangesIdentities() {
        let e = [entry("1", name: "Example", user: "alice", urls: [("https://www.example.com/login", .default)])]
        XCTAssertEqual(IdentityMapper.records(e, defaultMatch: .domain).map(\.service), ["example.com"])
        // Host, Exact, Starts with: the system can't hold them to one site, so they aren't registered ("PassAuth…").
        XCTAssertTrue(IdentityMapper.records(e, defaultMatch: .host).isEmpty)
        XCTAssertTrue(IdentityMapper.records(e, defaultMatch: .exact).isEmpty)
        XCTAssertTrue(IdentityMapper.records(e, defaultMatch: .startsWith).isEmpty)
        XCTAssertTrue(IdentityMapper.records(e, defaultMatch: .never).isEmpty)
    }

    func testIdentitySyncWritesOnlyChanges() {
        let sync = CredentialIdentitySync()
        var writes: [[IdentityRecord]?] = []
        sync.sink = { writes.append($0) }
        let r = IdentityMapper.records([entry("1", name: "A", user: "a", urls: [("https://a.test", .default)])], defaultMatch: .domain)
        sync.replace(r)
        sync.replace(r)
        XCTAssertEqual(writes.count, 1)
        sync.clear()
        sync.clear()
        XCTAssertEqual(writes.count, 2)
        XCTAssertNil(writes.last!)
        sync.replace(r)
        sync.invalidate()
        sync.replace(r)
        XCTAssertEqual(writes.count, 4)
    }

    func testIdentitySyncSeedsFromPersistedFingerprint() {
        let r = IdentityMapper.records([entry("1", name: "A", user: "a", urls: [("https://a.test", .default)])], defaultMatch: .domain)
        let other = IdentityMapper.records([entry("2", name: "B", user: "b", urls: [("https://b.test", .default)])], defaultMatch: .domain)
        // The fingerprint is handed out after a write (here: the test sink took it).
        let first = CredentialIdentitySync()
        var persisted: [String?] = []
        first.sink = { _ in }
        first.onWritten = { persisted.append($0) }
        first.replace(r)
        XCTAssertEqual(persisted.count, 1)
        guard let fp = persisted[0], !fp.isEmpty else { return XCTFail("no fingerprint") }
        first.clear()
        XCTAssertEqual(persisted.last, "")

        // The next process, seeded with it, doesn't rewrite the same records; only the first seed counts.
        let next = CredentialIdentitySync()
        var writes: [[IdentityRecord]?] = []
        next.sink = { writes.append($0) }
        next.seed(fp)
        next.replace(r)
        XCTAssertEqual(writes.count, 0)
        next.replace(other)
        XCTAssertEqual(writes.count, 1)
        next.seed(fp)
        next.replace(r)
        XCTAssertEqual(writes.count, 2)

        // Seeded "" (store emptied): a clear is skipped, a replace writes.
        let empty = CredentialIdentitySync()
        var emptyWrites = 0
        empty.sink = { _ in emptyWrites += 1 }
        empty.seed("")
        empty.clear()
        XCTAssertEqual(emptyWrites, 0)
        empty.replace(r)
        XCTAssertEqual(emptyWrites, 1)

        // invalidate forgets the persisted value too and wins over a later seed.
        let reset = CredentialIdentitySync()
        var resetWrites = 0
        var resetPersisted: [String?] = []
        reset.sink = { _ in resetWrites += 1 }
        reset.onWritten = { resetPersisted.append($0) }
        reset.invalidate()
        XCTAssertEqual(resetPersisted.count, 1)
        XCTAssertNil(resetPersisted[0])
        reset.seed(fp)
        reset.replace(r)
        XCTAssertEqual(resetWrites, 1)
        XCTAssertEqual(resetPersisted.last, fp)
    }

    /// The app and the extension write one system store, each with its own memory of it: what the
    /// other one wrote meanwhile is noticed through the persisted fingerprint.
    @MainActor
    func testIdentitySyncNoticesWhatTheOtherProcessWrote() {
        let r = IdentityMapper.records([entry("1", name: "A", user: "a", urls: [("https://a.test", .default)])], defaultMatch: .domain)
        var system: [IdentityRecord] = []
        var persisted: String?
        func process() -> CredentialIdentitySync {
            let s = CredentialIdentitySync()
            s.sink = { system = $0 ?? [] }
            s.onWritten = { persisted = $0 }
            s.persisted = { persisted }
            return s
        }
        let app = process(), ext = process()
        app.clear()
        ext.replace(r)
        XCTAssertEqual(system, r)
        app.clear()
        XCTAssertEqual(system, [], "the app had emptied it before, the extension filled it again")
        app.replace(r)
        ext.clear()
        app.replace(r)
        XCTAssertEqual(system, r)
        // Signing out empties it whatever this process believes.
        persisted = ""
        app.clear()
        system = r
        app.clear()
        XCTAssertEqual(system, r)
        app.clear(force: true)
        XCTAssertEqual(system, [])
    }

    /// PassAuth is off for AutoFill: nothing counts as written, and turning it on writes the same
    /// logins, once.
    @MainActor
    func testIdentitySyncWritesOnceTurnedOn() async {
        let r = IdentityMapper.records([entry("1", name: "A", user: "a", urls: [("https://a.test", .default)])], defaultMatch: .domain)
        let sync = CredentialIdentitySync()
        var on = false
        var writes = 0
        var persisted: String? = "from before"
        sync.sink = { _ in writes += 1 }
        sync.enabledCheck = { on }
        sync.onWritten = { persisted = $0 }
        sync.persisted = { persisted }
        sync.replace(r)
        await sync.flush()
        XCTAssertEqual(writes, 0)
        XCTAssertNil(persisted, "the next process doesn't believe that the store is filled")
        var turned = await sync.turnedOn()
        XCTAssertFalse(turned)
        on = true
        sync.replace(r)
        await sync.flush()
        XCTAssertEqual(writes, 1, "the same list is tried again")
        sync.replace(r)
        await sync.flush()
        XCTAssertEqual(writes, 1)
        turned = await sync.turnedOn()
        XCTAssertFalse(turned, "nothing changed since")
        on = false
        _ = await sync.turnedOn()
        on = true
        turned = await sync.turnedOn()
        XCTAssertTrue(turned)
        turned = await sync.turnedOn()
        XCTAssertFalse(turned, "not on every activation")
    }

    // MARK: Unlocking AutoFill

    func testUnlockAdviceNamesWhatIsMissing() {
        let big: Int64 = 128 * 1024
        let f = AutofillUnlock.settingsNote
        XCTAssertNil(f(big, .min15, true, .faceID, nil))
        XCTAssertNil(f(64 * 1024, .min15, false, .none, nil), "the master password fits")
        XCTAssertNil(f(big, .never, false, .none, nil), "opens with the kept keys, nothing to unlock")
        XCTAssertEqual(f(big, .min15, false, .faceID, nil), "To unlock AutoFill, turn on Face ID in Account security.")
        XCTAssertTrue(f(nil, .min15, false, .none, nil)?.contains("Set up Face ID or Touch ID in the Settings app first") == true)
        XCTAssertTrue(f(big, .min15, true, .none, .faceID)?.hasPrefix("Face ID is turned off for PassAuth.") == true)
        let s = AutofillUnlock.sheetNote
        XCTAssertTrue(s(true, .touchID, nil).hasSuffix("Unlock with Touch ID, or open the PassAuth app."))
        XCTAssertTrue(s(false, .touchID, nil).contains("Turn on “Unlock with Touch ID” in the PassAuth app"))
        XCTAssertTrue(s(false, .none, nil).contains("Set up Face ID or Touch ID in the Settings app first"))
        XCTAssertTrue(s(false, .none, .faceID).contains("turned off for PassAuth"))
    }

    // MARK: Passkeys

    func testPasskeyRegistrationAssertionAndStoredShape() throws {
        // What iOS passes: the RP ID, user name, user handle and the client data hash.
        let rpId = "localhost"
        let userHandle = Data("user-123".utf8)
        let created = try passkeyCreate(rpId: rpId)
        let p = PasskeyLogic.record(rpId: rpId, userName: "alice@localhost", userHandle: userHandle, created: created, now: 1_700_000_000)
        XCTAssertEqual(p.rpId, "localhost")
        XCTAssertEqual(p.userName, "alice@localhost")
        XCTAssertEqual(PasskeyLogic.b64urlDecode(p.userHandle), userHandle)
        XCTAssertEqual(PasskeyLogic.b64urlDecode(p.credentialId), created.credentialId)
        XCTAssertEqual(p.algorithm, -7)
        XCTAssertEqual(p.counter, 0)
        XCTAssertTrue(p.discoverable)
        XCTAssertFalse(p.privateKey.contains("="), "unpadded base64url like the extension")

        // Registration authenticator data: rpIdHash, flags UP|UV|BE|BS|AT, counter 0, AAGUID.
        let auth = created.authenticatorData
        XCTAssertEqual(auth.prefix(32), Data(SHA256.hash(data: Data(rpId.utf8))))
        XCTAssertEqual(auth[32], 0x5D)
        XCTAssertEqual(auth[33..<37], Data([0, 0, 0, 0]))
        XCTAssertEqual(auth[37..<53], Data([0xbb, 0xc7, 0x47, 0xa1, 0x4f, 0xf9, 0x29, 0xdf, 0x65, 0x33, 0xdf, 0xaa, 0x44, 0xf8, 0x6a, 0x18]))

        // New login for https://<rpId> (no login for this site and user yet).
        let empty = vault([entry("x", name: "Other", user: "alice@localhost", urls: [("https://example.com", .default)])])
        guard case .create(let item) = try PasskeyLogic.storePlan(empty, p, target: PasskeyLogic.newLogin) else { return XCTFail("expected a new login") }
        XCTAssertEqual(item.name, "localhost")
        XCTAssertEqual(item.login?.username, "alice@localhost")
        XCTAssertEqual(item.login?.password, "")
        XCTAssertEqual(item.login?.urls, [LoginUrl(url: "https://localhost", match: .default)])
        XCTAssertEqual(item.login?.passkeys, [p])
        // The stored JSON uses the web/extension field names (snake case).
        let json = try JSON.parse(ItemCodec.encode(item))
        let stored = json["login"]?["passkeys"]?.array.first
        XCTAssertEqual(stored?.str("credential_id"), p.credentialId)
        XCTAssertEqual(stored?.str("rp_id"), "localhost")
        XCTAssertEqual(stored?.str("user_handle"), p.userHandle)

        // The chosen login gets the passkey; a read-only or unknown one is refused, never swapped for a new login.
        let existing = entry("e1", name: "Local", user: "Alice@Localhost", urls: [("http://localhost:8099", .default)])
        guard case .attach(let e, let updated) = try PasskeyLogic.storePlan(vault([existing]), p, target: "e1") else { return XCTFail("expected attach") }
        XCTAssertEqual(e.id, "e1")
        XCTAssertEqual(updated.login?.passkeys.count, 1)
        XCTAssertEqual(updated.login?.password, "pw")
        guard case .create = try PasskeyLogic.storePlan(vault([existing]), p, target: PasskeyLogic.newLogin) else { return XCTFail("New login chosen") }
        let readOnly = entry("e2", name: "Local", user: "alice@localhost", urls: [("http://localhost:8099", .default)], vault: "ro")
        for gone in ["e2", "e1"] {
            XCTAssertThrowsError(try PasskeyLogic.storePlan(vault([readOnly]), p, target: gone)) { XCTAssertTrue($0 is VaultRepository.SaveChoiceChanged) }
        }
        // Saved already, by an attempt whose answer got lost: nothing to write.
        let done = entry("e1", name: "Local", user: "Alice@Localhost", urls: [("http://localhost:8099", .default)], passkeys: [p])
        guard case .saved = try PasskeyLogic.storePlan(vault([done]), p, target: "e1") else { return XCTFail("already in the login") }
        guard case .saved = try PasskeyLogic.storePlan(vault([done]), p, target: PasskeyLogic.newLogin, newItemId: "e1") else { return XCTFail("the new login landed") }
        guard case .create = try PasskeyLogic.storePlan(vault([existing]), p, target: PasskeyLogic.newLogin, newItemId: "n1") else { return XCTFail("not saved yet") }

        // excludeCredentials and allowCredentials.
        XCTAssertTrue(PasskeyLogic.excludedExists([created.credentialId], rpId: "LOCALHOST", all: [p]))
        XCTAssertFalse(PasskeyLogic.excludedExists([Data([9])], rpId: rpId, all: [p]))
        XCTAssertFalse(PasskeyLogic.excludedExists([created.credentialId], rpId: "example.com", all: [p]))
        let withKey = entry("k", name: "Local", user: "alice@localhost", urls: [], passkeys: [p])
        XCTAssertEqual(PasskeyLogic.matching(rpId: rpId, allowed: [], [(withKey, p)]).count, 1)
        XCTAssertEqual(PasskeyLogic.matching(rpId: rpId, allowed: [Data([7])], [(withKey, p)]).count, 0)
        XCTAssertEqual(PasskeyLogic.matching(rpId: rpId, allowed: [created.credentialId], [(withKey, p)]).count, 1)

        // Assertion: the OS's clientDataHash is signed as given (authData || hash, ES256).
        let hash = Data(SHA256.hash(data: Data(#"{"type":"webauthn.get"}"#.utf8)))
        let a = try passkeyAssert(privateKeyPkcs8: PasskeyLogic.b64urlDecode(p.privateKey)!, rpId: rpId, clientDataHash: hash)
        XCTAssertEqual(a.authenticatorData.count, 37)
        XCTAssertEqual(a.authenticatorData[32], 0x1D)
        let key = try P256.Signing.PublicKey(derRepresentation: created.publicKeySpki)
        let sig = try P256.Signing.ECDSASignature(derRepresentation: a.signature)
        XCTAssertTrue(key.isValidSignature(sig, for: a.authenticatorData + hash))
    }

    func testBase64Url() {
        let d = Data([0xfb, 0xff, 0xfe, 0x00, 0x01])
        let s = PasskeyLogic.b64url(d)
        XCTAssertEqual(s, "-__-AAE")
        XCTAssertEqual(PasskeyLogic.b64urlDecode(s), d)
        XCTAssertEqual(PasskeyLogic.b64urlDecode(s + "="), d)
        XCTAssertNil(PasskeyLogic.b64urlDecode("A"))
    }

    // MARK: Add this site to a login

    private func addSiteVault(_ entries: [Entry]) -> VaultData {
        var v = VaultData()
        v.entries = entries
        v.vaults = [
            VaultInfo(id: "v1", name: "Personal", role: .owner),
            VaultInfo(id: "ro", name: "Shared", role: .read, keyKind: "sealed"),
            VaultInfo(id: "team", name: "Team", role: .write, keyKind: "sealed"),
        ]
        return v
    }

    func testAddSiteTargetsExcludeMatchingAndReadOnlyLogins() {
        let page = "https://play.google.com/console/signup"
        let gmail = entry("g", name: "Gmail", user: "alex@example.com", urls: [("https://mail.google.com", .host)])
        let google = entry("a", name: "Google", user: "alex@example.com", urls: [("https://accounts.google.com", .default)]) // base domain matches
        let viewOnly = entry("r", name: "Read only", user: "alex", urls: [("https://example.org", .default)], vault: "ro")
        let team = entry("t", name: "Team", user: "alex", urls: [("https://team.example.net", .default)], vault: "team")
        let card = Entry(id: "c", item: Item(name: "Card"), vaultId: "v1", revision: 1, enc: EncryptedItem(id: "c", vaultId: "v1", key: "", data: ""), deletedAt: nil)
        let v = addSiteVault([team, viewOnly, gmail, google, card])

        // Own vaults first; matching (base domain), read-only and non-logins are left out.
        XCTAssertEqual(AddSite.targets(page: page, vault: v, defaultMatch: .domain).map(\.id), ["g", "t"])
        // With "host" as the default, the base-domain login no longer matches: it can take the site.
        XCTAssertEqual(AddSite.targets(page: page, vault: v, defaultMatch: .host).map(\.id), ["g", "a", "t"])
        // Apps and non-web pages: nothing.
        XCTAssertTrue(AddSite.targets(page: "androidapp://com.example", vault: v, defaultMatch: .domain).isEmpty)
        XCTAssertNil(AddSite.origin("androidapp://com.example"))
        XCTAssertNil(AddSite.origin("ftp://example.com/"))
    }

    func testAddSiteAppendsOriginWithDefaultMatchAndIsNoOpWhenMatching() {
        let gmail = entry("g", name: "Gmail", user: "alex@example.com", password: "pw1", urls: [("https://mail.google.com", .host)])
        let v = addSiteVault([gmail])
        let page = "https://play.google.com:8443/console/signup?x=1"
        XCTAssertEqual(AddSite.origin(page), "https://play.google.com:8443")
        guard let item = AddSite.updated(gmail, page: page, vault: v, defaultMatch: .domain) else { return XCTFail("adds the site") }
        XCTAssertEqual(item.login?.urls, [LoginUrl(url: "https://mail.google.com", match: .host), LoginUrl(url: "https://play.google.com:8443", match: .default)])
        // Nothing else changes: user name, password, history.
        XCTAssertEqual(item.login?.username, "alex@example.com")
        XCTAssertEqual(item.login?.password, "pw1")
        XCTAssertEqual(item.passwordHistory, gmail.item.passwordHistory)
        XCTAssertEqual(item.name, "Gmail")
        // Now it matches the page: adding again is a no-op.
        let added = Entry(id: "g", item: item, vaultId: "v1", revision: 2, enc: gmail.enc, deletedAt: nil)
        XCTAssertTrue(AutofillMatcher.matches(page, item.login!, defaultMatch: .domain, allowRegex: true))
        XCTAssertNil(AddSite.updated(added, page: page, vault: addSiteVault([added]), defaultMatch: .domain))
        XCTAssertNil(AddSite.updated(gmail, page: "https://mail.google.com/inbox", vault: v, defaultMatch: .domain), "already matched")
        // An http page gets its http origin.
        XCTAssertEqual(AddSite.withSite(gmail.item, origin: AddSite.origin("http://intranet.local/login")!).login?.urls.last,
                       LoginUrl(url: "http://intranet.local", match: .default))
    }

    func testSameAccountElsewhere() {
        let page = "https://play.google.com/signin"
        let gmail = entry("g", name: "Gmail", user: "Alex@Example.com", password: "pw1", urls: [("https://mail.google.com", .host)])
        let otherPw = entry("o", name: "Other password", user: "alex@example.com", password: "pw2", urls: [("https://a.example", .default)])
        let otherUser = entry("u", name: "Other user", user: "sam@example.com", password: "pw1", urls: [("https://b.example", .default)])
        let shared = entry("t", name: "Team copy", user: "alex@example.com", password: "pw1", urls: [("https://c.example", .default)], vault: "team")
        let extra = (1...4).map { entry("e\($0)", name: "Extra \($0)", user: "alex@example.com", password: "pw1", urls: [("https://e\($0).example", .default)]) }
        let v = addSiteVault([shared, otherPw, otherUser, gmail] + extra)
        func same(_ user: String, _ pw: String, targets: [Entry] = [], page: String = page) -> [String] {
            AddSite.sameAccountElsewhere(page: page, username: user, password: pw, saveTargets: targets, vault: v, defaultMatch: .domain).map(\.id)
        }
        // User name trimmed + case-insensitive, password exact, own vault only, at most 3.
        XCTAssertEqual(same("  alex@example.COM ", "pw1"), ["g", "e1", "e2"])
        XCTAssertEqual(same("alex@example.com", "PW1"), [])
        // Both must be typed.
        XCTAssertEqual(same("", "pw1"), [])
        XCTAssertEqual(same("alex@example.com", ""), [])
        // Only when nothing for the site can be updated.
        XCTAssertEqual(same("alex@example.com", "pw1", targets: [otherPw]), [])
        // Not for apps.
        XCTAssertEqual(same("alex@example.com", "pw1", page: "androidapp://com.example"), [])
        // A login that already matches the page isn't offered.
        XCTAssertEqual(same("alex@example.com", "pw1", page: "https://e1.example/login"), ["g", "e2", "e3"])
        XCTAssertTrue(AddSite.isSameAccount(gmail, username: "alex@example.com", password: "pw1", vault: v))
        XCTAssertFalse(AddSite.isSameAccount(gmail, username: "alex@example.com", password: "changed", vault: v))
        XCTAssertFalse(AddSite.isSameAccount(shared, username: "alex@example.com", password: "pw1", vault: v))
    }

    func testAddSiteWords() {
        let gmail = entry("g", name: "Gmail", user: "alex", urls: [("https://www.gmail.com", .default)])
        let team = entry("t", name: "", user: "alex", urls: [("androidapp://com.x", .default), ("https://team.example.net", .default)], vault: "team")
        let v = addSiteVault([gmail, team])
        XCTAssertEqual(AddSite.site(gmail), "gmail.com")
        XCTAssertEqual(AddSite.name(team), "team.example.net")
        XCTAssertEqual(AddSite.describe(gmail, host: "play.google.com"),
                       "Adds play.google.com to Gmail. Its user name and password stay the same, and it is suggested here from now on.")
        XCTAssertEqual(AddSite.warning(gmail, host: "play.google.com"), "Only add it if play.google.com uses the same account as gmail.com.")
        XCTAssertEqual(AddSite.confirmText(gmail, host: "play.google.com"),
                       "Gmail will be suggested and filled on play.google.com. Its user name and password stay the same. Add a site only when it uses the same account as gmail.com.")
        XCTAssertNil(AddSite.sharedWarning(gmail, in: v))
        XCTAssertEqual(AddSite.sharedWarning(team, in: v), "This login is in Team: everyone in that vault sees the new website.")
    }
}

/// What unlocking with the master password costs in memory (the AutoFill extension has a hard
/// limit): Argon2id with the default parameters (128 MiB, 3 passes).
final class KdfMemoryTests: XCTestCase {
    func testArgon2FootprintWithDefaultParams() throws {
        let baseline = MemoryStats.footprint()
        let accountId = try newId()
        let created = try createAccount(accountId: accountId, password: "correct horse battery staple", withSecretKey: false)
        let bundle = try JSON.parse(created.bundleJson)
        let kdf = (bundle["kdf"] ?? .null)
        XCTAssertEqual(kdf["memory_kib"]?.int, 128 * 1024)
        let before = MemoryStats.footprint()
        let start = Date()
        let master = try deriveMasterKeys(password: "correct horse battery staple", secretKey: nil, accountId: accountId, kdfJson: kdf.text, secretKeyRequired: false)
        _ = try master.unlock(bundleJson: created.bundleJson)
        let after = MemoryStats.footprint()
        let line = "KDF-MEMORY baseline=\(MemoryStats.mb(baseline.current)) baselinePeak=\(MemoryStats.mb(baseline.peak)) before=\(MemoryStats.mb(before.current)) peakBefore=\(MemoryStats.mb(before.peak)) after=\(MemoryStats.mb(after.current)) peakAfter=\(MemoryStats.mb(after.peak)) seconds=\(String(format: "%.2f", Date().timeIntervalSince(start)))"
        print(line)
        // Argon2id allocates its whole memory cost at once: the peak grows by it, unless an
        // earlier derivation in this test process left the allocator holding it already.
        let held = baseline.current >= 120 * 1_048_576
        XCTAssertGreaterThanOrEqual(after.peak, (held ? 0 : baseline.current) + 120 * 1_048_576, line)
    }
}
