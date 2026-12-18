import Foundation
import PassAuthCore

/// Website matching (Password health; the web vault's `lib/matching.ts`): logins whose websites
/// have their own match ("Base domain", "Host"…), so the device's "Default URI match detection"
/// setting never applies to them, and how they are set back to "Default". Only logins the user
/// can change are listed (a vault that takes the write, not in the trash, no offline change
/// waiting, not rolled back). "Regular expression" and "Never" are deliberate and left as they are.
public struct MatchLogin: Sendable, Identifiable {
    public var entry: Entry
    /// Only its websites in that group that have their own match.
    public var urls: [LoginUrl]
    public var id: String { entry.id }
}

public struct MatchGroup: Sendable, Identifiable {
    /// The base domain (or app address) the websites share.
    public var domain: String
    public var logins: [MatchLogin]
    /// How many websites of the group would change.
    public var websites: Int { logins.reduce(0) { $0 + $1.urls.count } }
    public var id: String { domain }
    /// Every website is "Base domain": "Default" can only narrow it (or keep it), whatever an
    /// app's setting is. Other groups could be offered on more sites of the domain, so the screen
    /// starts them unchecked.
    public var onlyBaseDomain: Bool { logins.allSatisfy { $0.urls.allSatisfy { $0.match == .domain } } }
}

public struct MatchReport: Sendable {
    public var groups: [MatchGroup]
    /// Websites with "Regular expression" or "Never" in logins the user can change.
    public var left: Int
}

public enum WebsiteMatching {
    public static let changedText = "These logins changed since this list was made, so nothing was saved. Check the updated list and try again."

    /// The match as the login editor names it.
    public static func label(_ m: UrlMatch) -> String {
        switch m {
        case .default: "Default"
        case .domain: "Base domain"
        case .host: "Host"
        case .startsWith: "Starts with"
        case .exact: "Exact"
        case .regex: "Regular expression"
        case .never: "Never"
        }
    }

    /// A match this tool sets to "Default".
    public static func qualifies(_ m: UrlMatch) -> Bool { m == .domain || m == .host || m == .startsWith || m == .exact }
    static func deliberate(_ m: UrlMatch) -> Bool { m == .regex || m == .never }

    /// The group of a saved address: the base domain of an http(s) address (without a scheme it is
    /// https, as in matching), else the address itself in lower case (app addresses).
    public static func urlGroup(_ raw: String, baseDomain: (String) -> String) -> String? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, let c = URLComponents(string: s.contains("://") ? s : "https://\(s)"), let scheme = c.scheme?.lowercased() else { return nil }
        if scheme == "https" || scheme == "http" {
            guard let host = c.host?.lowercased(), !host.isEmpty else { return nil }
            let d = baseDomain(host)
            return d.isEmpty ? host : d
        }
        return s.lowercased()
    }

    /// The logins with websites that have their own match, grouped by base domain (sorted by
    /// domain, logins by name).
    public static func find(_ entries: [Entry], baseDomain: (String) -> String, writable: (String) -> Bool) -> MatchReport {
        var groups: [String: [String: MatchLogin]] = [:]
        var left = 0
        for e in entries where e.item.login != nil && e.deletedAt == nil && !e.rolledBack && e.pending == nil && writable(e.vaultId) {
            for u in e.item.login?.urls ?? [] where !u.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                if deliberate(u.match) {
                    left += 1
                    continue
                }
                guard qualifies(u.match), let domain = urlGroup(u.url, baseDomain: baseDomain) else { continue }
                if groups[domain]?[e.id] != nil {
                    groups[domain]?[e.id]?.urls.append(u)
                } else {
                    groups[domain, default: [:]][e.id] = MatchLogin(entry: e, urls: [u])
                }
            }
        }
        let out = groups.map { domain, logins in
            MatchGroup(domain: domain, logins: logins.values.sorted { a, b in
                let an = a.entry.item.name.isEmpty ? "Untitled" : a.entry.item.name
                let bn = b.entry.item.name.isEmpty ? "Untitled" : b.entry.item.name
                let c = an.localizedCaseInsensitiveCompare(bn)
                return c != .orderedSame ? c == .orderedAscending : a.entry.id < b.entry.id
            })
        }
        return MatchReport(groups: out.sorted { $0.domain < $1.domain }, left: left)
    }

    /// The item with every qualifying website in `domains` set to "Default"; everything else
    /// untouched. Nil when nothing would change.
    public static func withDefaultMatch(_ item: Item, domains: Set<String>, baseDomain: (String) -> String) -> Item? {
        guard var login = item.login else { return nil }
        var changed = false
        for i in login.urls.indices where qualifies(login.urls[i].match) {
            guard let d = urlGroup(login.urls[i].url, baseDomain: baseDomain), domains.contains(d) else { continue }
            login.urls[i].match = .default
            changed = true
        }
        guard changed else { return nil }
        var next = item
        next.login = login
        return next
    }
}

/// Saving stopped part way: `done` logins were saved before the error.
public struct MatchIncomplete: Error, LocalizedError {
    public let done: Int
    public var errorDescription: String? {
        "\(done == 1 ? "1 login was" : "\(done) logins were") changed, then saving stopped. Try again for the rest."
    }
}

extension VaultRepository {
    /// The website matching report of the unlocked vault (empty while offline).
    public func matchReport() -> MatchReport {
        guard let v = vault, !v.offline else { return MatchReport(groups: [], left: 0) }
        return WebsiteMatching.find(v.entries, baseDomain: { baseDomain(host: $0) }, writable: duplicatesWritable)
    }

    /// Set the qualifying websites of the chosen groups to "Default", one save per login. Nothing
    /// is written when any of those logins changed since the list was made; a failure after some
    /// saves throws `MatchIncomplete`. Returns the logins and websites changed.
    public func applyDefaultMatch(_ groups: [MatchGroup], domains: Set<String>) async throws -> (logins: Int, websites: Int) {
        var seen: [String: Entry] = [:]
        var order: [String] = []
        for g in groups where domains.contains(g.domain) {
            for l in g.logins where seen[l.entry.id] == nil {
                seen[l.entry.id] = l.entry
                order.append(l.entry.id)
            }
        }
        for id in order {
            let e = seen[id]!
            guard let now = vault?.get(id), now.revision == e.revision, now.deletedAt == nil, now.vaultId == e.vaultId else {
                throw UserError(WebsiteMatching.changedText)
            }
        }
        var logins = 0
        var websites = 0
        for id in order {
            guard let now = vault?.get(id),
                  let next = WebsiteMatching.withDefaultMatch(now.item, domains: domains, baseDomain: { baseDomain(host: $0) }) else { continue }
            do {
                try await updateItem(now, next)
            } catch {
                if logins == 0 { throw error }
                throw MatchIncomplete(done: logins)
            }
            logins += 1
            websites += zip(now.item.login?.urls ?? [], next.login?.urls ?? []).filter { $0.match != $1.match }.count
        }
        return (logins, websites)
    }
}
