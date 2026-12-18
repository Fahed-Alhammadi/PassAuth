import Foundation
import PassAuthCore

/// Duplicate logins (ARCHITECTURE "Duplicate logins"; the web vault's `lib/duplicates.ts`): logins
/// of one account saved more than once, found on this device after unlock, and how two or more of
/// them are combined into one. The server never learns which logins look alike.
///
/// A group: 2 or more logins in the same vault that can be written to (and passed its checks,
/// with no waiting offline change on any of them), not in the trash, with a password, where every
/// pair has the same password (exact), the same user name (trimmed, case-insensitive) and at least
/// one http(s) website each with the same registrable domain.
public struct TotpChoice: Equatable, Sendable {
    /// The secret as saved in the first login that has it (keeper first).
    public var secret: String
    /// Issuer and account from an otpauth:// address, else the name of the login it comes from.
    public var label: String
    /// Ids of the logins that carry it.
    public var from: [String]
}

public struct DuplicateGroup: Sendable, Identifiable {
    public var vaultId: String
    /// The registrable domain the logins share (shown on the row).
    public var site: String
    /// The keeper's user name as saved.
    public var username: String
    /// The keeper: the login with attachments, otherwise the oldest. Its id, folder and created date stay.
    public var keeper: Entry
    /// Every login of the group, the keeper first, the others oldest first.
    public var entries: [Entry]
    /// The distinct 2FA secrets of the group (keeper's first); empty when none has one.
    public var totps: [TotpChoice]
    /// More than one distinct 2FA secret: the user picks the one to keep.
    public var differentTotp: Bool { totps.count > 1 }
    /// The ids, sorted: what "Keep separate" remembers (the group shows again when its members change).
    public var id: String { entries.map(\.id).sorted().joined(separator: ",") }
}

public enum Duplicates {
    /// Password history entries the combined login keeps, newest first (as the editor).
    public static let historyCap = 20
    public static let pickTotp = "Choose which 2FA code to keep."
    public static let groupChanged = "These logins changed since this list was made, so nothing was combined. Check the updated list and try again."
    public static let offline = "You're offline. Combining logins needs a connection to your server."

    static func hasAttachments(_ i: Item) -> Bool { !(i.attachments ?? []).isEmpty }
    static func userKey(_ i: Item) -> String { (i.login?.username ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
    static func oldestFirst(_ a: Entry, _ b: Entry) -> Bool {
        a.item.createdAt != b.item.createdAt ? a.item.createdAt < b.item.createdAt : a.id < b.id
    }

    /// The registrable domains of a login's http(s) websites. A saved address without a scheme is
    /// https (as in matching); other schemes (app addresses) and regular expressions are no website.
    public static func siteDomains(_ item: Item, baseDomain: (String) -> String) -> Set<String> {
        var out = Set<String>()
        for u in item.login?.urls ?? [] where u.match != .regex {
            let raw = u.url.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !raw.isEmpty, let c = URLComponents(string: raw.contains("://") ? raw : "https://\(raw)"),
                  let scheme = c.scheme?.lowercased(), scheme == "https" || scheme == "http",
                  let host = c.host?.lowercased(), !host.isEmpty else { continue }
            let domain = baseDomain(host)
            if !domain.isEmpty { out.insert(domain) }
        }
        return out
    }

    /// The groups of duplicate logins among `entries`, largest first. Within one vault, password
    /// and user name, logins are taken oldest first and each joins the first group whose every
    /// member shares a site with it, else starts its own. Groups where more than one login has
    /// attachments are left out.
    public static func find(_ entries: [Entry], baseDomain: (String) -> String, writable: (String) -> Bool) -> [DuplicateGroup] {
        var buckets: [String: [(entry: Entry, domains: Set<String>)]] = [:]
        var order: [String] = []
        for e in entries {
            guard let login = e.item.login, e.deletedAt == nil, !login.password.isEmpty, !e.rolledBack, e.pending == nil,
                  writable(e.vaultId) else { continue }
            let domains = siteDomains(e.item, baseDomain: baseDomain)
            if domains.isEmpty { continue }
            let key = "\(e.vaultId)\u{0}\(userKey(e.item))\u{0}\(login.password)"
            if buckets[key] == nil { order.append(key) }
            buckets[key, default: []].append((e, domains))
        }
        var groups: [DuplicateGroup] = []
        for key in order {
            guard var list = buckets[key], list.count >= 2 else { continue }
            list.sort { oldestFirst($0.entry, $1.entry) }
            var formed: [[(entry: Entry, domains: Set<String>)]] = []
            for one in list {
                if let i = formed.firstIndex(where: { g in g.allSatisfy { !$0.domains.isDisjoint(with: one.domains) } }) {
                    formed[i].append(one)
                } else {
                    formed.append([one])
                }
            }
            for members in formed where members.count >= 2 {
                if members.filter({ hasAttachments($0.entry.item) }).count > 1 { continue }
                groups.append(makeGroup(members))
            }
        }
        return groups.sorted {
            if $0.entries.count != $1.entries.count { return $0.entries.count > $1.entries.count }
            if $0.site != $1.site { return $0.site < $1.site }
            return $0.username < $1.username
        }
    }

    static func makeGroup(_ members: [(entry: Entry, domains: Set<String>)]) -> DuplicateGroup {
        let keeperAt = members.firstIndex { hasAttachments($0.entry.item) } ?? 0
        let ordered = [members[keeperAt]] + members.enumerated().filter { $0.offset != keeperAt }.map(\.element)
        let keeper = ordered[0].entry
        let common = ordered[0].domains.filter { d in ordered.allSatisfy { $0.domains.contains(d) } }.sorted()
        let site = common.first ?? ordered[0].domains.intersection(ordered[1].domains).sorted().first ?? ""
        let list = ordered.map(\.entry)
        return DuplicateGroup(vaultId: keeper.vaultId, site: site, username: keeper.item.login?.username ?? "", keeper: keeper,
                              entries: list, totps: totpChoices(list))
    }

    // MARK: 2FA

    static func cleanSecret(_ s: String) -> String {
        var t = s.filter { !$0.isWhitespace && $0 != "-" }
        while t.hasSuffix("=") { t.removeLast() }
        return t.uppercased()
    }

    /// An otpauth:// address, read as far as the code it makes and its label.
    static func readOtpauth(_ raw: String) -> (key: String, label: String)? {
        guard let c = URLComponents(string: raw), c.scheme?.lowercased() == "otpauth" else { return nil }
        func q(_ n: String) -> String? { c.queryItems?.first { $0.name == n }?.value }
        let secret = cleanSecret(q("secret") ?? "")
        let path = c.path.drop { $0 == "/" }
        let kind = (c.host?.lowercased()).flatMap { $0.isEmpty ? nil : $0 }
            ?? path.split(separator: "/").first.map { $0.lowercased() } ?? "totp"
        let key = [kind, secret, (q("algorithm") ?? "SHA1").uppercased(), q("digits") ?? "6", q("period") ?? "30"].joined(separator: ":")
        let p = String(path)
        let (labelIssuer, account): (String, String) = {
            guard let i = p.firstIndex(of: ":") else { return ("", p) }
            return (String(p[..<i]), String(p[p.index(after: i)...]))
        }()
        let issuer = (q("issuer") ?? labelIssuer).trimmingCharacters(in: .whitespaces)
        let label = [issuer, account.trimmingCharacters(in: .whitespaces)].filter { !$0.isEmpty }.joined(separator: ": ")
        return (key, label)
    }

    /// What makes two 2FA entries the same: the secret and the settings that change the code. The
    /// same secret saved as a bare key and as an otpauth:// address with the defaults is the same.
    public static func totpKey(_ raw: String) -> String {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let uri = readOtpauth(s) { return uri.key }
        if s.range(of: "^[a-z][a-z0-9+.-]*://", options: [.regularExpression, .caseInsensitive]) != nil { return s }
        return ["totp", cleanSecret(s), "SHA1", "6", "30"].joined(separator: ":")
    }

    static func totpChoices(_ entries: [Entry]) -> [TotpChoice] {
        var out: [TotpChoice] = []
        var index: [String: Int] = [:]
        for e in entries {
            guard let raw = e.item.login?.totp?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else { continue }
            let key = totpKey(raw)
            if let i = index[key] {
                out[i].from.append(e.id)
                continue
            }
            let fromUri = readOtpauth(raw)?.label ?? ""
            let label = !fromUri.isEmpty ? fromUri : (!e.item.name.isEmpty ? e.item.name : "Untitled")
            index[key] = out.count
            out.append(TotpChoice(secret: e.item.login?.totp ?? raw, label: label, from: [e.id]))
        }
        return out
    }

    // MARK: Merge

    /// The notes of the combined login: equal or one empty → that one, else the keeper's, a blank
    /// line, the others'.
    public static func mergeNotes(_ notes: [String]) -> String {
        var kept: [String] = []
        for n in notes where !n.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            if kept.contains(where: { $0 == n || $0.components(separatedBy: "\n\n").contains(n) }) { continue }
            kept.append(n)
        }
        return kept.joined(separator: "\n\n")
    }

    /// The combined login, from the keeper with every other login's websites, passkeys, notes,
    /// fields, history and tags added. `name`: one of the group's (the keeper's otherwise);
    /// `totp`: the secret to keep, required when the group has different ones.
    public static func merge(_ group: DuplicateGroup, name: String? = nil, totp chosen: String? = nil) throws -> Item {
        let items = group.entries.map(\.item)
        var merged = group.keeper.item
        guard var login = merged.login else { throw UserError("Only logins can be combined.") }
        if group.differentTotp {
            guard let picked = group.totps.first(where: { $0.secret == chosen }) else { throw UserError(pickTotp) }
            login.totp = picked.secret
        } else {
            login.totp = group.totps.first?.secret
        }
        var urls: [LoginUrl] = []
        var seenUrls = Set<String>()
        for i in items {
            for u in i.login?.urls ?? [] where !u.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                if seenUrls.insert("\(u.url)\u{0}\(u.match.rawValue)").inserted { urls.append(u) }
            }
        }
        var passkeys: [Passkey] = []
        var seenKeys = Set<String>()
        for i in items {
            for p in i.login?.passkeys ?? [] where seenKeys.insert(p.credentialId).inserted { passkeys.append(p) }
        }
        var fields: [Field] = []
        var seenFields = Set<String>()
        for i in items {
            for f in i.fields where seenFields.insert("\(f.name)\u{0}\(f.value)").inserted { fields.append(f) }
        }
        var history: [PasswordChange] = []
        var seenHistory = Set<String>()
        for i in items {
            for h in i.passwordHistory where seenHistory.insert("\(h.changedAt)\u{0}\(h.password)").inserted { history.append(h) }
        }
        history = history.enumerated().sorted {
            $0.element.changedAt != $1.element.changedAt ? $0.element.changedAt > $1.element.changedAt : $0.offset < $1.offset
        }.map(\.element)
        var tags: [String] = []
        for i in items { for t in i.tags where !tags.contains(t) { tags.append(t) } }
        login.urls = urls
        login.passkeys = passkeys
        merged.name = name.flatMap { n in items.contains { $0.name == n } ? n : nil } ?? merged.name
        merged.notes = mergeNotes(items.map(\.notes))
        merged.favorite = items.contains { $0.favorite }
        merged.tags = tags
        merged.login = login
        merged.fields = fields
        merged.passwordHistory = Array(history.prefix(historyCap))
        return merged
    }

    /// Names in plain words: "A", "A and B", "A, B and C".
    public static func joinNames(_ names: [String]) -> String {
        guard names.count > 1 else { return names.first ?? "" }
        return names.dropLast().joined(separator: ", ") + " and " + names.last!
    }

    static func unchanged(_ seen: Entry, _ now: Entry?) -> Bool {
        guard let now else { return false }
        return now.revision == seen.revision && now.deletedAt == nil && now.vaultId == seen.vaultId
    }
}

/// Combining stopped after the keeper was saved: it holds everything, but `remaining` are still
/// to be moved to the trash.
public struct CombineIncomplete: Error, LocalizedError {
    public let remaining: [Entry]
    public var errorDescription: String? {
        "The combined login is saved, but \(Duplicates.joinNames(remaining.map { $0.item.name.isEmpty ? "Untitled" : $0.item.name })) couldn't be moved to the trash. Try again."
    }
}

extension VaultRepository {
    /// Whether a vault takes a combine: the user can edit it and it passed its checks.
    public func duplicatesWritable(_ vaultId: String) -> Bool {
        guard let info = vault?.vaults.first(where: { $0.id == vaultId }) else { return false }
        return info.role != .read && !info.manifest.unresolved && !info.manifest.pending && !info.unopenable
    }

    /// The duplicate login groups of the unlocked vault (none while offline).
    public func duplicateGroups() -> [DuplicateGroup] {
        guard let v = vault, !v.offline else { return [] }
        return Duplicates.find(v.entries, baseDomain: { baseDomain(host: $0) }, writable: duplicatesWritable)
    }

    /// Save `merged` over the keeper (an ordinary edit: `rev` counts up, the manifest as any
    /// edit), then move each other login to the trash (restorable). Nothing is written when any
    /// login changed since the group was made; a failure after the keeper was saved throws
    /// `CombineIncomplete` naming the logins still to be trashed.
    public func combine(_ group: DuplicateGroup, merged: Item) async throws {
        func current(_ id: String) -> Entry? { vault?.get(id) }
        guard vault?.offline == false else { throw UserError(Duplicates.offline) }
        guard group.entries.allSatisfy({ Duplicates.unchanged($0, current($0.id)) }), let keeper = current(group.keeper.id) else {
            throw UserError(Duplicates.groupChanged)
        }
        try await updateItem(keeper, merged)
        let others = Array(group.entries.dropFirst())
        if lastWriteQueued { throw CombineIncomplete(remaining: others) }
        for (n, seen) in others.enumerated() {
            let now = current(seen.id)
            if let now, now.deletedAt != nil { continue }
            guard Duplicates.unchanged(seen, now), let now else { throw CombineIncomplete(remaining: Array(others[n...])) }
            do {
                try await trashItem(now)
            } catch {
                throw CombineIncomplete(remaining: Array(others[n...]))
            }
        }
    }
}
