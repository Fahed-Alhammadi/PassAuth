import Foundation
import PassAuthCore

/// Item history (servers with the `item_history` feature), as the web vault's `lib/history.ts`.
/// Before an item is edited or moved to the trash, the server keeps the item as it was stored
/// (still encrypted, with the vault key of that time) as a version: the newest
/// `item_versions_kept` per item, listed newest first (`GET /items/{id}/versions`) and fetched one
/// by one (`GET /items/{id}/versions/{seq}`). Restoring a version is an ordinary update with its
/// content, so the content it replaces becomes a version in turn. A vault key replacement deletes
/// the vault's versions and a move to another vault deletes the item's: history starts over then.
public struct VersionAuthor: Equatable, Sendable {
    public let id: String
    /// Nil once their account is deleted.
    public let email: String?
    public let name: String?
}

public struct ItemVersion: Equatable, Sendable, Identifiable {
    /// The vault's write number of the saved content: unique per item, newer is higher.
    public let seq: Int64
    /// When this content was saved (Unix seconds).
    public let savedAt: Int64
    public let savedBy: VersionAuthor?
    public var id: Int64 { seq }
}

/// One version as stored: encrypted like an item, with the vault key it had when it was saved.
public struct StoredVersion: Equatable, Sendable {
    public let version: ItemVersion
    public let vaultId: String
    public let itemKey: String
    public let data: String
}

public enum ItemHistory {
    /// Most entries a login's password history keeps (as when editing).
    static let historyMax = 20

    static func text(_ v: JSON?) -> String? {
        guard let s = v?.string, !s.isEmpty else { return nil }
        return s
    }

    static func readAuthor(_ v: JSON?) -> VersionAuthor? {
        guard let v, let id = text(v["id"]) else { return nil }
        return VersionAuthor(id: id, email: text(v["email"]), name: text(v["name"]))
    }

    static func readOne(_ v: JSON) -> ItemVersion? {
        guard case .int(let seq)? = v["seq"], seq >= 0, let at = v["saved_at"]?.number else { return nil }
        return ItemVersion(seq: seq, savedAt: at, savedBy: readAuthor(v["saved_by"]))
    }

    /// `GET /items/{id}/versions` → the versions, newest first; malformed entries and repeated
    /// numbers left out.
    public static func readVersions(_ body: JSON) -> [ItemVersion] {
        var bySeq: [Int64: ItemVersion] = [:]
        for raw in body["versions"]?.array ?? [] {
            if let v = readOne(raw), bySeq[v.seq] == nil { bySeq[v.seq] = v }
        }
        return bySeq.values.sorted { $0.seq > $1.seq }
    }

    /// `GET /items/{id}/versions/{seq}` → the stored version, or nil when the answer isn't one.
    public static func readVersion(_ body: JSON) -> StoredVersion? {
        guard let v = readOne(body), let vault = text(body["vault_id"]), let key = text(body["item_key"]), let data = text(body["data"]) else {
            return nil
        }
        return StoredVersion(version: v, vaultId: vault, itemKey: key, data: data)
    }

    /// Who saved it: "you", their name or email, "a deleted account", or nil when unknown.
    public static func authorName(_ by: VersionAuthor?, me: String) -> String? {
        guard let by else { return nil }
        if by.id == me { return "you" }
        if let n = by.name?.trimmingCharacters(in: .whitespaces), !n.isEmpty { return n }
        return by.email ?? "a deleted account"
    }

    /// "Saved 12 Nov 2026, 14:03 by Alex Morgan".
    public static func label(_ v: ItemVersion, me: String, when: (Int64) -> String) -> String {
        "Saved \(when(v.savedAt))" + (authorName(v.savedBy, me: me).map { " by \($0)" } ?? "")
    }

    static func attachmentId(_ a: JSON) -> String? { a["id"]?.string.map { $0.lowercased() }.flatMap { $0.isEmpty ? nil : $0 } }

    /// The files of both, the first's first, each id once.
    static func mergeAttachments(_ first: [JSON]?, _ second: [JSON]?) -> [JSON] {
        var seen = Set<String>()
        var out: [JSON] = []
        for a in (first ?? []) + (second ?? []) {
            guard let id = attachmentId(a), seen.insert(id).inserted else { continue }
            out.append(a)
        }
        return out
    }

    /// The content to save when restoring `version` over `current`: the version as it was, with
    /// the item's creation time, and the password history of both (newest first, each password
    /// once), so no earlier password is forgotten. The password being replaced goes first (at
    /// `now`) when it differs from the restored one: the update adds it only to an unchanged
    /// history, and neither history may have it (A→B→A). Attached files of both are listed (the
    /// item's own first), so none of its files is left without an item.
    public static func restoredItem(_ version: Item, over current: Item, now: Int64) -> Item {
        var restored = version
        restored.createdAt = current.createdAt != 0 ? current.createdAt : version.createdAt
        let files = mergeAttachments(current.attachments, version.attachments)
        restored.attachments = files.isEmpty ? nil : files
        var seen = Set<String>()
        let replaced = current.login?.password ?? ""
        let first = !replaced.isEmpty && replaced != (version.login?.password ?? "") ? [PasswordChange(password: replaced, changedAt: now)] : []
        restored.passwordHistory = (first + (current.passwordHistory + version.passwordHistory)
            .enumerated()
            .sorted { $0.element.changedAt != $1.element.changedAt ? $0.element.changedAt > $1.element.changedAt : $0.offset < $1.offset }
            .map(\.element))
            .filter { seen.insert($0.password).inserted }
            .prefix(historyMax)
            .map { $0 }
        return restored
    }

    /// Passkeys the item has now that the version doesn't: restoring would remove them.
    public static func passkeysMissing(from version: Item, current: Item) -> [Passkey] {
        let kept = Set((version.login?.passkeys ?? []).map(\.credentialId))
        return (current.login?.passkeys ?? []).filter { !kept.contains($0.credentialId) }
    }
}

extension VaultRepository {
    /// Whether the server keeps earlier versions of items (`item_history`).
    public func hasItemHistory() async -> Bool { await serverFeatures()?.contains("item_history") ?? false }

    /// The item's earlier versions, newest first.
    public func listItemVersions(_ itemId: String) async throws -> [ItemVersion] {
        _ = try requireVault()
        return ItemHistory.readVersions(try await api.call(activeId, "/items/\(Self.pathPart(itemId))/versions"))
    }

    /// One earlier version, decrypted with its vault's current key (replacing the key deletes the
    /// vault's versions, so the current key opens every version the server still lists).
    public func openItemVersion(_ itemId: String, seq: Int64) async throws -> (version: ItemVersion, item: Item) {
        _ = try requireVault()
        let answer = try await api.call(activeId, "/items/\(Self.pathPart(itemId))/versions/\(seq)")
        guard let stored = ItemHistory.readVersion(answer) else { throw UserError("The server sent an unexpected response. Try again.") }
        // Looked up after the request: a sync meanwhile may have replaced the key.
        guard let key = vaultKeys[stored.vaultId] else { throw UserError("This version can't be opened with the vault's current key.") }
        do {
            let json = try await core {
                try key.decryptItem(encrypted: EncryptedItem(id: itemId, vaultId: stored.vaultId, key: stored.itemKey, data: stored.data))
            }
            return (stored.version, try ItemCodec.decode(json))
        } catch {
            throw UserError("This version can't be opened with the vault's current key.")
        }
    }

    /// Restore an earlier version: an ordinary edit with its content (key epoch, revision check,
    /// manifests as any save), so what the item holds now becomes a version in turn.
    public func restoreItemVersion(_ entry: Entry, _ version: Item) async throws {
        try await updateItem(entry, ItemHistory.restoredItem(version, over: entry.item, now: now))
    }
}
