import CryptoKit
import Foundation
import PassAuthCore

// Offline changes (waiting to sync): docs/ARCHITECTURE.md "Offline changes". The rules here are
// pure (the list, merging, what to send, conflicts, the overlay shown); `OfflineSync.swift` keeps
// the list and sends it. Saves from the iOS AutoFill extension go into the same list; the macOS
// AutoFill extension compiles this file but never queues anything (`OfflineQueue.enabled`).

public enum OfflineKind: String, Codable, Sendable { case create, edit, trash }

public enum OfflineState: String, Codable, Sendable { case waiting, held, conflict }

/// The exact body of the last attempt that may have reached the server.
public struct OfflineSent: Codable, Equatable, Sendable {
    public var key: String
    public var data: String
    public var keyEpoch: Int64?

    public init(key: String, data: String, keyEpoch: Int64?) {
        self.key = key
        self.data = data
        self.keyEpoch = keyEpoch
    }

    enum CodingKeys: String, CodingKey {
        case key, data
        case keyEpoch = "key_epoch"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        key = try c.decode(String.self, forKey: .key)
        data = try c.decode(String.self, forKey: .data)
        keyEpoch = try c.decodeIfPresent(Int64.self, forKey: .keyEpoch)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(key, forKey: .key)
        try c.encode(data, forKey: .data)
        try c.encode(keyEpoch, forKey: .keyEpoch)
    }
}

/// One change waiting on this device (the list's JSON shape is the contract's, shared by every app).
public struct OfflineChange: Codable, Equatable, Identifiable, Sendable {
    public var id: String
    public var kind: OfflineKind
    public var vaultId: String
    public var itemId: String
    /// The server revision the change started from; nil for a create.
    public var baseRevision: Int64?
    /// The decrypted item as the editor saved it (create/edit); of a trash what was saved here before it and
    /// isn't on the server yet (nil: nothing): it is sent first, so the trash holds it.
    public var item: JSON?
    public var sent: OfflineSent?
    /// Milliseconds since 1970.
    public var createdAt: Int64
    public var state: OfflineState
    /// The text shown for `held` / `conflict`, else nil.
    public var reason: String?
    /// Earlier tries (`OfflineQueue.mark` of what each sent): one whose answer got lost may be
    /// stored all the same, also after a later one went out. nil: none.
    public var tried: [String]?
    /// The id of the new item "Keep both" or "Save mine as a new item" makes, once chosen: choosing
    /// again after an answer got lost finishes that item instead of making a second one.
    public var copyId: String?
    /// A trash went out for the item over `baseRevision`, so it may be in the trash by this device. Kept when it is restored here.
    public var trashSent: Bool?
    /// What the item held at `baseRevision` (`OfflineQueue.contentMark`), and the epoch of its vault's key then: a new
    /// key gives every item a new revision, and one that still says the same is no other device's change.
    public var baseMark: String?
    public var baseEpoch: Int64?

    public init(id: String = UUID().uuidString.lowercased(), kind: OfflineKind, vaultId: String, itemId: String, baseRevision: Int64? = nil,
                item: JSON? = nil, sent: OfflineSent? = nil, createdAt: Int64, state: OfflineState = .waiting, reason: String? = nil,
                tried: [String]? = nil) {
        self.id = id
        self.kind = kind
        self.vaultId = vaultId
        self.itemId = itemId
        self.baseRevision = baseRevision
        self.item = item
        self.sent = sent
        self.createdAt = createdAt
        self.state = state
        self.reason = reason
        self.tried = tried?.isEmpty == false ? tried : nil
    }

    enum CodingKeys: String, CodingKey {
        case id, kind, item, sent, state, reason, tried
        case copyId = "copy_id", trashSent = "trash_sent", baseMark = "base_mark", baseEpoch = "base_epoch"
        case vaultId = "vault_id", itemId = "item_id", baseRevision = "base_revision", createdAt = "created_at"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        kind = try c.decode(OfflineKind.self, forKey: .kind)
        vaultId = try c.decode(String.self, forKey: .vaultId)
        itemId = try c.decode(String.self, forKey: .itemId)
        baseRevision = try c.decodeIfPresent(Int64.self, forKey: .baseRevision)
        let i = try c.decodeIfPresent(JSON.self, forKey: .item)
        item = i == .null ? nil : i
        sent = try c.decodeIfPresent(OfflineSent.self, forKey: .sent)
        createdAt = try c.decode(Int64.self, forKey: .createdAt)
        state = (try? c.decode(OfflineState.self, forKey: .state)) ?? .waiting
        reason = try c.decodeIfPresent(String.self, forKey: .reason)
        tried = (try? c.decodeIfPresent([String].self, forKey: .tried)) ?? nil
        copyId = (try? c.decodeIfPresent(String.self, forKey: .copyId)) ?? nil
        trashSent = (try? c.decodeIfPresent(Bool.self, forKey: .trashSent)) ?? nil
        baseMark = (try? c.decodeIfPresent(String.self, forKey: .baseMark)) ?? nil
        baseEpoch = (try? c.decodeIfPresent(Int64.self, forKey: .baseEpoch)) ?? nil
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(kind, forKey: .kind)
        try c.encode(vaultId, forKey: .vaultId)
        try c.encode(itemId, forKey: .itemId)
        try c.encode(baseRevision, forKey: .baseRevision)
        try c.encode(item ?? .null, forKey: .item)
        try c.encode(sent, forKey: .sent)
        try c.encode(createdAt, forKey: .createdAt)
        try c.encode(state, forKey: .state)
        try c.encode(reason, forKey: .reason)
        try c.encodeIfPresent(tried, forKey: .tried)
        try c.encodeIfPresent(copyId, forKey: .copyId)
        try c.encodeIfPresent(trashSent, forKey: .trashSent)
        try c.encodeIfPresent(baseMark, forKey: .baseMark)
        try c.encodeIfPresent(baseEpoch, forKey: .baseEpoch)
    }

    /// `body` goes out now: what was sent before is an earlier try.
    mutating func sending(_ body: OfflineSent?) {
        if let old = sent, old.data != body?.data { addTried([OfflineQueue.mark(old.data)]) }
        sent = body
    }

    /// The newest few are kept: enough for a change that keeps losing its answer.
    mutating func addTried(_ marks: [String]) {
        var all = tried ?? []
        for m in marks where !all.contains(m) { all.append(m) }
        tried = all.isEmpty ? nil : Array(all.suffix(16))
    }

    /// The server's row is one this device sent for this change, whichever try it was.
    func sentHere(_ data: String?) -> Bool {
        guard let data else { return false }
        return sent?.data == data || (tried.map { $0.contains(OfflineQueue.mark(data)) } ?? false)
    }

    /// What the change is made to: `item`, in a vault whose key has `epoch`.
    mutating func startsFrom(_ item: Item?, epoch: Int64?) {
        baseMark = epoch == nil ? nil : item.flatMap(OfflineQueue.contentMark)
        baseEpoch = baseMark == nil ? nil : epoch
    }

    /// The server's item `theirs`, in a vault whose key has `epoch` now, has another revision only because the vault got a new key.
    func onlyRekeyed(_ theirs: Entry, epoch: Int64?) -> Bool {
        guard let baseMark, let baseEpoch, let epoch, epoch > baseEpoch, theirs.vaultId == vaultId else { return false }
        return OfflineQueue.contentMark(theirs.item) == baseMark
    }

    /// There is an item, readable or not.
    var holdsItem: Bool {
        if case .object? = item { return true }
        return false
    }

    /// The item as saved (create/edit), nil when it can't be read.
    public var decodedItem: Item? {
        guard let item, case .object = item else { return nil }
        return try? ItemCodec.decode(item.text)
    }
}

/// The stored list: `{"version": 1, "changes": [...]}`.
public struct OfflineChangeList: Codable, Equatable, Sendable {
    public var version = 1
    public var changes: [OfflineChange] = []

    public init(changes: [OfflineChange] = []) { self.changes = changes }

    public static func decode(_ json: String) throws -> OfflineChangeList {
        let list = try JSONDecoder().decode(OfflineChangeList.self, from: Data(json.utf8))
        guard list.version == 1 else { throw UserError(OfflineText.unreadable) }
        return list
    }

    public func encoded() -> String {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return String(decoding: (try? e.encode(self)) ?? Data("{\"version\":1,\"changes\":[]}".utf8), as: UTF8.self)
    }
}

/// What one open editor (or one attachment's save) sent for its item so far. A save whose answer
/// got lost may be stored all the same: the item then has a newer revision that is its own and no
/// other device's change.
@MainActor
public final class OwnTries {
    /// `OfflineQueue.mark` of each.
    public private(set) var marks: [String] = []

    public init(_ marks: [String] = []) { self.marks = marks }

    func add(_ data: String) { if !has(data) { marks = Array((marks + [OfflineQueue.mark(data)]).suffix(16)) } }
    func has(_ data: String) -> Bool { !data.isEmpty && marks.contains(OfflineQueue.mark(data)) }
}

/// A save the user was told had failed, which may be stored all the same (`VaultRepository.unanswered`).
struct OwnTry {
    /// `OfflineQueue.mark` of what was sent.
    var mark: String
    /// The item it was made from, and as it was sent. nil: a new item's.
    var change: (from: Item, to: Item)?
}

/// A write's request that may have reached the server (`VaultRepository.lastAttempt`).
public struct OfflineAttempt: Equatable, Sendable {
    public var itemId: String
    public var vaultId: String
    public var sent: OfflineSent
}

/// The marker an item with a waiting change carries.
public struct OfflineMark: Equatable, Sendable {
    public var state: OfflineState
    public var reason: String?
    public var kind: OfflineKind
    public var changeId: String

    public init(state: OfflineState, reason: String?, kind: OfflineKind, changeId: String) {
        self.state = state
        self.reason = reason
        self.kind = kind
        self.changeId = changeId
    }

    /// "Waiting to sync", "Not sent: <reason>", "Changed on another device".
    public var label: String {
        switch state {
        case .waiting: OfflineText.waiting
        case .held: OfflineText.held(reason)
        case .conflict: reason == OfflineText.trashedText ? OfflineText.trashedElsewhere : OfflineText.conflict
        }
    }
}

public enum OfflineText {
    public static let waiting = "Waiting to sync"
    public static let conflict = "Changed on another device"
    /// Not by whom: it may be this device's own try that seemed to have failed.
    public static let trashedElsewhere = "Moved to the trash"
    public static func held(_ reason: String?) -> String { "Not sent: " + (reason.flatMap { $0.isEmpty ? nil : $0 } ?? "try again later.") }
    public static let tooMany = "Too many changes are waiting. Connect to the internet before making more."
    public static let needsConnection = "You're offline. This needs a connection."
    public static let trashedOffline = "This item is in the trash. Restoring it needs a connection."
    public static let unreadable = "The changes waiting on this device can't be read now. Try again in a moment."
    /// The stored list can't be opened (saved by a newer version of PassAuth, or damaged).
    public static let cantOpen = "Changes waiting on this device can't be read. Update PassAuth to send them. Until then, changes can't wait on this device."
    public static let notSaved = "This change couldn't be saved on this device. Free up some storage, then try again."
    /// The list belongs to another account that was signed in here before.
    public static let otherAccount = "Changes another account left waiting on this device were removed."
    public static let discardTitle = "Discard this change?"
    public static let discardMessage = "Your change to this item will be lost."
    public static let discard = "Discard this change"
    public static let savedWaiting = "Saved on this device. It will sync when you're back online."
    public static let trashedWaiting = "Moved to trash on this device. It will sync when you're back online."
    public static let changedText = "This item was changed on another device."
    public static let deletedText = "This item was deleted on another device."
    public static let trashedText = "This item was moved to the trash."
    /// Under "Keep both" / "Save mine as a new item" for an item with files.
    public static let filesStay = "The attached files stay with the original item. The new item doesn't have them."
    public static let filesGone = "The attached files were deleted with the item. The new item doesn't have them."
    public static let offlineCopySuffix = " (offline copy)"
    public static let goneVault = "This vault is gone, or you can no longer change it."
    public static let readOnly = "You can only view items in this vault now."
    public static let refusedVault = "This vault didn't pass PassAuth's sharing checks."
    public static let pendingFirst = "This item has a change waiting to sync. Wait until it's sent, or discard it first."
    public static let idTaken = "Another item already has this item's id."

    /// "N changes waiting to sync" / "N changes need your decision" (nil: nothing waits).
    public static func status(_ changes: [OfflineChange]) -> String? {
        let decide = changes.filter { $0.state == .conflict }.count
        if decide > 0 { return decide == 1 ? "1 change needs your decision" : "\(decide) changes need your decision" }
        let n = changes.count
        if n == 0 { return nil }
        return n == 1 ? "1 change waiting to sync" : "\(n) changes waiting to sync"
    }

    /// The warning before Sign out, Change server, removing the account or deleting it.
    public static func lost(_ n: Int) -> String? {
        guard n > 0 else { return nil }
        return n == 1 ? "1 change hasn't been sent and will be lost." : "\(n) changes haven't been sent and will be lost."
    }
}

/// What the decision sheet is about.
public enum OfflineConflictKind: Equatable, Sendable {
    /// An edit of an item changed on another device.
    case changed
    /// An edit of an item deleted for good on another device.
    case deleted
    /// An edit of an item moved to the trash on another device.
    case trashed
    /// Moving to the trash an item changed on another device.
    case trash
}

public enum OfflineChoice: String, CaseIterable, Sendable {
    case keepMine, keepOther, keepBoth, saveAsNew, discardMine, trashAnyway

    public var title: String {
        switch self {
        case .keepMine: "Keep mine"
        case .keepOther: "Keep the other"
        case .keepBoth: "Keep both"
        case .saveAsNew: "Save mine as a new item"
        case .discardMine: "Discard mine"
        case .trashAnyway: "Move to trash anyway"
        }
    }
}

/// One row of the decision sheet: a field of both versions.
public struct OfflineField: Identifiable, Equatable, Sendable {
    public var label: String
    public var mine: String
    public var theirs: String
    public var secret: Bool
    public var id: String { label }
    public var differs: Bool { mine != theirs }
}

/// The server's row of an item as the copy holds it, for the send decision.
public struct OfflineServerRow: Equatable, Sendable {
    public var revision: Int64
    public var data: String?
    public var trashed: Bool

    public init(revision: Int64, data: String?, trashed: Bool) {
        self.revision = revision
        self.data = data
        self.trashed = trashed
    }
}

/// What to do with one change now.
public enum OfflineStep: Equatable, Sendable {
    /// Create: `POST /items` with the change's item id.
    case post
    /// Create: another item has this id, though this change never went out: a new id once, then post.
    case newId
    /// Send the item as an edit of the server's row at this revision.
    case edit(revision: Int64)
    /// Move to the trash at this revision.
    case trash(revision: Int64)
    /// The server already has it: remove the change.
    case done
    case conflict(OfflineConflictKind)
    case hold(String)
}

/// What to do after a request of the sender failed.
public enum OfflineAfterError: Equatable, Sendable {
    /// No answer from the server: stop, try later (the change keeps `sent`).
    case stop
    /// The item changed (`revision_conflict`, `item_exists`): sync and decide again.
    case redecide
    /// The vault changed (`manifest_conflict`, `vault_key_changed`): sync and try again.
    case retry
    case conflict
    case hold(String)
}

public enum OfflineQueue {
    /// At most this many changes wait.
    public static let limit = 500
    /// `revision_conflict` / `manifest_conflict` / `vault_key_changed`: at most this many tries.
    public static let attempts = 3

    /// The iOS app and its AutoFill extension keep a list; the macOS AutoFill extension doesn't
    /// (its writes fail offline as before).
    public static var enabled: Bool {
        #if os(iOS)
        true
        #else
        false
        #endif
    }

    /// A save goes to the list instead of failing: the request got no answer from the server
    /// (no network, DNS, connection refused or reset, TLS, timeout) or a 502/503/504. Never for
    /// any other answer (4xx, 500, 507).
    public static func waits(_ error: Error) -> Bool {
        if let e = error as? ApiError { return [502, 503, 504].contains(e.status) }
        if let e = error as? UserError { return e.message == cantReachServerMessage }
        return error is URLError
    }

    public enum MergeError: Error, Equatable {
        case tooMany
        case trashed

        public var text: String {
            switch self {
            case .tooMany: OfflineText.tooMany
            case .trashed: OfflineText.trashedOffline
            }
        }
    }

    /// `list` with `new` added: one change per item, a new change merged into the item's
    /// existing one (create + edit = create with the new item; edit + edit = edit with the first
    /// `base_revision` and the newest item; edit + trash = trash with the first `base_revision`;
    /// create + trash = trash with `base_revision` null; a trash keeps what was saved before it). A
    /// merged change waits again. A trashed item can't be edited. At most `limit` changes.
    public static func merge(_ list: [OfflineChange], _ new: OfflineChange) throws -> [OfflineChange] {
        guard let i = list.firstIndex(where: { $0.itemId == new.itemId }) else {
            guard list.count < limit else { throw MergeError.tooMany }
            return list + [new]
        }
        var out = list
        var old = list[i]
        switch (old.kind, new.kind) {
        case (.create, .create), (.create, .edit), (.edit, .edit), (.edit, .create):
            old.item = new.item
            // It was tried with the server before it came here (this device didn't know that a
            // change waited): that try may be stored.
            if let sent = new.sent { old.sending(sent) }
        case (.create, .trash):
            old.kind = .trash
            old.baseRevision = nil
            old.startsFrom(nil, epoch: nil)
        case (.edit, .trash):
            old.kind = .trash
        case (.trash, .trash):
            return list
        case (.trash, _):
            throw MergeError.trashed
        }
        old.addTried(new.tried ?? [])
        old.state = .waiting
        old.reason = nil
        // Another content: a copy made of the earlier one isn't this change's.
        old.copyId = nil
        out[i] = old
        return out
    }

    /// The waiting trash `c` taken back (nil: nothing is left to send): what was saved before it waits again. When
    /// the trash may have arrived, the item as `shown` waits instead, so the next sync notices it and asks.
    static func restored(_ c: OfflineChange, shown: Item?) -> OfflineChange? {
        guard let item = (c.holdsItem ? c.item : nil) ?? (c.trashSent == true ? shown.flatMap { try? JSON.parse(ItemCodec.encode($0)) } : nil) else { return nil }
        var out = c
        out.kind = c.baseRevision == nil ? .create : .edit
        out.item = item
        out.state = .waiting
        out.reason = nil
        out.copyId = nil
        return out
    }

    /// Why a change into vault `vaultId` is held now (nil: it may be sent): the vault is gone,
    /// the user can't write to it any more, or it has a warning (signed sharing's checks,
    /// a manifest that doesn't match or wasn't checked by this sync).
    public static func holdReason(vaultId: String, vaults: [VaultInfo], refused: [RefusedVault]) -> String? {
        guard let v = vaults.first(where: { $0.id == vaultId }) else {
            return refused.contains { $0.id == vaultId } ? OfflineText.refusedVault : OfflineText.goneVault
        }
        if v.role == .read { return OfflineText.readOnly }
        if v.manifest.unresolved { return ManifestText.held }
        if v.manifest.pending { return ManifestText.unchecked }
        return nil
    }

    /// What to send for `c` given the server's row of its item (nil: none) and why its vault is
    /// held (`hold`). `sentMatches`: the item the server holds is the change's own item (the
    /// last attempt landed with the content saved now); a change edited again after an attempt
    /// that landed goes on as an edit of the landed row. `holds`: the server's item says exactly what
    /// the change does, whoever wrote it: nothing is left to send or to decide. `untouched`: it still says
    /// what the change started from, only its vault got a new key since (`onlyRekeyed`).
    public static func decide(_ c: OfflineChange, row: OfflineServerRow?, hold: String?, sentMatches: Bool = true, holds: Bool = false,
                              untouched: Bool = false) -> OfflineStep {
        if let hold { return .hold(hold) }
        if holds, let row, !row.trashed, c.kind != .trash { return .done }
        // Restored here while its trash may have arrived: it did.
        if c.kind != .trash, c.trashSent == true, row?.trashed == true { return .conflict(.trashed) }
        let landed = c.sentHere(row?.data)
        switch c.kind {
        case .create:
            guard let row else { return .post }
            if landed { return sentMatches ? .done : row.trashed ? .conflict(.trashed) : .edit(revision: row.revision) }
            // It went out before, so the item is this one: it arrived, and another device changed it since.
            if c.sent != nil || c.tried != nil { return .conflict(row.trashed ? .trashed : .changed) }
            return .newId
        case .edit:
            guard let row else { return .conflict(.deleted) }
            if landed, sentMatches { return .done }
            // An edit never goes into the trash, where the user wouldn't see it again.
            if row.trashed { return .conflict(.trashed) }
            if landed { return .edit(revision: row.revision) }
            if row.revision == c.baseRevision || untouched { return .edit(revision: row.revision) }
            return .conflict(.changed)
        case .trash:
            // What was saved here before the trash and isn't there yet: it goes first.
            let unsent = c.holdsItem && !holds
            // A new item goes first; what was saved into one that is deleted or in the trash by now is asked about.
            guard let row else { return !unsent ? .done : c.baseRevision == nil ? .post : .conflict(.deleted) }
            if row.trashed { return unsent ? .conflict(.trashed) : .done }
            // A trash that went out over another revision may have arrived: another device restored the item since.
            guard row.revision == c.baseRevision || ((landed || untouched) && c.trashSent != true) else { return .conflict(.trash) }
            return unsent ? .edit(revision: row.revision) : .trash(revision: row.revision)
        }
    }

    /// The user's decision on a conflict is on the server already, only its answer got lost (or
    /// another device did the same): nothing is left to ask. `theirs`: the server's item, `copyThere`:
    /// the item `copyId` names is there.
    static func settled(_ c: OfflineChange, row: OfflineServerRow?, theirs: Item?, copyThere: Bool) -> Bool {
        if copyThere { return true }
        if c.kind == .trash {
            guard c.holdsItem else { return row?.trashed ?? true }
            guard let mine = c.decodedItem else { return false }
            return row?.trashed == true && theirs.map { holds(mine, $0) } == true
        }
        guard let row, !row.trashed, let theirs, var mine = c.decodedItem else { return false }
        if holds(mine, theirs) { return true }
        // "Keep mine" went out with the other version's files, and its password in the history.
        guard c.sentHere(row.data) else { return false }
        mine.passwordHistory = theirs.passwordHistory
        return holds(AttachmentList.withAttachments(of: theirs, mine), theirs)
    }

    /// After a failed request (`tries`: requests of this kind so far for the change).
    public static func afterError(_ error: Error, tries: Int) -> OfflineAfterError {
        if waits(error) { return .stop }
        guard let e = error as? ApiError else { return .hold(errorMessage(error)) }
        if e.status == 409 && e.hasCode("revision_conflict") { return tries < attempts ? .redecide : .conflict }
        if e.status == 409 && VaultRepository.itemExists(e) { return tries < attempts ? .redecide : .hold(errorMessage(e)) }
        if VaultManifest.retry(e) || (e.status == 409 && e.hasCode("vault_key_changed")) {
            return tries < attempts ? .retry : .hold(ManifestText.busy)
        }
        return .hold(errorMessage(e))
    }

    /// The conflict's kind as the decision sheet shows it: an edit whose item is gone from the
    /// server is about a deleted item, one whose item is in the trash there about a trashed one.
    public static func conflictKind(_ c: OfflineChange, serverHasItem: Bool, trashed: Bool = false) -> OfflineConflictKind {
        switch c.kind {
        case .trash where !c.holdsItem || (serverHasItem && !trashed): .trash
        case .create, .edit, .trash: !serverHasItem ? .deleted : trashed ? .trashed : .changed
        }
    }

    public static func choices(_ kind: OfflineConflictKind) -> [OfflineChoice] {
        switch kind {
        case .changed: [.keepMine, .keepOther, .keepBoth]
        case .deleted, .trashed: [.saveAsNew, .discardMine]
        case .trash: [.trashAnyway, .keepOther]
        }
    }

    /// "Move to trash anyway" over `theirs`: that version goes to the trash as it is, with the password saved here
    /// (`mine`) in its history. nil: it has everything already.
    static func trashedOver(_ theirs: Item, _ mine: Item, at now: Int64) -> Item? {
        let out = theirs.replacing(mine, at: now)
        return holds(out, theirs) ? nil : out
    }

    /// The text a conflict is held with.
    public static func conflictReason(_ kind: OfflineConflictKind) -> String {
        switch kind {
        case .deleted: OfflineText.deletedText
        case .trashed: OfflineText.trashedText
        case .changed, .trash: OfflineText.changedText
        }
    }

    /// "Save mine as a new item": without the file list. Files are encrypted for the original
    /// item's id and stay with it (removing one from a copy would delete the original's).
    public static func newItem(_ item: Item) -> Item {
        var i = AttachmentList.strip(item)
        i.rev = 0
        return i
    }

    /// "Keep both": the same, named so the two can be told apart.
    public static func copyItem(_ item: Item) -> Item {
        var i = newItem(item)
        i.name = (i.name.isEmpty ? "Untitled" : i.name) + OfflineText.offlineCopySuffix
        return i
    }

    /// The item the change saved and the server's, compared without what only the core sets
    /// (`rev`): is the server's row the change's own content?
    public static func sameContent(_ a: Item, _ b: Item) -> Bool {
        var x = a, y = b
        x.rev = 0
        y.rev = 0
        x.format = nil
        y.format = nil
        return x == y
    }

    /// Names what an item holds without keeping it: the same for items of the `sameContent`.
    static func contentMark(_ item: Item) -> String? {
        var i = item
        i.rev = 0
        i.format = nil
        return (try? JSON.parse(ItemCodec.encode(i))).map { mark($0.text) }
    }

    /// The same item for the user, whenever each was saved (every try to save sets the time anew).
    public static func holds(_ a: Item, _ b: Item) -> Bool {
        var x = a, y = b
        x.updatedAt = 0
        y.updatedAt = 0
        return sameContent(x, y)
    }

    /// The marks of `tries` a later change may be saved over without a question: it started from the item
    /// `start` and saves `next` (nil: moves it to the trash). A new item's tries always; an edit's only when
    /// - it was made from what `start` shows, or from such a try: else it holds another device's change that
    ///   the later one never saw;
    /// - `next` takes nothing of it back without knowing it: a star set on the item as it was before must not
    ///   bring its old password back, and a second passkey must not push out the first.
    static func covered(_ tries: [OwnTry], start: Item, next: Item?) -> [String] {
        var known = [start]
        var out: [String] = []
        for t in tries {
            if let c = t.change {
                guard known.contains(where: { sameContent($0, c.from) }) else { continue }
                known.append(c.to)
                if let next, undoes(start: start, tried: c.to, next: next) { continue }
            }
            out.append(t.mark)
        }
        return out
    }

    /// Something `tried` changed in `start` is in `next` as it was in `start`: also one entry of a list that `tried`
    /// added and `next` doesn't have, or removed and `next` still has. (Two files are both kept, `sendEdit`.)
    static func undoes(start: Item, tried: Item, next: Item) -> Bool {
        /// An object's fields, or a list's entries by what names them; nil: neither.
        func parts(_ v: JSON) -> [String: JSON]? {
            switch v {
            case .null: return [:]
            case .object(let o): return o
            case .array(let list):
                var out: [String: JSON] = [:], seen: [String: Int] = [:]
                for e in list {
                    let name = ["credential_id", "url", "name"].lazy.compactMap { e[$0]?.string }.first { !$0.isEmpty } ?? e.text
                    seen[name, default: 0] += 1
                    out["\(seen[name] ?? 0) \(name)"] = e
                }
                return out
            default: return nil
            }
        }
        func lost(_ s: JSON, _ t: JSON, _ n: JSON, files: Bool = false) -> Bool {
            if t == s || n == t { return false }
            if n == s { return true }
            guard !files, let so = parts(s), let to = parts(t), let no = parts(n) else { return false }
            return Set(so.keys).union(to.keys).contains { lost(so[$0] ?? .null, to[$0] ?? .null, no[$0] ?? .null, files: $0 == "attachments") }
        }
        func content(_ i: Item) -> JSON? {
            guard case .object(var o)? = try? JSON.parse(ItemCodec.encode(i)) else { return nil }
            // Set by saving; replaced passwords are joined when the save goes over the other (`Item.replacing`).
            for k in ["rev", "format", "created_at", "updated_at", "password_history"] { o[k] = nil }
            return .object(o)
        }
        guard let s = content(start), let t = content(tried), let n = content(next) else { return true }
        return lost(s, t, n)
    }

    /// Names what a request sent (`tried`, `OwnTries`) without keeping it.
    public static func mark(_ data: String) -> String {
        Data(SHA256.hash(data: Data(data.utf8))).base64EncodedString()
    }

    /// Both versions field by field (rows where both are empty left out).
    public static func compare(mine: Item?, theirs: Item?) -> [OfflineField] {
        var out: [OfflineField] = []
        func add(_ label: String, _ m: String?, _ t: String?, secret: Bool = false) {
            let a = m ?? "", b = t ?? ""
            if !a.isEmpty || !b.isEmpty { out.append(OfflineField(label: label, mine: a, theirs: b, secret: secret)) }
        }
        add("Name", mine?.name, theirs?.name)
        add("Username", mine?.login?.username, theirs?.login?.username)
        add("Password", mine?.login?.password, theirs?.login?.password, secret: true)
        add("Verification code", mine?.login?.totp, theirs?.login?.totp, secret: true)
        add("Websites", mine?.login.map { $0.urls.map(\.url).joined(separator: "\n") }, theirs?.login.map { $0.urls.map(\.url).joined(separator: "\n") })
        let myKeys = mine?.login?.passkeys ?? [], theirKeys = theirs?.login?.passkeys ?? []
        // As many, but others: the numbers alone would look the same.
        let otherKeys = myKeys.count == theirKeys.count && Set(myKeys.map(\.credentialId)) != Set(theirKeys.map(\.credentialId))
        add("Passkeys", myKeys.isEmpty ? nil : "\(myKeys.count)", theirKeys.isEmpty ? nil : "\(theirKeys.count)" + (otherKeys ? " (not the same)" : ""))
        add("Cardholder name", mine?.card?.cardholderName, theirs?.card?.cardholderName)
        add("Card number", mine?.card?.number, theirs?.card?.number, secret: true)
        add("Expires", mine?.card.map { expiry($0) }, theirs?.card.map { expiry($0) })
        add("Security code", mine?.card?.code, theirs?.card?.code, secret: true)
        add("Personal details", mine?.identity.map(identity), theirs?.identity.map(identity))
        add("SSH private key", mine?.sshKey?.privateKey, theirs?.sshKey?.privateKey, secret: true)
        let names = Array(Set((mine?.fields ?? []).map(\.name) + (theirs?.fields ?? []).map(\.name))).sorted()
        for n in names {
            let a = mine?.fields.first { $0.name == n }, b = theirs?.fields.first { $0.name == n }
            add(n.isEmpty ? "Field" : n, a?.value, b?.value, secret: a?.type == .hidden || b?.type == .hidden)
        }
        add("Notes", mine?.notes, theirs?.notes)
        add("Folder", mine?.folder, theirs?.folder)
        // Only a file the other version doesn't list: it is lost with this one.
        let files = AttachmentList.read(theirs), added = AttachmentList.read(mine).filter { a in !files.contains { AttachmentList.sameId($0.id, a.id) } }
        if !added.isEmpty { add("Attached files", added.map(\.name).joined(separator: "\n"), files.map(\.name).joined(separator: "\n")) }
        add("Favorite", (mine?.favorite ?? false) ? "Yes" : nil, (theirs?.favorite ?? false) ? "Yes" : nil)
        return out
    }

    private static func expiry(_ c: Card) -> String {
        c.expMonth.isEmpty && c.expYear.isEmpty ? "" : "\(c.expMonth)/\(c.expYear)"
    }

    private static func identity(_ i: Identity) -> String {
        [i.firstName, i.lastName, i.email, i.phone, i.address1, i.city, i.country].filter { !$0.isEmpty }.joined(separator: ", ")
    }

    /// `v` as shown: the copy with the list applied on top. Created items appear, edits show the
    /// new content, trashed items are in the trash; each carries its marker.
    public static func overlay(_ v: VaultData, _ changes: [OfflineChange]) -> VaultData {
        guard !changes.isEmpty else { return v }
        var out = v
        for c in changes {
            let mark = OfflineMark(state: c.state, reason: c.reason, kind: c.kind, changeId: c.id)
            let base = out.entries.first { $0.id == c.itemId } ?? out.trash.first { $0.id == c.itemId }
            switch c.kind {
            case .create, .edit:
                guard let item = c.decodedItem else { continue }
                let enc = base?.enc ?? EncryptedItem(id: c.itemId, vaultId: c.vaultId, key: "", data: "")
                var e = Entry(id: c.itemId, item: item, vaultId: base?.vaultId ?? c.vaultId, revision: base?.revision ?? (c.baseRevision ?? 0),
                              enc: enc, deletedAt: base?.deletedAt, rolledBack: base?.rolledBack ?? false)
                e.pending = mark
                place(&out, e)
            case .trash:
                guard let item = c.decodedItem ?? base?.item else { continue }
                var e = Entry(id: c.itemId, item: item, vaultId: base?.vaultId ?? c.vaultId, revision: base?.revision ?? (c.baseRevision ?? 0),
                              enc: base?.enc ?? EncryptedItem(id: c.itemId, vaultId: c.vaultId, key: "", data: ""),
                              deletedAt: base?.deletedAt ?? max(1, c.createdAt / 1000), rolledBack: base?.rolledBack ?? false)
                e.pending = mark
                place(&out, e)
            }
        }
        out.entries.sort { $0.item.name.localizedCaseInsensitiveCompare($1.item.name) == .orderedAscending }
        out.trash.sort { ($0.deletedAt ?? 0) > ($1.deletedAt ?? 0) }
        return out
    }

    private static func place(_ v: inout VaultData, _ e: Entry) {
        v.entries.removeAll { $0.id == e.id }
        v.trash.removeAll { $0.id == e.id }
        if e.deletedAt == nil { v.entries.append(e) } else { v.trash.append(e) }
    }

    /// The list ordered for sending: oldest first.
    public static func sendOrder(_ list: [OfflineChange]) -> [OfflineChange] {
        list.enumerated().sorted { a, b in
            a.element.createdAt != b.element.createdAt ? a.element.createdAt < b.element.createdAt : a.offset < b.offset
        }.map(\.element)
    }
}
