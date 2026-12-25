import Foundation
import PassAuthCore
import PassAuthKit

// An unfinished item edit over a lock. While the editor is open the draft is as readable as the
// editor itself; the moment the vault closes it is sealed with the account's key and the readable
// copy goes. It waits in memory for ten minutes, only for that account, never on disk. After the
// unlock the editor opens again with the entry editing started from and the same new item's id, so
// the check for changes on another device and the one against adding an item twice still work.

/// What the item editor needs to go on where it was.
struct EditDraft: Codable, Equatable {
    /// The entry editing started from, as it was then (nil: a new item).
    struct Base: Codable, Equatable {
        var id: String
        var vaultId: String
        var revision: Int64
        var key: String
        var data: String
        var item: String
        var deletedAt: Int64?
        var rolledBack: Bool
    }

    var base: Base?
    /// The items as JSON text (`ItemCodec`): before the edit, and as typed.
    var original: String
    var item: String
    var vaultId: String
    var newItemId: String
    /// Made by "Add verification code" from an opened setup link.
    var fromLink = false
    /// What its saves sent (`OwnTries`), once there was one.
    var tries: [String]?

    init(entry: Entry?, original: Item, item: Item, vaultId: String, newItemId: String, fromLink: Bool) {
        base = entry.map {
            Base(id: $0.id, vaultId: $0.vaultId, revision: $0.revision, key: $0.enc.key, data: $0.enc.data,
                 item: ItemCodec.encode($0.item), deletedAt: $0.deletedAt, rolledBack: $0.rolledBack)
        }
        self.original = ItemCodec.encode(original)
        self.item = ItemCodec.encode(item)
        self.vaultId = vaultId
        self.newItemId = newItemId
        self.fromLink = fromLink
    }

    /// The entry to save on: the vault's own while it is still the one editing started from, else
    /// that one as it was (saving then reports the change made meanwhile).
    func entry(in vault: VaultData?) -> Entry? {
        guard let base, let item = try? ItemCodec.decode(base.item) else { return nil }
        if let now = vault?.get(base.id), now.vaultId == base.vaultId, now.revision == base.revision, now.enc.data == base.data { return now }
        return Entry(id: base.id, item: item, vaultId: base.vaultId, revision: base.revision,
                     enc: EncryptedItem(id: base.id, vaultId: base.vaultId, key: base.key, data: base.data),
                     deletedAt: base.deletedAt, rolledBack: base.rolledBack)
    }
}

@MainActor
final class DraftKeeper {
    /// How long a sealed draft waits for its account.
    static let kept: TimeInterval = 600
    static let back = "Your unsaved changes are back."
    static let gone = "Your unsaved changes are gone: PassAuth keeps them for 10 minutes after it locks."

    enum Kept: Equatable { case none, back(EditDraft, editor: UUID), gone }

    private struct Waiting { let editor: UUID; let sealed: String?; let at: TimeInterval }

    /// The open editor's changes (nothing while it has none). `left`: the editor went from the
    /// screen without Save or Discard while the vault stayed open (two-step login became required).
    private(set) var open: (editor: UUID, account: String, draft: EditDraft, left: Bool)?
    /// An editor with changes is on screen.
    var editing: Bool { open.map { !$0.left } ?? false }
    private var waiting: [String: Waiting] = [:]
    /// Seconds that keep counting while the device sleeps.
    var now: () -> TimeInterval = { TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000_000 }

    /// The editor's changes so far; nil: nothing to lose.
    func edited(_ editor: UUID, account: String, _ draft: EditDraft?) {
        if let draft { open = (editor, account, draft, false) } else if open?.editor == editor { open = nil }
    }

    /// The editor went from the screen, and nobody said what becomes of its changes.
    func left(_ editor: UUID) {
        if open?.editor == editor { open?.left = true }
    }

    /// Its changes were discarded.
    func closed(_ editor: UUID) {
        if open?.editor == editor { open = nil }
    }

    /// Its changes were saved, perhaps while the vault was already closing.
    func saved(_ editor: UUID) {
        closed(editor)
        waiting = waiting.filter { $0.value.editor != editor }
    }

    /// The account's vault is closing: seal its draft and forget the readable one.
    func seal(_ account: String, with seal: (String) throws -> String) {
        guard let o = open, o.account == account else { return }
        open = nil
        let text = (try? JSONEncoder().encode(o.draft)).map { String(decoding: $0, as: UTF8.self) }
        waiting[account] = Waiting(editor: o.editor, sealed: text.flatMap { try? seal($0) }, at: now())
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(Self.kept))
            self?.dropOld()
        }
    }

    /// Past the ten minutes only the fact stays, so the user is told.
    private func dropOld() {
        for (id, w) in waiting where w.sealed != nil && now() - w.at >= Self.kept { waiting[id] = Waiting(editor: w.editor, sealed: nil, at: w.at) }
    }

    /// The account's vault is on screen again: its draft, once. It counts as open from here, so
    /// another lock before its editor shows doesn't lose it.
    func take(_ account: String, open: (String) throws -> String) -> Kept {
        dropOld()
        guard let w = waiting.removeValue(forKey: account) else {
            guard let o = self.open, o.left, o.account == account else { return .none }
            self.open?.left = false
            return .back(o.draft, editor: o.editor)
        }
        guard let sealed = w.sealed, let text = try? open(sealed),
              let draft = try? JSONDecoder().decode(EditDraft.self, from: Data(text.utf8)) else { return .gone }
        self.open = (w.editor, account, draft, false)
        return .back(draft, editor: w.editor)
    }

    /// Signed out or removed.
    func forget(_ account: String) {
        if open?.account == account { open = nil }
        waiting[account] = nil
    }

    func forgetAll() {
        open = nil
        waiting = [:]
    }
}
