import Foundation
import PassAuthKit

// Rules behind the vault list, the item page, the trash and the notices, without any view (unit-tested).

/// What can be done with an item, and why not. The item page shows every action, turned off with
/// the reason; the list's swipe and press-and-hold menus leave out what can't be done.
enum ItemActions {
    static let viewOnly = "You can view this item but not change it. Ask the vault's owner for edit access."
    static let noTarget = "You have no other vault you can move this item to."
    static let moveWaits = "This item can be moved once its change is synced."
    static let purgeWaits = "This item can be deleted once its change is synced."

    /// A waiting trash is simply taken back; any other waiting change has to be sent first.
    static func canRestore(canWrite: Bool, pending: OfflineKind?) -> Bool {
        canWrite && (pending == nil || pending == .trash)
    }

    static func canPurge(canWrite: Bool, pending: OfflineKind?) -> Bool { canWrite && pending == nil }

    /// Why "Move to another vault" is off; nil: it works. (View only is said once, on top of the page.)
    static func moveProblem(targets: Int, pending: OfflineKind?) -> String? {
        if pending != nil { return moveWaits }
        return targets == 0 ? noTarget : nil
    }
}

/// The order of the vault list (kept on this device).
enum VaultSort: String, CaseIterable, Identifiable {
    case name, edited, newest

    static let key = "vault.sort"
    var id: String { rawValue }

    var label: String {
        switch self {
        case .name: "Name"
        case .edited: "Last edited"
        case .newest: "Newest"
        }
    }

    /// `items` in this order. The vault's own order is by name, which also settles ties.
    func apply<T>(_ items: [T], _ item: (T) -> Item) -> [T] {
        let time: (Item) -> Int64
        switch self {
        case .name: return items
        case .edited: time = { max($0.updatedAt, $0.createdAt) }
        case .newest: time = { $0.createdAt }
        }
        return items.enumerated().sorted { a, b in
            let x = time(item(a.element)), y = time(item(b.element))
            return x != y ? x > y : a.offset < b.offset
        }.map(\.element)
    }
}

/// A login's setup key, when it has one.
func setupKey(_ item: Item) -> String? {
    item.login?.totp.flatMap { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : $0 }
}

/// How long a notice stays: long enough to read it.
enum NoticeTime {
    static func seconds(_ text: String, voiceOver: Bool) -> Double {
        let read = min(max(3.5, 2 + Double(text.count) * 0.06), 12)
        return voiceOver ? read * 1.5 : read
    }
}

/// What the trash says about its deadline (the server's `trash_days`), and emptying it.
enum TrashText {
    /// `days`: nil while the server hasn't said (offline, an older server).
    static func rule(_ days: Int64?) -> String {
        guard let days else { return "Items in the trash can be restored or deleted forever." }
        guard days > 0 else { return "Items stay in the trash until you delete them forever." }
        // "At the earliest": in vaults the apps look after, an app deletes them, never before 7 days
        // and some time after the deadline. The same sentence as in the web vault.
        return "Items are deleted for good after \(days) \(days == 1 ? "day" : "days") in the trash at the earliest. Until then you can restore them."
    }

    static func confirm(_ count: Int, skipped: Int) -> String {
        let all = "\(count == 1 ? "1 item" : "\(count) items") will be deleted for good. This can't be undone."
        return skipped == 0 ? all : all + " " + left(skipped)
    }

    private static func left(_ n: Int) -> String {
        n == 1 ? "1 item stays: you can only view it, or its change waits to sync." : "\(n) items stay: you can only view them, or their changes wait to sync."
    }

    static func done(deleted: Int, failed: Int, error: String?) -> String {
        let ok = deleted == 1 ? "1 item deleted." : "\(deleted) items deleted."
        guard failed > 0 else { return ok }
        return "\(ok) \(failed == 1 ? "1 item is" : "\(failed) items are") still in the trash." + (error.map { " " + $0 } ?? "")
    }
}

/// Deletes the items of the trash one after the other (each by the vault's own rules, `purgeItem`).
@MainActor
enum TrashEmptier {
    /// The server's word on one item (gone, changed, no longer allowed) doesn't stop the rest; no
    /// connection, a locked vault or "too many requests" does.
    static func stops(_ error: Error) -> Bool {
        if let e = error as? ApiError { return e.status == 401 || e.status == 429 || e.status >= 500 }
        return !(error is ConflictError)
    }

    static func run<T: Sendable>(_ items: [T], purge: @MainActor (T) async throws -> Void, progress: (Int) -> Void) async -> (deleted: Int, failed: Int, error: Error?) {
        var deleted = 0
        var last: Error?
        for (n, item) in items.enumerated() {
            progress(n)
            do {
                try await purge(item)
                deleted += 1
            } catch {
                last = error
                if stops(error) { break }
            }
        }
        return (deleted, items.count - deleted, last)
    }
}

/// The year in the copyright line: this year, in the Gregorian calendar whatever the device uses,
/// and never before the year of this version.
func copyrightYear(_ date: Date = Date()) -> Int {
    max(Calendar(identifier: .gregorian).component(.year, from: date), 2026)
}
