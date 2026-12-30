import PassAuthKit
import SwiftUI

/// Settings → Trash: the items in the trash that open on this device, most recently trashed first (the same list as
/// the vault's Trash filter). A row opens the item page (Restore, Delete forever); swipe or long-press for the same.
/// Both need a connection (`restoreItem` / `purgeItem`).
struct TrashPage: View {
    @Environment(AppModel.self) private var model
    @State private var purging: Entry?
    @State private var confirmEmpty = false
    /// An item restored on its page can be edited there right away.
    @State private var editing: EditTarget?
    /// "Empty trash" is running: how many items it has been through, of how many.
    @State private var emptying: (done: Int, of: Int)?

    var body: some View {
        let v = model.repo.vault
        let trash = (v?.trash ?? []).map(ItemSummary.init)
        let purgeable = trash.map(\.entry).filter { ItemActions.canPurge(canWrite: v?.canWrite($0) ?? false, pending: $0.pending?.kind) }
        List {
            UnopenableItems(trashed: true)
            Section {
                ForEach(trash) { s in row(s, v) }
            } footer: {
                if !trash.isEmpty {
                    Text(TrashText.rule(model.repo.trashDays)).paNote().accessibilityIdentifier("trash.rule")
                }
            }
            .paRow()
        }
        .overlay {
            if trash.isEmpty {
                ContentUnavailableView("The trash is empty", systemImage: "trash", description: Text("Items you move to the trash are listed here.").foregroundStyle(Color.paMuted))
            }
        }
        .listStyle(.insetGrouped)
        .paList()
        .navigationTitle("Trash")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $editing) { EditSheet(target: $0) { _ in } }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                if let e = emptying {
                    HStack(spacing: 6) {
                        ProgressView()
                        Text("\(e.done) of \(e.of)").font(.footnote.monospacedDigit()).foregroundStyle(Color.paMuted)
                    }
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("Emptying the trash, \(e.done) of \(e.of)")
                } else {
                    Button("Empty trash", role: .destructive) { confirmEmpty = true }
                        .disabled(purgeable.isEmpty)
                        .accessibilityIdentifier("trash.empty")
                        .confirmationDialog("Empty trash?", isPresented: $confirmEmpty, titleVisibility: .visible) {
                            Button(purgeable.count == 1 ? "Delete 1 item" : "Delete \(purgeable.count) items", role: .destructive) { empty(purgeable) }
                            Button("Cancel", role: .cancel) {}
                        } message: {
                            Text(TrashText.confirm(purgeable.count, skipped: trash.count - purgeable.count))
                        }
                }
            }
        }
        .confirmationDialog("Delete forever?", isPresented: Binding(get: { purging != nil }, set: { if !$0 { purging = nil } }), titleVisibility: .visible, presenting: purging) { e in
            Button("Delete forever", role: .destructive) {
                model.run {
                    try await model.repo.purgeItem(e)
                    model.notify("Item deleted.")
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: { e in
            Text("“\(e.item.name.isEmpty ? "Untitled" : e.item.name)” will be deleted for good. This can't be undone.")
        }
    }

    private func row(_ s: ItemSummary, _ v: VaultData?) -> some View {
        let canWrite = v?.canWrite(s.entry) ?? false
        let canRestore = ItemActions.canRestore(canWrite: canWrite, pending: s.entry.pending?.kind)
        let canPurge = ItemActions.canPurge(canWrite: canWrite, pending: s.entry.pending?.kind)
        return NavigationLink {
            ItemView(id: s.entry.id) { editing = EditTarget.next(editing, .edit(s.entry.id), editing: model.drafts.editing) }
        } label: {
            VStack(alignment: .leading, spacing: 2) {
                ItemRow(summary: s)
                Text(Self.trashedLine(s.entry, v))
                    .font(.caption).foregroundStyle(Color.paMuted)
                    .padding(.leading, 48)
            }
            .accessibilityElement(children: .combine)
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            if canPurge {
                Button { purging = s.entry } label: { Label("Delete forever", systemImage: "trash.slash") }.tint(Color.paDangerFill)
            }
            if canRestore {
                Button { restore(s.entry) } label: { Label("Restore", systemImage: "arrow.uturn.backward") }.tint(Color.Tile.green)
            }
        }
        .contextMenu {
            if canRestore {
                Button { restore(s.entry) } label: { Label("Restore", systemImage: "arrow.uturn.backward") }
            }
            if canPurge {
                Button(role: .destructive) { purging = s.entry } label: { Label("Delete forever", systemImage: "trash.slash") }
            }
        }
    }

    private func empty(_ entries: [Entry]) {
        guard emptying == nil else { return }
        let account = model.state.activeId
        emptying = (0, entries.count)
        Task {
            let result = await TrashEmptier.run(entries, purge: { e in
                // Locked or another account meanwhile: nothing more is deleted.
                guard model.state.activeId == account, model.repo.isUnlocked else { throw UserError("PassAuth was locked before it was done.") }
                try await model.repo.purgeItem(e)
            }, progress: { emptying = ($0, entries.count) })
            emptying = nil
            guard model.state.activeId == account else { return }
            model.notify(TrashText.done(deleted: result.deleted, failed: result.failed, error: result.error.map(errorMessage)))
        }
    }

    private func restore(_ e: Entry) {
        model.run {
            try await model.repo.restoreItem(e)
            model.notify("Item restored.")
        }
    }

    /// "Personal · Moved to trash 3 days ago" (the vault only when there are several).
    static func trashedLine(_ e: Entry, _ v: VaultData?) -> String {
        var parts: [String] = []
        if let v, v.vaults.count > 1 { parts.append(v.vaultName(e.vaultId)) }
        if let at = e.deletedAt {
            let date = Date(timeIntervalSince1970: TimeInterval(at))
            if Date().timeIntervalSince(date) < 60 {
                parts.append("Moved to trash just now")
            } else {
                parts.append("Moved to trash " + date.formatted(.relative(presentation: .named)))
            }
        }
        return parts.joined(separator: " · ")
    }
}
