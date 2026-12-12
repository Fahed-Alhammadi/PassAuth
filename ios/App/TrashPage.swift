import PassAuthKit
import SwiftUI

/// Settings → Trash: the items in the trash that open on this device, most recently trashed first (the same list as
/// the vault's Trash filter). A row opens the item page (Restore, Delete forever); swipe or long-press for the same.
/// Both need a connection (`restoreItem` / `purgeItem`).
struct TrashPage: View {
    @Environment(AppModel.self) private var model
    @State private var purging: Entry?

    var body: some View {
        let v = model.repo.vault
        let trash = (v?.trash ?? []).map(ItemSummary.init)
        List {
            UnopenableItems(trashed: true)
            Section {
                ForEach(trash) { s in row(s, v) }
            } footer: {
                if !trash.isEmpty {
                    Text("Items in the trash can be restored or deleted forever.")
                }
            }
            .paRow()
        }
        .overlay {
            if trash.isEmpty {
                ContentUnavailableView("The trash is empty", systemImage: "trash", description: Text("Items you move to the trash are listed here."))
            }
        }
        .listStyle(.insetGrouped)
        .paList()
        .navigationTitle("Trash")
        .navigationBarTitleDisplayMode(.inline)
        .paNavBar()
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
        return NavigationLink {
            ItemView(id: s.entry.id) {}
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
            if canWrite {
                Button { purging = s.entry } label: { Label("Delete forever", systemImage: "trash.slash") }.tint(Color.paDanger)
                if s.entry.pending == nil {
                    Button { restore(s.entry) } label: { Label("Restore", systemImage: "arrow.uturn.backward") }.tint(Color.paOk)
                }
            }
        }
        .contextMenu {
            if canWrite {
                Button { restore(s.entry) } label: { Label("Restore", systemImage: "arrow.uturn.backward") }
                Button(role: .destructive) { purging = s.entry } label: { Label("Delete forever", systemImage: "trash.slash") }
            }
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
