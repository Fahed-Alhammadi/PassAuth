import PassAuthKit
import SwiftUI

/// The unlocked window: sidebar (types, folders, vaults, trash), the item list with search, and
/// the selected item. Editing opens the shared editor in a sheet.
struct MainWindow: View {
    @Environment(AppModel.self) private var model
    @State private var selection: SidebarSelection? = .all
    @State private var itemId: String?
    @State private var query = ""
    @State private var editing: EditTarget?
    @State private var toolSheet: ToolSheet?

    var body: some View {
        let vault = model.repo.vault ?? VaultData()
        let shown = selection ?? .all
        let entries = SidebarModel.entries(for: shown, in: vault, query: query)
        NavigationSplitView {
            sidebar(vault)
                .navigationSplitViewColumnWidth(min: 180, ideal: 210)
        } content: {
            List(entries, selection: $itemId) { e in
                ItemRow(summary: ItemSummary(e)).tag(e.id)
            }
            .overlay {
                if entries.isEmpty {
                    ContentUnavailableView(emptyText(shown), systemImage: shown == .trash ? "trash" : "tray")
                }
            }
            .paSearchable(text: $query, prompt: "Search vault")
            .navigationTitle(title(shown, vault))
            .navigationSplitViewColumnWidth(min: 260, ideal: 320)
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Menu {
                        ForEach(ItemKind.allCases) { k in
                            Button(k.label) { editing = .new(k) }
                        }
                    } label: {
                        Label("New item", systemImage: "plus")
                    }
                    .accessibilityIdentifier("vault.new")
                }
            }
        } detail: {
            if let itemId, vault.get(itemId) != nil {
                NavigationStack {
                    ItemView(id: itemId) { editing = .edit(itemId) }
                }
                .id(itemId)
            } else {
                ContentUnavailableView("No item selected", systemImage: "lock.shield")
            }
        }
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button {
                    Task { await model.repo.lockActive() }
                } label: {
                    Label("Lock", systemImage: "lock")
                }
                .help("Lock PassAuth")
                .accessibilityIdentifier("vault.lock")
            }
            ToolbarItem(placement: .primaryAction) {
                VaultToolsMenu(itemId: itemId, sheet: $toolSheet)
            }
        }
        .sheet(item: $toolSheet) { ToolSheetView(sheet: $0) }
        .sheet(item: $editing) { target in
            EditSheet(target: target) { saved in
                if let saved { itemId = saved }
            }
            .frame(minWidth: 520, idealWidth: 560, minHeight: 560, idealHeight: 640)
        }
        .sheet(item: Binding(get: { model.pendingOtp }, set: { model.pendingOtp = $0 })) { p in
            AddCodeSheet(key: p.key)
        }
        // A new device asks to sign in to this account: one request at a time (see the iOS MainView).
        .sheet(item: Binding(get: { model.authRequests.shown }, set: { _ in })) { shown in
            AuthRequestSheet(initial: shown)
        }
        .onChange(of: selection) { _, _ in itemId = nil }
    }

    private func sidebar(_ vault: VaultData) -> some View {
        List(selection: $selection) {
            Section {
                Label("All items", systemImage: "square.grid.2x2").tag(SidebarSelection.all)
                Label("Favorites", systemImage: "star").tag(SidebarSelection.favorites)
            }
            Section("Types") {
                ForEach(ItemKind.allCases) { k in
                    Label(k.label, systemImage: symbol(k)).tag(SidebarSelection.kind(k))
                }
            }
            let folders = SidebarModel.folders(in: vault)
            if !folders.isEmpty {
                Section("Folders") {
                    ForEach(folders, id: \.self) { f in
                        Label(f, systemImage: "folder").tag(SidebarSelection.folder(f))
                    }
                }
            }
            if vault.vaults.count > 1 {
                Section("Vaults") {
                    ForEach(vault.vaults) { v in
                        Label(v.name, systemImage: "shippingbox").tag(SidebarSelection.vault(v.id))
                    }
                }
            }
            Section {
                Label("Trash", systemImage: "trash").tag(SidebarSelection.trash)
                    .badge(vault.trash.count)
            }
        }
        .listStyle(.sidebar)
    }

    private func symbol(_ k: ItemKind) -> String {
        switch k {
        case .login: "person.badge.key"
        case .note: "note.text"
        case .card: "creditcard"
        case .identity: "person.text.rectangle"
        case .sshKey: "key.horizontal"
        }
    }

    private func title(_ s: SidebarSelection, _ v: VaultData) -> String {
        switch s {
        case .all: "All items"
        case .favorites: "Favorites"
        case .kind(let k): k.label
        case .folder(let f): f
        case .vault(let id): v.vaultName(id)
        case .trash: "Trash"
        }
    }

    private func emptyText(_ s: SidebarSelection) -> String {
        if !query.trimmingCharacters(in: .whitespaces).isEmpty { return "No items match" }
        return s == .trash ? "The trash is empty" : "No items"
    }
}
