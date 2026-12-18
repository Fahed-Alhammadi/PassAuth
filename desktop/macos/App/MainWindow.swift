import PassAuthKit
import SwiftUI

/// The unlocked window: the sidebar (items by type, folder and vault, the trash, then the tools),
/// and either the item list with the selected item next to it, or the chosen tool's page.
/// Editing opens the shared editor in a sheet.
struct MainWindow: View {
    @Environment(AppModel.self) private var model
    @State private var selection: SidebarSelection? = .all
    @State private var itemId: String?
    @State private var query = ""
    @State private var editing: EditTarget?
    /// A page opened from a vault notice (invitations, what the server's policies ask for).
    @State private var noticeTarget: VaultNoticeTarget?
    @State private var toolSheet: ToolSheet?
    /// The item the Delete key asked to move to the trash.
    @State private var trashTarget: Entry?

    var body: some View {
        let vault = model.repo.vault ?? VaultData()
        let shown = selection ?? .all
        let tools = shownTools(vault)
        NavigationSplitView {
            sidebar(vault, tools)
                .navigationSplitViewColumnWidth(min: 190, ideal: 220)
        } detail: {
            if case .tool(let t) = shown {
                toolPage(t).id(t)
            } else {
                browser(shown, vault)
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
                if let saved {
                    if shown.isTool { selection = .all }
                    itemId = saved
                }
            }
        }
        .sheet(item: $noticeTarget) { target in
            VaultNoticeSheet(target: target)
                .paSheetSize()
        }
        .sheet(item: Binding(get: { model.pendingOtp }, set: { model.pendingOtp = $0 })) { p in
            AddCodeSheet(key: p.key)
        }
        // A new device asks to sign in to this account: one request at a time (see the iOS MainView).
        .sheet(item: Binding(get: { model.authRequests.shown }, set: { _ in })) { shown in
            AuthRequestSheet(initial: shown)
        }
        // File → New Item (App/MacCommands.swift), also from a closed window.
        .onChange(of: MacShell.shared.newItemRequest, initial: true) { _, kind in
            if let kind { editing = .new(kind); MacShell.shared.newItemRequest = nil }
        }
        .onChange(of: selection) { _, _ in itemId = nil }
        // A tool that is no longer listed (the last invitation answered): back to all items.
        .onChange(of: tools) { _, now in
            if case .tool(let t)? = selection, !now.contains(t) { selection = .all }
        }
    }

    private func shownTools(_ v: VaultData) -> [MacTool] {
        MacTool.shown(sharedVaults: v.vaults.contains { !$0.personal }, refusedVaults: !v.refused.isEmpty,
                      invitations: v.invitations.count)
    }

    // MARK: Sidebar

    private func sidebar(_ vault: VaultData, _ tools: [MacTool]) -> some View {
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
            Section("Tools") {
                ForEach(tools, id: \.self) { t in
                    toolLabel(t, vault).tag(SidebarSelection.tool(t))
                        .accessibilityIdentifier("sidebar.\(t.rawValue)")
                }
            }
        }
        .listStyle(.sidebar)
    }

    @ViewBuilder
    private func toolLabel(_ t: MacTool, _ vault: VaultData) -> some View {
        switch t {
        case .invitations:
            Label(t.title, systemImage: t.symbol).badge(vault.invitations.count)
        case .sharedVaults where !vault.refused.isEmpty, .emergency where model.repo.emergencyNotice != nil:
            Label {
                HStack {
                    Text(t.title)
                    Spacer()
                    Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Color.paDanger)
                        .accessibilityLabel("Needs attention")
                }
            } icon: {
                Image(systemName: t.symbol)
            }
        default:
            Label(t.title, systemImage: t.symbol)
        }
    }

    // MARK: Tools

    @ViewBuilder
    private func toolPage(_ t: MacTool) -> some View {
        switch t {
        // The generator has its own navigation stack (the iOS tab).
        case .generator: GeneratorTab()
        case .send: NavigationStack { SendsPage() }
        case .health: NavigationStack { HealthView() }
        case .sharedVaults: NavigationStack { SharedVaultsPage() }
        case .invitations: NavigationStack { InvitationsPage() }
        case .emergency: NavigationStack { EmergencyPage() }
        }
    }

    // MARK: Items

    private func browser(_ shown: SidebarSelection, _ vault: VaultData) -> some View {
        let entries = SidebarModel.entries(for: shown, in: vault, query: query)
        let q = query.trimmingCharacters(in: .whitespaces)
        return HSplitView {
            List(selection: $itemId) {
                VaultListNotices(trashed: shown == .trash, quiet: q.isEmpty, target: $noticeTarget)
                Section {
                    ForEach(entries) { e in
                        MacItemRow(entry: e, onEdit: { editing = .edit(e.id) })
                            .tag(e.id)
                            // Double-click edits, as in Finder and Mail.
                            .simultaneousGesture(TapGesture(count: 2).onEnded { editSelected(e.id) })
                    }
                }
            }
            // Return edits the selected item; Delete moves it to the trash (asks first).
            .onKeyPress(.return) {
                guard let itemId else { return .ignored }
                editSelected(itemId)
                return .handled
            }
            .onDeleteCommand {
                if let itemId, let e = vault.get(itemId), e.deletedAt == nil, vault.canWrite(e) { trashTarget = e }
            }
            .confirmationDialog("Move to trash?", isPresented: Binding(get: { trashTarget != nil }, set: { if !$0 { trashTarget = nil } }),
                                titleVisibility: .visible, presenting: trashTarget) { e in
                Button("Move to trash", role: .destructive) {
                    model.run {
                        try await model.repo.trashItem(e)
                        model.notify(model.repo.lastWriteQueued ? OfflineText.trashedWaiting : "Moved to trash.")
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: { e in
                Text("“\(ItemSummary(e).name)” can be restored from the trash.")
            }
            .overlay {
                if entries.isEmpty {
                    ContentUnavailableView(emptyText(shown), systemImage: shown == .trash ? "trash" : "tray")
                }
            }
            .paSearchable(text: $query, prompt: "Search vault")
            // Sidebar (190) + list (240) + item (320) must fit the window's 800-point minimum
            // (PassAuthMacApp), or the split view squeezes the sidebar off the window's edge.
            .frame(minWidth: 240, idealWidth: 320, maxWidth: 520)
            Group {
                if let itemId, vault.get(itemId) != nil {
                    NavigationStack {
                        ItemView(id: itemId) { editing = .edit(itemId) }
                    }
                    .id(itemId)
                } else {
                    ContentUnavailableView("No item selected", systemImage: "lock.shield")
                }
            }
            .frame(minWidth: 320, maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle(title(shown, vault))
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Menu {
                    ForEach(ItemKind.allCases) { k in
                        Button(k.label) { editing = .new(k) }
                    }
                } label: {
                    Label("New item", systemImage: "plus")
                }
                .help("New item")
                .accessibilityIdentifier("vault.new")
                AccountMenu()
            }
        }
    }

    /// Opens the editor for an item the user may change (not in the trash, not read-only).
    private func editSelected(_ id: String) {
        guard let v = model.repo.vault, let e = v.get(id), e.deletedAt == nil, v.canWrite(e) else { return }
        editing = .edit(id)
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
        case .tool(let t): t.title
        }
    }

    private func emptyText(_ s: SidebarSelection) -> String {
        if !query.trimmingCharacters(in: .whitespaces).isEmpty { return "No items match" }
        return s == .trash ? "The trash is empty" : "No items"
    }
}

/// An item in the window's list, with the iOS row's actions in its context menu (copy, open,
/// edit, favourite, trash; restore or delete forever in the trash). Trashing and deleting ask first.
private struct MacItemRow: View {
    @Environment(AppModel.self) private var model
    let entry: Entry
    let onEdit: () -> Void
    @State private var confirmTrash = false
    @State private var confirmPurge = false

    var body: some View {
        let s = ItemSummary(entry)
        let canWrite = model.repo.vault?.canWrite(entry) ?? false
        let login = s.item.login
        let trashed = entry.deletedAt != nil
        ItemRow(summary: s)
            .contextMenu {
                if !trashed {
                    if let u = login?.username, !u.isEmpty { Button("Copy username") { model.copy(u, "Username") } }
                    if let p = login?.password, !p.isEmpty { Button("Copy password") { model.copy(p, "Password") } }
                    if let t = login?.totp, !t.trimmingCharacters(in: .whitespaces).isEmpty {
                        Button("Copy verification code") { model.copyTotp(t) }
                    }
                    if !s.url.isEmpty { Button("Open \(s.host)") { model.open(s.url) } }
                    if canWrite {
                        Divider()
                        Button("Edit…", action: onEdit)
                        Button(s.item.favorite ? "Remove from favorites" : "Add to favorites") {
                            model.run { try await model.repo.setFavorite(entry, !s.item.favorite) }
                        }
                        Divider()
                        Button("Move to trash…", role: .destructive) { confirmTrash = true }
                    }
                } else if canWrite {
                    Button("Restore") {
                        model.run {
                            try await model.repo.restoreItem(entry)
                            model.notify("Item restored.")
                        }
                    }
                    Button("Delete forever…", role: .destructive) { confirmPurge = true }
                }
            }
            .confirmationDialog("Move to trash?", isPresented: $confirmTrash, titleVisibility: .visible) {
                Button("Move to trash", role: .destructive) {
                    model.run {
                        try await model.repo.trashItem(entry)
                        model.notify(model.repo.lastWriteQueued ? OfflineText.trashedWaiting : "Moved to trash.")
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("“\(s.name)” can be restored from the trash.")
            }
            .confirmationDialog("Delete forever?", isPresented: $confirmPurge, titleVisibility: .visible) {
                Button("Delete forever", role: .destructive) {
                    model.run {
                        try await model.repo.purgeItem(entry)
                        model.notify("Item deleted.")
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("“\(s.name)” will be deleted for good. This can't be undone.")
            }
    }
}
