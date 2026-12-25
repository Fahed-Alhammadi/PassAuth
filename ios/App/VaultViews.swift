import PassAuthCore
import PassAuthKit
import SwiftUI

struct ListFilter: Equatable {
    enum Scope: Hashable { case all, favorites, trash }
    var scope = Scope.all
    var kind: ItemKind?
    /// nil = any, "" = no folder.
    var folder: String?
    var vaultId: String?
    /// Only logins with a verification code; their rows show it.
    var codes = false

    var active: Bool { scope != .all || kind != nil || folder != nil || vaultId != nil || codes }
}

/// List row data, like the extension's `ItemSummary`.
struct ItemSummary: Identifiable {
    let entry: Entry
    let name: String
    let subtitle: String
    let host: String
    let url: String
    var id: String { entry.id }
    var item: Item { entry.item }

    init(_ e: Entry) {
        entry = e
        let i = e.item
        host = i.siteHost
        name = i.name.isEmpty ? "Untitled" : i.name
        if let u = i.login?.username, !u.isEmpty {
            subtitle = u
        } else if !host.isEmpty {
            subtitle = host
        } else if let n = i.card?.number, n.count >= 4 {
            subtitle = "•••• \(n.suffix(4))"
        } else {
            subtitle = String((i.notes.split(separator: "\n").first ?? "").prefix(50))
        }
        let web = i.login?.urls.first { $0.match != .regex && $0.url.range(of: "^https?://", options: [.regularExpression, .caseInsensitive]) != nil }?.url
        url = web ?? (host.isEmpty ? "" : "https://\(host)")
    }
}

/// What the editor sheet edits.
enum EditTarget: Identifiable {
    case new(ItemKind)
    case edit(String)
    var id: String {
        switch self {
        case .new(let k): "new:\(k.rawValue)"
        case .edit(let id): "edit:\(id)"
        }
    }

    /// The editor to show when `asked` for one. A keyboard shortcut also works while an editor is
    /// open: that one stays, with what was typed in it.
    static func next(_ now: EditTarget?, _ asked: EditTarget, editing: Bool) -> EditTarget? {
        now ?? (editing ? nil : asked)
    }
}

struct VaultTab: View {
    @Environment(AppModel.self) private var model
    @State private var path: [String] = []
    @State private var query = ""
    @State private var filter = ListFilter()
    @State private var editing: EditTarget?
    @Environment(\.horizontalSizeClass) private var sizeClass

    /// iPad with room for both: the list on the left, the item on the right. An iPhone keeps the one
    /// column, also in landscape. The open item (`path`) carries over when the window changes size.
    static func splits(_ idiom: UIUserInterfaceIdiom, _ sizeClass: UserInterfaceSizeClass?) -> Bool {
        idiom == .pad && sizeClass == .regular
    }

    var body: some View {
        Group {
            if Self.splits(UIDevice.current.userInterfaceIdiom, sizeClass) { split } else { stack }
        }
        .sheet(item: $editing) { target in
            EditSheet(target: target) { savedId in
                if case .new = target, let savedId { path = [savedId] }
            }
        }
    }
}

extension VaultTab {
    private func edit(_ id: String) { editing = EditTarget.next(editing, .edit(id), editing: model.drafts.editing) }

    private var stack: some View {
        NavigationStack(path: $path) {
            VaultList(query: $query, filter: $filter, editing: $editing)
                .navigationDestination(for: String.self) { id in
                    ItemView(id: id) { edit(id) }
                }
        }
    }

    private var split: some View {
        NavigationSplitView {
            VaultList(query: $query, filter: $filter, editing: $editing,
                      selection: Binding(get: { path.last }, set: { path = $0.map { [$0] } ?? [] }))
                .navigationSplitViewColumnWidth(min: 320, ideal: 380, max: 460)
        } detail: {
            NavigationStack {
                if let id = path.last {
                    ItemView(id: id, onEdit: { edit(id) }, onClose: { path = [] })
                        // Another item starts fresh (revealed fields, open questions).
                        .id(id)
                } else {
                    ContentUnavailableView("No item selected", systemImage: "lock.shield", description: Text("Choose an item from the list."))
                        .background(Color.paBackground.ignoresSafeArea())
                }
            }
        }
        .navigationSplitViewStyle(.balanced)
        // Until the first tab switch the columns start below the tab bar: no white band above them.
        .background(Color.paBackground.ignoresSafeArea())
    }
}

struct EditSheet: View {
    @Environment(AppModel.self) private var model
    let target: EditTarget
    let onSaved: (String?) -> Void

    var body: some View {
        switch target {
        case .new(let kind):
            EditView(entry: nil, kind: kind, onSaved: onSaved)
        case .edit(let id):
            if let e = model.repo.vault?.get(id) {
                EditView(entry: e, kind: e.item.kind, onSaved: onSaved)
            }
        }
    }
}

private struct VaultList: View {
    @Environment(AppModel.self) private var model
    @Binding var query: String
    @Binding var filter: ListFilter
    @Binding var editing: EditTarget?
    /// The item shown beside the list (iPad); nil: a row opens its item on top of the list.
    var selection: Binding<String?>?
    @State private var searching = false
    @AppStorage(VaultSort.key) private var sort = VaultSort.name
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var autofillOff = false
    /// One clock for every code on screen.
    @State private var clock = CodeClock()
    @State private var trashing: Entry?
    @State private var purging: Entry?
    /// The section of the row that asked (a favorite is listed twice; one row shows the dialog).
    @State private var askingIn = ""
    /// A page opened from a notice (invitations, what the server's policies ask for).
    @State private var noticeTarget: VaultNoticeTarget?
    /// The vault that couldn't be loaded after signing in is asked for again.
    @State private var loading = false

    var body: some View {
        let v = model.repo.vault
        let source = filter.scope == .trash ? (v?.trash ?? []) : (v?.entries ?? [])
        // The trash keeps its own order, most recent first.
        let all = (filter.scope == .trash ? source : sort.apply(source, \.item)).map(ItemSummary.init)
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        let filtered = all.filter { s in
            (filter.kind == nil || s.item.kind == filter.kind)
                && (filter.folder == nil || (s.item.folder ?? "") == filter.folder)
                && (filter.vaultId == nil || s.entry.vaultId == filter.vaultId)
                && (filter.scope != .favorites || s.item.favorite)
                && (!filter.codes || setupKey(s.item) != nil)
        }
        // Every word in the name, user name, any website, tags or folder; name/website prefixes first.
        let found = ItemSearch.search(filtered, q, item: \.item, extra: { [$0.subtitle] })
        List(selection: selection) {
            if v?.offline == true {
                Section {
                    // A server this app no longer uses (no signed sharing) is said as such.
                    if let problem = model.repo.serverProblem {
                        Notice(text: problem + " Showing the copy of your vault saved on this device.", kind: .error)
                            .listRowInsets(EdgeInsets()).listRowBackground(Color.clear)
                            .accessibilityIdentifier("vault.serverProblem")
                    } else {
                        Notice(text: "You're offline. Showing the copy of your vault saved on this device.")
                            .listRowInsets(EdgeInsets()).listRowBackground(Color.clear)
                    }
                }
            }
            OfflineStatusSection()
            ManifestWarnings()
            UnopenableItems(trashed: filter.scope == .trash)
            if let r = v?.rollback {
                Section {
                    Notice(text: r.notice, kind: .error)
                        .listRowInsets(EdgeInsets()).listRowBackground(Color.clear)
                        .accessibilityIdentifier("vault.rollbackNotice")
                }
            }
            if q.isEmpty && !filter.active {
                VaultNotices(target: $noticeTarget, autofillOff: autofillOff)
            }
            if filter.active {
                Section {
                    HStack {
                        Image(systemName: "line.3.horizontal.decrease.circle.fill").foregroundStyle(Color.paAccent)
                        Text(filterSummary(v)).font(.subheadline).lineLimit(2)
                        Spacer()
                        Button("Clear") { filter = ListFilter() }.font(.subheadline.weight(.medium))
                    }
                    .paRow()
                }
            }
            if let v {
                if filter.active || !q.isEmpty {
                    let title = filter.scope == .trash ? "Trash" : !q.isEmpty ? "Search results" : "Filtered items"
                    section(title, found)
                    if found.isEmpty {
                        Text(filter.scope == .trash && q.isEmpty ? "The trash is empty." : "No items match. Try another search or clear the filters.")
                            .foregroundStyle(Color.paMuted).listRowBackground(Color.clear)
                    }
                    if filter.scope == .trash && !found.isEmpty {
                        Text(TrashText.rule(model.repo.trashDays)).font(.footnote).foregroundStyle(Color.paMuted).listRowBackground(Color.clear)
                    }
                } else if v.entries.isEmpty {
                    ContentUnavailableView {
                        Label("Your vault is empty", systemImage: "lock.shield")
                    } description: {
                        Text("Save your first login and it's encrypted on this device before it reaches your server.")
                    } actions: {
                        Button("New login") { editing = .new(.login) }.buttonStyle(.borderedProminent)
                        Button("Import from another app") { model.openWebVault("/import") }
                            .accessibilityHint("Opens in the browser")
                            .accessibilityIdentifier("vault.import")
                        Text("Importing happens in the web vault, in your browser.")
                            .font(.footnote).foregroundStyle(Color.paMuted).multilineTextAlignment(.center)
                    }
                    .listRowBackground(Color.clear)
                } else {
                    let favorites = all.filter(\.item.favorite)
                    if !favorites.isEmpty { section("Favorites", favorites) }
                    section("All items", all)
                }
            } else if let problem = model.repo.firstSyncError {
                ContentUnavailableView {
                    Label("Your vault couldn't be loaded", systemImage: "arrow.clockwise.icloud")
                } description: {
                    Text(problem)
                } actions: {
                    Button(loading ? "Trying again…" : "Try again", action: loadAgain)
                        .buttonStyle(.borderedProminent)
                        .disabled(loading)
                        .accessibilityIdentifier("vault.tryAgain")
                }
                .listRowBackground(Color.clear)
            } else {
                ProgressView().frame(maxWidth: .infinity).listRowBackground(Color.clear)
            }
        }
        .listStyle(.insetGrouped)
        .paList()
        .searchable(text: $query, isPresented: $searching, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search vault")
        .refreshable {
            do { try await model.repo.sync() } catch { model.notify("Sync failed: \(errorMessage(error))") }
        }
        .task(id: "\(scenePhase == .active)|\(noticeTarget == nil)") {
            if scenePhase == .active { autofillOff = await CredentialIdentitySync.isEnabled(timeout: .seconds(3)) == false }
        }
        .task(id: filter.codes) { if filter.codes { await clock.run() } }
        .background {
            // Not behind an open editor: the typing would go to the search field.
            ShortcutButton(title: "Search vault", key: "f") { if editing == nil && !model.drafts.editing { searching = true } }
            ShortcutButton(title: "New login", key: "n") { editing = EditTarget.next(editing, .new(.login), editing: model.drafts.editing) }
        }
        .sheet(item: $noticeTarget) { VaultNoticeSheet(target: $0) }
        .navigationTitle(filter.scope == .trash ? "Trash" : "Vault")
        .navigationBarTitleDisplayMode(.inline)
        .paNavBar()
        .toolbar {
            ToolbarItem(placement: .topBarLeading) { LogoMark(height: 26) }
            ToolbarItemGroup(placement: .topBarTrailing) {
                FilterMenu(filter: $filter, sort: $sort)
                Menu {
                    ForEach(ItemKind.allCases) { k in
                        Button { editing = .new(k) } label: { Label(k.label, systemImage: k.symbol) }
                    }
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel("New item")
                .accessibilityIdentifier("newItem")
                AccountMenu()
            }
        }
    }

    private func loadAgain() {
        guard !loading else { return }
        loading = true
        Task {
            // Its error replaces the one shown.
            try? await model.repo.sync()
            loading = false
        }
    }

    /// Whether `e` is the entry a confirmation is open for (the dialog hangs off its row).
    private func asking(_ which: Binding<Entry?>, _ e: Entry, in section: String) -> Binding<Bool> {
        Binding(get: { which.wrappedValue?.id == e.id && askingIn == section }, set: { if !$0 { which.wrappedValue = nil } })
    }

    private func filterSummary(_ v: VaultData?) -> String {
        var parts: [String] = []
        switch filter.scope {
        case .favorites: parts.append("Favorites")
        case .trash: parts.append("Trash")
        case .all: break
        }
        if filter.codes { parts.append("With verification code") }
        if let k = filter.kind { parts.append(k.label) }
        if let f = filter.folder { parts.append(f.isEmpty ? "No folder" : "Folder \(f)") }
        if let id = filter.vaultId { parts.append(v?.vaultName(id) ?? "Vault") }
        return parts.joined(separator: " · ")
    }

    @ViewBuilder
    private func section(_ title: String, _ items: [ItemSummary]) -> some View {
        if !items.isEmpty {
            Section {
                ForEach(items) { s in row(s, in: title) }
            } header: {
                HStack {
                    Text(title)
                    Spacer()
                    Text("\(items.count)")
                }
            }
        }
    }

    private func row(_ s: ItemSummary, in section: String) -> some View {
        let canWrite = model.repo.vault?.canWrite(s.entry) ?? false
        let login = s.item.login
        let trashed = s.entry.deletedAt != nil
        let canRestore = ItemActions.canRestore(canWrite: canWrite, pending: s.entry.pending?.kind)
        let canPurge = ItemActions.canPurge(canWrite: canWrite, pending: s.entry.pending?.kind)
        return NavigationLink(value: s.entry.id) {
            // Large text: the code under the name, so neither is squeezed.
            let row = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(alignment: .leading, spacing: 0)) : AnyLayout(HStackLayout(spacing: PA.Space.s))
            row {
                ItemRow(summary: s)
                if filter.codes, !trashed, let key = setupKey(s.item) {
                    if !typeSize.isAccessibilitySize { Spacer(minLength: 0) }
                    CodeButton(secret: key, name: s.name, clock: clock)
                }
            }
        }
        .textCase(nil)
        .listRowBackground(selection?.wrappedValue == s.entry.id ? Color.paAccentSoft : Color.paSurface)
        .swipeActions(edge: .leading, allowsFullSwipe: true) {
            if !trashed, let p = login?.password, !p.isEmpty {
                Button { model.copy(p, "Password") } label: { Label("Copy password", systemImage: "key") }.tint(Color.paAccent)
            }
            if !trashed, let u = login?.username, !u.isEmpty {
                Button { model.copy(u, "Username") } label: { Label("Copy username", systemImage: "person") }.tint(.indigo)
            }
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            if trashed {
                // Not the destructive role: these ask first, the row stays where it is.
                if canPurge {
                    Button { askingIn = section; purging = s.entry } label: { Label("Delete forever", systemImage: "trash.slash") }.tint(Color.paDanger)
                }
                if canRestore {
                    Button {
                        model.run {
                            try await model.repo.restoreItem(s.entry)
                            model.notify("Item restored.")
                        }
                    } label: { Label("Restore", systemImage: "arrow.uturn.backward") }.tint(Color.paOk)
                }
            } else if canWrite {
                Button { askingIn = section; trashing = s.entry } label: { Label("Move to trash", systemImage: "trash") }.tint(Color.paDanger)
                Button {
                    model.run { try await model.repo.setFavorite(s.entry, !s.item.favorite) }
                } label: {
                    Label(s.item.favorite ? "Remove from favorites" : "Add to favorites", systemImage: s.item.favorite ? "star.slash" : "star")
                }.tint(.orange)
            }
        }
        .confirmationDialog("Move to trash?", isPresented: asking($trashing, s.entry, in: section), titleVisibility: .visible) {
            Button("Move to trash", role: .destructive) {
                model.run {
                    try await model.repo.trashItem(s.entry)
                    model.notify(model.repo.lastWriteQueued ? OfflineText.trashedWaiting : "Moved to trash.")
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("“\(s.name)” can be restored from the trash.")
        }
        .confirmationDialog("Delete forever?", isPresented: asking($purging, s.entry, in: section), titleVisibility: .visible) {
            Button("Delete forever", role: .destructive) {
                model.run {
                    try await model.repo.purgeItem(s.entry)
                    model.notify("Item deleted.")
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("“\(s.name)” will be deleted for good. This can't be undone.")
        }
        .contextMenu {
            if !trashed {
                if let u = login?.username, !u.isEmpty { Button { model.copy(u, "Username") } label: { Label("Copy username", systemImage: "person") } }
                if let p = login?.password, !p.isEmpty { Button { model.copy(p, "Password") } label: { Label("Copy password", systemImage: "key") } }
                if let t = setupKey(s.item) {
                    Button { model.copyTotp(t) } label: { Label("Copy verification code", systemImage: "clock") }
                }
                if !s.url.isEmpty { Button { model.open(s.url) } label: { Label("Open \(s.host)", systemImage: "safari") } }
                if canWrite {
                    Divider()
                    Button { editing = .edit(s.entry.id) } label: { Label("Edit", systemImage: "pencil") }
                    Button { model.run { try await model.repo.setFavorite(s.entry, !s.item.favorite) } } label: {
                        Label(s.item.favorite ? "Remove from favorites" : "Add to favorites", systemImage: s.item.favorite ? "star.slash" : "star")
                    }
                    Button(role: .destructive) { askingIn = section; trashing = s.entry } label: { Label("Move to trash", systemImage: "trash") }
                }
            } else {
                if canRestore {
                    Button {
                        model.run {
                            try await model.repo.restoreItem(s.entry)
                            model.notify("Item restored.")
                        }
                    } label: { Label("Restore", systemImage: "arrow.uturn.backward") }
                }
                if canPurge {
                    Button(role: .destructive) { askingIn = section; purging = s.entry } label: { Label("Delete forever", systemImage: "trash.slash") }
                }
            }
        }
    }
}

/// The time the codes on screen are worked out for, once a second while the list shows codes. Only
/// rows on screen read it, so only their codes are computed.
@MainActor
@Observable
final class CodeClock {
    private(set) var now = Date()

    func run() async {
        while !Task.isCancelled {
            now = Date()
            try? await Task.sleep(for: .seconds(1))
        }
    }
}

/// A login's live code in the list, with its ring; a tap copies it.
private struct CodeButton: View {
    @Environment(AppModel.self) private var model
    let secret: String
    let name: String
    let clock: CodeClock

    var body: some View {
        if let c = try? totpCode(secret: secret, unixSeconds: UInt64(clock.now.timeIntervalSince1970)) {
            Button { model.copyTotp(secret) } label: {
                HStack(spacing: PA.Space.s) {
                    Text(c.code.count == 6 ? "\(c.code.prefix(3)) \(c.code.suffix(3))" : c.code)
                        .font(.body.monospacedDigit().weight(.semibold)).foregroundStyle(Color.paAccent)
                    TotpRing(remaining: Int(c.remaining), period: Int(c.period), size: 24)
                }
                .frame(minHeight: 44)
                .contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("Copy verification code for \(name)")
            .accessibilityValue(spelled(c.code))
            .accessibilityIdentifier("code:\(name)")
        } else {
            Text("Invalid setup key").font(.footnote).foregroundStyle(Color.paDanger)
        }
    }
}

struct ItemRow: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    let summary: ItemSummary

    var body: some View {
        // Large text: the name and the user name wrap instead of being cut off.
        let lines: Int? = typeSize.isAccessibilitySize ? nil : 1
        HStack(spacing: PA.Space.m) {
            SiteIcon(host: summary.host, name: summary.name, kind: summary.item.kind)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 4) {
                    Text(summary.name).foregroundStyle(Color.paInk).lineLimit(lines)
                    if summary.item.favorite {
                        Image(systemName: "star.fill").font(.caption2).foregroundStyle(Color.paAccent).accessibilityLabel("Favorite")
                    }
                }
                if !summary.subtitle.isEmpty {
                    Text(summary.subtitle).font(.subheadline).foregroundStyle(Color.paMuted).lineLimit(lines)
                }
                if let mark = summary.entry.pending { OfflineMarker(mark: mark) }
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("item:\(summary.name)")
    }
}

private struct FilterMenu: View {
    @Environment(AppModel.self) private var model
    @Binding var filter: ListFilter
    @Binding var sort: VaultSort

    var body: some View {
        let v = model.repo.vault
        let folders = v?.folders ?? []
        Menu {
            Picker("Show", selection: $filter.scope) {
                Label("All items", systemImage: "tray.full").tag(ListFilter.Scope.all)
                Label("Favorites", systemImage: "star").tag(ListFilter.Scope.favorites)
                Label("Trash", systemImage: "trash").tag(ListFilter.Scope.trash)
            }
            .pickerStyle(.inline)
            Toggle(isOn: $filter.codes) { Label("With verification code", systemImage: "clock") }
            Picker(selection: $filter.kind) {
                Text("All types").tag(ItemKind?.none)
                ForEach(ItemKind.allCases) { Label($0.label, systemImage: $0.symbol).tag(ItemKind?.some($0)) }
            } label: {
                Label("Type", systemImage: "square.grid.2x2")
            }
            .pickerStyle(.menu)
            Picker(selection: $filter.folder) {
                Text("All folders").tag(String?.none)
                Text("No folder").tag(String?.some(""))
                ForEach(folders, id: \.self) { Text($0).tag(String?.some($0)) }
            } label: {
                Label("Folder", systemImage: "folder")
            }
            .pickerStyle(.menu)
            if (v?.vaults.count ?? 0) > 1 {
                Picker(selection: $filter.vaultId) {
                    Text("All vaults").tag(String?.none)
                    ForEach(v?.vaults ?? []) { Text($0.name).tag(String?.some($0.id)) }
                } label: {
                    Label("Vault", systemImage: "lock.rectangle.stack")
                }
                .pickerStyle(.menu)
            }
            Picker(selection: $sort) {
                ForEach(VaultSort.allCases) { Text($0.label).tag($0) }
            } label: {
                Label("Sort by", systemImage: "arrow.up.arrow.down")
            }
            .pickerStyle(.menu)
            if filter.active {
                Divider()
                Button("Clear filters", role: .destructive) { filter = ListFilter() }
            }
        } label: {
            Image(systemName: filter.active ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
        }
        .accessibilityLabel("Filters and sorting")
        .accessibilityIdentifier("filters")
    }
}

/// Account menu: who is signed in, other accounts to switch to, add account, lock, web vault, sign out.
struct AccountMenu: View {
    @Environment(AppModel.self) private var model
    @State private var confirmLogout = false

    var body: some View {
        let s = model.state
        Menu {
            Section(s.name.isEmpty ? s.email : "\(s.name) · \(s.email)") {
                Text(hostOf(s.server))
            }
            ForEach(s.accounts.filter { $0.id != s.activeId }) { a in
                Button {
                    model.run { try await model.repo.switchAccount(a.id) }
                } label: {
                    Label {
                        Text(a.name.isEmpty ? a.email : a.name)
                        Text("\(hostOf(a.server)) · \(statusLabel(a.status))")
                    } icon: {
                        Image(systemName: "person.crop.circle")
                    }
                }
            }
            if s.accounts.count < maxAccounts {
                Button { model.run { try await model.repo.addAccount() } } label: { Label("Add account", systemImage: "person.badge.plus") }
            }
            Divider()
            Button { model.run { await model.repo.lockActive() } } label: { Label("Lock", systemImage: "lock") }
            Button { model.openWebVault() } label: { Label("Open web vault", systemImage: "safari") }
            Button(role: .destructive) { confirmLogout = true } label: { Label("Sign out…", systemImage: "rectangle.portrait.and.arrow.right") }
        } label: {
            AccountAvatar(id: s.activeId, name: s.name, email: s.email, size: 30)
        }
        .accessibilityLabel("Account menu: \(s.name.isEmpty ? s.email : s.name)")
        .accessibilityIdentifier("accountMenu")
        .confirmationDialog("Sign out?", isPresented: $confirmLogout, titleVisibility: .visible) {
            Button("Sign out", role: .destructive) { model.run { await model.logOut() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(LogoutCopy.message(email: s.email, others: s.accounts.count > 1, pending: model.repo.offlineCount()))
        }
    }
}
