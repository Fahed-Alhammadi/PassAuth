import PassAuthKit

/// What the window's sidebar shows: every live item, favourites, one type, one folder, one vault,
/// the trash, or one of the tools (generator, Send, password health…).
enum SidebarSelection: Hashable {
    case all, favorites, kind(ItemKind), folder(String), vault(String), trash, tool(MacTool)

    var isTool: Bool {
        if case .tool = self { return true }
        return false
    }
}

/// The list column's items for a sidebar choice and search, as the iOS vault list filters them.
enum SidebarModel {
    /// Live items (trashed ones only for `.trash`), sorted by name; a search keeps the items where
    /// every word matches, best first (`ItemSearch`, the same rules as every other app).
    static func entries(for selection: SidebarSelection, in vault: VaultData, query: String) -> [Entry] {
        let source = selection == .trash ? vault.trash : vault.entries
        let chosen = source.filter { e in
            switch selection {
            case .all, .trash: true
            case .favorites: e.item.favorite
            case .kind(let k): e.item.kind == k
            case .folder(let f): (e.item.folder ?? "") == f
            case .vault(let id): e.vaultId == id
            case .tool: false
            }
        }
        let sorted = chosen.sorted { $0.item.name.localizedCaseInsensitiveCompare($1.item.name) == .orderedAscending }
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        return ItemSearch.search(sorted, q, item: \.item, extra: { [ItemSummary($0).subtitle] })
    }

    /// The folders of live items, sorted by name.
    static func folders(in vault: VaultData) -> [String] {
        Set(vault.entries.compactMap { $0.item.folder }.filter { !$0.isEmpty })
            .sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }
}
