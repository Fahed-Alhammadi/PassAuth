@testable import PassAuthMac
import PassAuthCore
import PassAuthKit
import XCTest

/// What the window's item list shows for each sidebar choice and search.
final class SidebarTests: XCTestCase {
    private func entry(_ id: String, _ item: Item, vault: String = "personal", trashed: Bool = false) -> Entry {
        Entry(id: id, item: item, vaultId: vault, revision: 1, enc: EncryptedItem(id: id, vaultId: vault, key: "", data: ""),
              deletedAt: trashed ? 1 : nil)
    }

    private var vault: VaultData {
        var v = VaultData()
        v.entries = [
            entry("1", Item(name: "GitHub", favorite: true, login: Login(username: "alex"))),
            entry("2", Item(name: "bank", folder: "Work", login: Login(username: "alex.m"))),
            entry("3", Item(name: "Visa", card: Card())),
            entry("4", Item(name: "Team wiki", login: Login(username: "team")), vault: "shared"),
        ]
        v.trash = [entry("5", Item(name: "Old mail", login: Login()), trashed: true)]
        return v
    }

    func testAllListsLiveItemsSortedByName() {
        XCTAssertEqual(SidebarModel.entries(for: .all, in: vault, query: "").map(\.item.name), ["bank", "GitHub", "Team wiki", "Visa"])
    }

    func testFavorites() {
        XCTAssertEqual(SidebarModel.entries(for: .favorites, in: vault, query: "").map(\.item.name), ["GitHub"])
    }

    func testKindFolderAndVault() {
        XCTAssertEqual(SidebarModel.entries(for: .kind(.card), in: vault, query: "").map(\.id), ["3"])
        XCTAssertEqual(SidebarModel.entries(for: .folder("Work"), in: vault, query: "").map(\.id), ["2"])
        XCTAssertEqual(SidebarModel.entries(for: .vault("shared"), in: vault, query: "").map(\.id), ["4"])
    }

    func testTrashOnlyInTrash() {
        XCTAssertEqual(SidebarModel.entries(for: .trash, in: vault, query: "").map(\.id), ["5"])
        XCTAssertFalse(SidebarModel.entries(for: .all, in: vault, query: "").contains { $0.id == "5" })
    }

    func testSearchNeedsEveryWord() {
        XCTAssertEqual(Set(SidebarModel.entries(for: .all, in: vault, query: "alex").map(\.id)), ["1", "2"])
        XCTAssertEqual(SidebarModel.entries(for: .all, in: vault, query: "github wiki").count, 0)
        XCTAssertEqual(SidebarModel.entries(for: .all, in: vault, query: "team wiki").map(\.id), ["4"])
    }

    func testFoldersListed() {
        XCTAssertEqual(SidebarModel.folders(in: vault), ["Work"])
    }

    /// A tool shows its own page, not items.
    func testToolsListNoItems() {
        XCTAssertTrue(SidebarModel.entries(for: .tool(.generator), in: vault, query: "").isEmpty)
        XCTAssertTrue(SidebarSelection.tool(.send).isTool)
        XCTAssertFalse(SidebarSelection.trash.isTool)
    }
}
