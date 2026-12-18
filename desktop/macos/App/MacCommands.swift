import PassAuthKit
import SwiftUI

/// The app's menus: File → New Item (by type, ⌘N = a login), Lock PassAuth (⌘L), Sync Now (⌘R), and
/// Edit → Find (⌘F, the vault's search field). Settings (⌘,) is SwiftUI's; Edit and Window keep their
/// standard items.
struct MacCommands: Commands {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        // Replaces "New Window": PassAuth has one main window.
        CommandGroup(replacing: .newItem) {
            Menu("New Item") {
                ForEach(ItemKind.allCases) { k in
                    if k == .login {
                        Button(k.label) { newItem(k) }.keyboardShortcut("n")
                    } else {
                        Button(k.label) { newItem(k) }
                    }
                }
            }
            .disabled(!unlocked)
        }
        CommandGroup(after: .newItem) {
            Divider()
            Button("Lock PassAuth") { MacShell.shared.lockAll() }
                .keyboardShortcut("l")
                .disabled(!unlocked)
            Button("Sync Now") { MacShell.shared.syncNow() }
                .keyboardShortcut("r")
                .disabled(!unlocked)
        }
        // Find in the vault (the toolbar's search field) in place of the text Find panel.
        CommandGroup(replacing: .textEditing) {
            Button("Find…") { MacShell.shared.focusSearch() }
                .keyboardShortcut("f")
                .disabled(!unlocked)
        }
    }

    private var unlocked: Bool {
        let s = model.state
        return s.loaded && s.status == .unlocked && !s.twoStepRequired
    }

    private func newItem(_ k: ItemKind) {
        MacShell.shared.newItemRequest = k
        // The main window may be closed (PassAuth in the menu bar): it opens the editor when it is back.
        MacShell.shared.showMainWindow(openWindow)
    }
}
