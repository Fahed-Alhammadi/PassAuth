import PassAuthKit
import SwiftUI

/// The app's menus: File → New Item (by type, ⌘N = a login), Lock PassAuth (⌘L), Sync Now (⌘R). Settings (⌘,) is
/// SwiftUI's. Edit and Window keep their standard items (Find Next, Spelling and Grammar, Substitutions…): Edit →
/// Find → Find… (⌘F) reaches the vault's search field through the app delegate when no text view takes it
/// (`MacAppDelegate.performTextFinderAction`, App/MacShell.swift).
struct MacCommands: Commands {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings

    var body: some Commands {
        // PassAuth → About PassAuth: the About pane of Settings (brand panel, links, licence), not macOS's standard
        // About panel, so both places show the same page.
        CommandGroup(replacing: .appInfo) {
            Button("About PassAuth") {
                MacSettingsRouter.shared.requested = .about
                MacShell.shared.bringToFront()
                openSettings()
            }
        }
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
