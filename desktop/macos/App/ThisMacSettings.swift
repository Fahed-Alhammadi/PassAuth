import SwiftUI

/// Settings → This Mac: start at login (hidden, in the menu bar) and the Dock icon. Background sync is in
/// Vault options, as on iOS.
struct ThisMacSettings: View {
    @AppStorage(DockPolicy.key) private var keepDock = false
    private let loginItem = LoginItem.shared

    var body: some View {
        let login = loginItem.state
        Form {
            Section {
                Toggle("Start PassAuth at login", isOn: Binding(get: { login.isOn }, set: { loginItem.set($0) }))
                    .disabled(!login.enabled)
                    .accessibilityIdentifier("thisMac.startAtLogin")
                Text("PassAuth starts in the menu bar, without opening its window.")
                    .font(.footnote).foregroundStyle(.secondary)
                if let note = login.note {
                    Text(note).font(.footnote).foregroundStyle(.secondary)
                        .accessibilityIdentifier("thisMac.startAtLogin.note")
                    if login.enabled {
                        Button("Open Login Items Settings…") { loginItem.openLoginItemsSettings() }
                    }
                }
                if let problem = loginItem.problem {
                    Text(problem).font(.footnote).foregroundStyle(Color.paDanger)
                }
                if let legacy = loginItem.legacyNote {
                    Text(legacy).font(.footnote).foregroundStyle(.secondary)
                        .accessibilityIdentifier("thisMac.legacyLoginItem")
                }
            }
            Section {
                Toggle("Keep Dock icon", isOn: $keepDock)
                    .accessibilityIdentifier("thisMac.keepDock")
                Text("With this off, PassAuth leaves the Dock when you close its window and stays in the menu bar.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .navigationTitle(MacSettingsPane.thisMac.title)
        .onAppear { loginItem.refresh() }
        .onChange(of: keepDock) { _, _ in MacShell.shared.keepDockChanged() }
    }
}
