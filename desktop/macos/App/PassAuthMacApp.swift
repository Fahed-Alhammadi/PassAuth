import SwiftUI

/// PassAuth for Mac: the native desktop app. It shares the iOS app's data layer (ios/Shared) and
/// screens, and embeds the AutoFill and Safari extensions. It keeps running in the menu bar when its
/// window closes (App/MacShell.swift).
@main
struct PassAuthMacApp: App {
    @NSApplicationDelegateAdaptor(MacAppDelegate.self) private var delegate
    @State private var model: AppModel

    init() {
        let model = AppModel()
        _model = State(initialValue: model)
        // Dock icon, start at login, vault timeout triggers, background sync (App/MacShell.swift).
        MacShell.shared.attach(model)
        // Updates (App/Updater.swift): the daily check, when the switch allows it. Never in a test run.
        UpdaterController.shared.start()
    }

    var body: some Scene {
        WindowGroup(id: MacShell.mainWindowId) {
            MacRootView()
                .environment(model)
                .tint(Color.paAccent)
                .frame(minWidth: 800, minHeight: 520)
                // Authenticator links (otpauth://) go to the open window instead of opening another one.
                .handlesExternalEvents(preferring: ["*"], allowing: ["*"])
        }
        .defaultSize(width: 1100, height: 720)
        .commands {
            UpdateCommands()
            MacCommands(model: model)
        }

        // ⌘, (PassAuth → Settings…). `SwiftUI.` because PassAuthKit has its own `Settings`.
        SwiftUI.Settings {
            MacSettingsWindow()
                .environment(model)
                .tint(Color.paAccent)
        }

        // The menu bar: state, search and copy, Lock (App/MenuBar.swift).
        MenuBarExtra {
            MenuBarContent()
                .environment(model)
                .tint(Color.paAccent)
        } label: {
            MenuBarLabel(model: model)
        }
        .menuBarExtraStyle(.window)
    }
}
