import SwiftUI

/// PassAuth for Mac: the native desktop app. It shares the iOS app's data layer (ios/Shared) and
/// screens, and embeds the AutoFill and Safari extensions.
@main
struct PassAuthMacApp: App {
    @State private var model = AppModel()

    init() {
        // Updates (App/Updater.swift): the daily check, when the switch allows it. Never in a test run.
        UpdaterController.shared.start()
    }

    var body: some Scene {
        WindowGroup {
            MacRootView()
                .environment(model)
                .tint(Color.paAccent)
                .frame(minWidth: 800, minHeight: 520)
        }
        .defaultSize(width: 1100, height: 720)
        .commands { UpdateCommands() }

        // ⌘, (PassAuth → Settings…). `SwiftUI.` because PassAuthKit has its own `Settings`.
        SwiftUI.Settings {
            MacSettingsWindow()
                .environment(model)
                .tint(Color.paAccent)
        }
    }
}
