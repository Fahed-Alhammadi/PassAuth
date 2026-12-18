import SwiftUI

/// PassAuth for Mac: the native desktop app. It shares the iOS app's data layer (ios/Shared) and
/// screens, and embeds the AutoFill and Safari extensions.
@main
struct PassAuthMacApp: App {
    var body: some Scene {
        WindowGroup {
            Text("PassAuth")
                .frame(minWidth: 800, minHeight: 520)
        }
    }
}
