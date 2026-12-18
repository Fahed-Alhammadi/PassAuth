import AppKit
import PassAuthKit

/// Settings → Appearance → Theme on the Mac: the whole app's appearance (both windows and sheets).
enum MacTheme {
    /// The appearance for a theme; nil follows the system.
    static func appearanceName(_ t: ThemeMode) -> NSAppearance.Name? {
        switch t {
        case .system: nil
        case .light: .aqua
        case .dark: .darkAqua
        }
    }

    @MainActor
    static func apply(_ t: ThemeMode) {
        NSApp.appearance = appearanceName(t).flatMap { NSAppearance(named: $0) }
    }
}
