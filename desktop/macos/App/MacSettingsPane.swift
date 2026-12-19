import Observation

/// The panes of the Settings window (⌘,): the iOS Settings pages, with AutoFill made for the Mac.
enum MacSettingsPane: String, CaseIterable, Hashable {
    case account, security, autofill, vault, thisMac, appearance, updates, about

    var title: String {
        switch self {
        case .account: "Account"
        case .security: "Account security"
        case .autofill: "AutoFill on this Mac"
        case .vault: "Vault options"
        case .thisMac: "This Mac"
        case .appearance: "Appearance"
        case .updates: "Software update"
        case .about: "About PassAuth"
        }
    }

    var symbol: String {
        switch self {
        case .account: "person.crop.circle"
        case .security: "lock.shield"
        case .autofill: "key"
        case .vault: "archivebox"
        case .thisMac: "desktopcomputer"
        case .appearance: "paintpalette"
        case .updates: "arrow.triangle.2.circlepath"
        case .about: "info.circle"
        }
    }

    /// Locked or signed out: only the panes that need no open vault (This Mac: start at login, Dock icon).
    static func available(unlocked: Bool) -> [MacSettingsPane] {
        unlocked ? allCases : [.thisMac, .appearance, .updates, .about]
    }
}

/// Asks the Settings window to show a pane (PassAuth → About PassAuth opens the About pane, the same page as in
/// Settings, not macOS's small standard About panel).
@MainActor @Observable
final class MacSettingsRouter {
    static let shared = MacSettingsRouter()
    /// The pane to show next; the Settings window takes it and sets it back to nil.
    var requested: MacSettingsPane?
}
