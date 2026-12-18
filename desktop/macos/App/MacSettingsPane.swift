/// The panes of the Settings window (⌘,): the iOS Settings pages, with AutoFill made for the Mac.
enum MacSettingsPane: String, CaseIterable, Hashable {
    case account, security, autofill, vault, appearance, about

    var title: String {
        switch self {
        case .account: "Account"
        case .security: "Account security"
        case .autofill: "AutoFill on this Mac"
        case .vault: "Vault options"
        case .appearance: "Appearance"
        case .about: "About PassAuth"
        }
    }

    var symbol: String {
        switch self {
        case .account: "person.crop.circle"
        case .security: "lock.shield"
        case .autofill: "key"
        case .vault: "archivebox"
        case .appearance: "paintpalette"
        case .about: "info.circle"
        }
    }

    /// Locked or signed out: only the panes that need no open vault.
    static func available(unlocked: Bool) -> [MacSettingsPane] {
        unlocked ? allCases : [.appearance, .about]
    }
}
