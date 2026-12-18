import PassAuthKit

/// The Mac window's tools in the sidebar (the iOS app has them in its Generator tab and Settings),
/// shown on the same rules as the iOS Settings rows.
enum MacTool: String, CaseIterable, Hashable {
    case generator, send, health, sharedVaults, invitations, emergency

    var title: String {
        switch self {
        case .generator: "Generator"
        case .send: "Send"
        case .health: "Password health"
        case .sharedVaults: SharingText.sharedVaultsTitle
        case .invitations: InvitationText.pageTitle
        case .emergency: "Emergency access"
        }
    }

    var symbol: String {
        switch self {
        case .generator: "dice"
        case .send: "paperplane"
        case .health: "checkmark.shield"
        case .sharedVaults: "person.2"
        case .invitations: "envelope.badge"
        case .emergency: "lifepreserver"
        }
    }

    /// Shared vaults only while the account has one (or refused one); invitations only while some wait.
    static func shown(sharedVaults: Bool, refusedVaults: Bool, invitations: Int) -> [MacTool] {
        allCases.filter { t in
            switch t {
            case .sharedVaults: sharedVaults || refusedVaults
            case .invitations: invitations > 0
            default: true
            }
        }
    }
}
