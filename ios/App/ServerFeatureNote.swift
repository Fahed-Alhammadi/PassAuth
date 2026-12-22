import SwiftUI

/// Every feature is visible in every build. When the connected server doesn't offer one (an
/// older server version, or the admin turned it off), its control stays on screen, turned off,
/// with this note, so nothing in the app appears or disappears depending on the server.
enum ServerFeatureText {
    static func missing(_ what: String) -> String {
        "This server doesn't offer \(what). Its admin can turn it on or update the PassAuth server."
    }
    static let attachments = missing("attachments")
    static let deviceLogin = missing("sign-in with another device")
    static let send = missing("Send")
    static let emergency = missing("emergency access")
    static let avatar = missing("profile pictures")
    static let unknown = "PassAuth couldn't read your server's settings, so some actions are off. Check your connection and try again."
}

/// The server's settings couldn't be read: why controls on the page are off, and a way to ask again.
struct ServerSettingsUnknown: View {
    let retry: () -> Void
    var body: some View {
        Section {
            Notice(text: ServerFeatureText.unknown)
                .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 8, trailing: 12))
            Button("Try again", action: retry)
        }
        .paRow()
    }
}

extension View {
    /// List buttons with their own colours look the same on and off: fade one that is off.
    func fadedWhenOff() -> some View { modifier(FadedWhenOff()) }
}

private struct FadedWhenOff: ViewModifier {
    @Environment(\.isEnabled) private var isEnabled
    func body(content: Content) -> some View { content.opacity(isEnabled ? 1 : 0.4) }
}

/// The small grey note under a control the server doesn't offer.
struct ServerFeatureNote: View {
    let text: String
    var body: some View {
        Text(text)
            .font(.footnote).foregroundStyle(Color.paMuted)
            .frame(maxWidth: .infinity, alignment: .leading)
            .fixedSize(horizontal: false, vertical: true)
    }
}
