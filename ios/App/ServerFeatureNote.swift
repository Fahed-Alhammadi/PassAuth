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
