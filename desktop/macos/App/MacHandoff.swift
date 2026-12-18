import Foundation
import PassAuthKit

/// What the Mac app leaves for its Safari and AutoFill extensions so they can sign in as their own
/// devices without asking for the server, email and Secret Key again: the hand-off item
/// (`io.passauth.desktop.handoff` in the AutoFill extension's Keychain group), the same JSON the
/// desktop app wrote (`autofill_handoff` in desktop/src-tauri, desktop/src/handoff.ts). Never tokens
/// or vault keys: each extension gets its own session.
enum MacHandoff {
    enum Action: Equatable {
        case write(Data)
        case none
    }

    /// A cleared hand-off: the extensions get no hint.
    static let cleared = Data("{}".utf8)

    /// Written whenever the active account is unlocked; cleared once no account is signed in on this
    /// Mac (the desktop app cleared it on "Change server"); otherwise left as it is.
    static func action(status: Status, signedIn: Bool, server: String, email: String, secretKey: String?) -> Action {
        if !signedIn { return .write(cleared) }
        guard status == .unlocked, !server.isEmpty, !email.isEmpty else { return .none }
        var o = ["server": server, "email": email]
        if let secretKey, !secretKey.isEmpty { o["secretKey"] = secretKey }
        guard let d = try? JSONSerialization.data(withJSONObject: o, options: [.sortedKeys]) else { return .none }
        return .write(d)
    }
}

extension MacHandoff {
    /// The data written in this run (skips identical writes).
    @MainActor private static var written: Data?

    /// Apply the hand-off rule to the current state (called whenever the status or the active
    /// account changes).
    @MainActor
    static func update(_ repo: VaultRepository) {
        let s = repo.state
        guard s.loaded else { return }
        let signedIn = s.accounts.contains { $0.status == .locked || $0.status == .unlocked }
        let secretKey = s.status == .unlocked ? repo.activeRememberedSecretKey() : nil
        guard case .write(let data) = action(status: s.status, signedIn: signedIn, server: s.server, email: s.email, secretKey: secretKey),
              data != written
        else { return }
        if Keychain.writeDesktopHandoff(data) { written = data }
    }
}
