import Foundation
import PassAuthKit
import SwiftUI

// A sign-in request notification names no account, and the app lists only the active account's
// requests. After a tap that finds none there, the other signed-in accounts are asked whether one
// is open (their session is enough; nothing is opened or answered), and the app offers to switch.
// Answering happens only in that account, unlocked, on the usual sheet.

struct SignInElsewhere: Equatable {
    struct Account: Equatable, Identifiable {
        let id: String
        let email: String
    }

    /// Accounts with an open request, and accounts that couldn't be asked.
    var waiting: [Account] = []
    var unknown: [Account] = []
    /// The active account's server answered; if not, nobody can say there is no request.
    var activeAsked = true

    static let nothing = "No new sign-in request was found."
    static let notAsked = "PassAuth couldn't look for the sign-in request. Check your connection, then open PassAuth again."

    /// What to say when there is nothing to offer.
    var notice: String { activeAsked ? Self.nothing : Self.notAsked }

    /// What the alert says; nil: nothing to offer.
    var message: String? {
        if !waiting.isEmpty {
            return "A sign-in request is waiting for \(waiting.map(\.email).formatted(.list(type: .and))). Switch to that account to answer it."
        }
        if activeAsked && !unknown.isEmpty { return "No new request was found for this account. Switch account to look for the request." }
        return nil
    }

    /// The accounts the alert offers to switch to.
    var offered: [Account] { waiting.isEmpty ? unknown : waiting }

    /// Ask every signed-in account but the active one. An account whose server has no sign-in
    /// requests is left out.
    @MainActor
    static func find(_ repo: VaultRepository) async -> SignInElsewhere {
        let state = repo.state
        let others = state.accounts.filter { $0.id != state.activeId && ($0.status == .locked || $0.status == .unlocked) }
        // All at once: a server that can't be reached doesn't hold up the others.
        let asked = others.map { a in (a, Task { await open(repo, a.id) }) }
        var out = SignInElsewhere()
        for (a, answer) in asked {
            let account = Account(id: a.id, email: a.email)
            switch await answer.value {
            case true?: out.waiting.append(account)
            case false?: break
            case nil: out.unknown.append(account)
            }
        }
        return out
    }

    /// Whether the account has an open request; nil: it couldn't be asked.
    @MainActor
    private static func open(_ repo: VaultRepository, _ id: String) async -> Bool? {
        guard let features = await PushCenter.features(repo, id) else { return nil }
        guard features.contains(DeviceLogin.feature) else { return false }
        guard let j = try? await repo.api.call(id, "/account/auth-requests") else { return nil }
        return !DeviceApprovals.parse(j, now: Date().timeIntervalSince1970).isEmpty
    }
}

private struct SignInElsewhereAlert: ViewModifier {
    @Environment(AppModel.self) private var model

    func body(content: Content) -> some View {
        content.alert(DeviceApprovals.title, isPresented: Binding(get: { model.signInElsewhere != nil }, set: { if !$0 { model.signInElsewhere = nil } }),
                      presenting: model.signInElsewhere) { found in
            ForEach(found.offered) { a in
                Button("Switch to \(a.email)") { model.run { try await model.repo.switchAccount(a.id) } }
            }
            Button("Cancel", role: .cancel) {}
        } message: { found in
            Text(found.message ?? "")
        }
    }
}

extension View {
    func signInElsewhereAlert() -> some View { modifier(SignInElsewhereAlert()) }
}
