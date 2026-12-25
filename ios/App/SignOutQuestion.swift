import PassAuthKit
import SwiftUI

/// "Sign out?": what leaves this device and, when it keeps the account's Secret Key, the choice to
/// have it forgotten too (off by default). The key otherwise stays, so signing in here again needs only the
/// email and the master password.
struct SignOutQuestion: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var forget = false

    var body: some View {
        let s = model.state
        let key = model.repo.secretKeyAtSignOut
        NavigationStack {
            PromptScaffold {
                Section {
                    PromptHeader(symbol: "rectangle.portrait.and.arrow.right", title: "Sign out?", subtitle: s.email)
                        .promptPlainRow()
                }
                Section {
                    Text(LogoutCopy.message(email: s.email, others: s.accounts.count > 1, pending: model.repo.offlineCount()))
                        .foregroundStyle(Color.paInk).fixedSize(horizontal: false, vertical: true)
                    if key == .kept {
                        Toggle(isOn: $forget) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(LogoutCopy.forgetKey(DeviceWord.current)).foregroundStyle(Color.paInk)
                                Text(LogoutCopy.forgetKeyHelp).font(.footnote).foregroundStyle(Color.paMuted)
                            }
                        }
                        .accessibilityIdentifier("signOut.forgetKey")
                    } else if key == .unsaved {
                        Text(LogoutCopy.unsavedKey(DeviceWord.current)).foregroundStyle(Color.paInk).fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("signOut.unsavedKey")
                    }
                }
                .paRow()
            } actions: {
                PrimaryButton(title: "Sign out", destructive: true) {
                    let forget = forget && key == .kept
                    dismiss()
                    model.run { await model.logOut(forgetSecretKey: forget) }
                }
                .accessibilityIdentifier("signOut.confirm")
            }
            .navigationTitle("Sign out")
            .navigationBarTitleDisplayMode(.inline)
            .paNavBar()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
        }
        // The choice and its help line fit without scrolling at the usual text sizes.
        .presentationDetents(key == .none ? [.medium, .large] : [.fraction(0.68), .large])
    }
}
