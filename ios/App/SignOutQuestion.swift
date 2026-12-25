import PassAuthKit
import SwiftUI

/// "Sign out?": what leaves this device and, when it keeps the account's Secret Key, the choice to
/// have it forgotten too (off by default). The key otherwise stays, so signing in here again needs only the
/// email and the master password.
struct SignOutQuestion: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.dynamicTypeSize) private var textSize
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
        .presentationDetents(Self.heights(asksAboutKey: key != .none, textSize))
    }

    /// The choice and its help line fit without scrolling at the usual text sizes. With larger text the
    /// sheet opens at full height, so that as much as possible of it shows above "Sign out".
    static func heights(asksAboutKey: Bool, _ size: DynamicTypeSize) -> Set<PresentationDetent> {
        if size >= .xxLarge { return [.large] }
        return asksAboutKey ? [.fraction(0.68), .large] : [.medium, .large]
    }
}
