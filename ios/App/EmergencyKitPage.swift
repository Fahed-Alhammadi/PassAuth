import PassAuthKit
import SwiftUI

/// Settings → Account security → Emergency Kit: the Secret Key this device keeps, shown and saved
/// again after the master password was checked. The key leaves this page's memory when it closes.
struct EmergencyKitPage: View {
    @Environment(AppModel.self) private var model
    @State private var password = ""
    @State private var busy = false
    @State private var error: String?
    @State private var key: String?
    @State private var kit: EmergencyKitPDF?
    @State private var left = false

    var body: some View {
        let s = model.state
        Form {
            Section {
                Text("The Emergency Kit has your server, email and Secret Key, with a line to write your master password on. You need the key and your master password to sign in on a new device.")
                    .foregroundStyle(Color.paInk)
            }
            .paRow()
            if !s.secretKeyRequired {
                Section {
                    Text("This account doesn't use a Secret Key: your email and master password are enough to sign in. You can turn a Secret Key on under Change master password.")
                        .foregroundStyle(Color.paMuted)
                        .accessibilityIdentifier("kit.noKey")
                }
                .paRow()
            } else if !s.secretKeyStored {
                Section {
                    Text("This device doesn't have your Secret Key. Use the Emergency Kit you saved, or open the kit on a device where you signed in with the key.")
                        .foregroundStyle(Color.paMuted)
                        .accessibilityIdentifier("kit.notHere")
                }
                .paRow()
            } else if let key {
                SecretKeySection(secretKey: key, kit: kit)
            } else {
                Section {
                    SecretInput(label: "Master password", text: $password, mono: false, identifier: "kit.password", submit: show)
                    ErrorText(text: error)
                    Button(action: show) {
                        HStack {
                            Text(busy ? "Checking…" : "Show Secret Key").fontWeight(.semibold)
                            if busy { Spacer(); ProgressView() }
                        }
                    }
                    .disabled(busy || password.isEmpty)
                    .accessibilityIdentifier("kit.show")
                } footer: {
                    Text("Your master password is checked on this device.")
                }
                .paRow()
            }
        }
        .paList()
        .navigationTitle("Emergency Kit")
        .navigationBarTitleDisplayMode(.inline)
        .paNavBar()
        .onAppear { left = false }
        .onDisappear {
            left = true
            password = ""
            key = nil
            kit = nil
            model.showsSecret = false
        }
    }

    private func show() {
        guard !busy, !password.isEmpty else { return }
        busy = true
        error = nil
        let typed = password
        Task {
            do {
                let k = try await model.repo.keptSecretKey(password: typed)
                password = ""
                busy = false
                // The page was closed while the password was checked: nothing to show.
                guard !left else { return }
                model.showsSecret = true
                kit = EmergencyKitPDF(data: EmergencyKit.pdf(server: model.state.server, email: model.state.email, secretKey: k))
                key = k
            } catch {
                self.error = errorMessage(error)
            }
            busy = false
        }
    }
}

/// The key with Copy and the kit (also on the sheet for a new key).
struct SecretKeySection: View {
    @Environment(AppModel.self) private var model
    let secretKey: String
    let kit: EmergencyKitPDF?

    var body: some View {
        Section("Secret Key") {
            Text(secretKey)
                .font(.body.monospaced())
                .foregroundStyle(Color.paInk)
                .privacySensitive()
                .padding(.vertical, 4)
                .accessibilityLabel("Secret Key: \(secretKey.map(String.init).joined(separator: " "))")
                .accessibilityIdentifier("newSecretKey")
            Button { model.copy(secretKey, "Secret Key") } label: { Label("Copy Secret Key", systemImage: "doc.on.doc") }
            if let kit {
                ShareLink(item: kit, preview: SharePreview("PassAuth Emergency Kit")) {
                    Label("Save or share Emergency Kit", systemImage: "square.and.arrow.up")
                }
                .accessibilityIdentifier("shareKit")
            }
        }
        .paRow()
    }
}
