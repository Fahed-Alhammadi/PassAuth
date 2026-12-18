import PassAuthKit
import SwiftUI

/// Open a Send someone shared with a link: paste the whole link (the key is the part after #),
/// see who sent it and when it expires, then open it (a password first, when it has one). Opening
/// counts as a view on the sender's server, so it waits for the user's click.
struct OpenSendTool: View {
    @Environment(AppModel.self) private var model
    @State private var link = ""
    @State private var parts: SendLinkParts?
    @State private var info: PublicSendInfo?
    @State private var name: String?
    @State private var password = ""
    @State private var opened: OpenedSend?
    @State private var error: String?
    @State private var busy = false
    @State private var reveal = false

    var body: some View {
        Form {
            Section {
                TextField("Send link", text: $link, prompt: Text("https://…/send/…#…"))
                    .onSubmit(check)
                    .onChange(of: link) { _, _ in reset() }
                HStack {
                    Spacer()
                    Button("Continue", action: check).disabled(link.trimmingCharacters(in: .whitespaces).isEmpty || busy)
                }
            } footer: {
                Text("The text is decrypted on this Mac. Your server never sees it.")
            }
            if let error {
                Section { ToolNote(text: error, warn: true) }
            }
            if let info, opened == nil {
                Section {
                    if let name { LabeledContent("Name", value: name) }
                    if let s = info.sender { LabeledContent("From", value: s) }
                    if let e = info.expiresAt { LabeledContent("Expires", value: ToolDate.text(e)) }
                    if info.needsPassword {
                        SecureField("Password", text: $password).onSubmit(openIt)
                    }
                    HStack {
                        Spacer()
                        Button("Open", action: openIt)
                            .disabled(busy || (info.needsPassword && password.isEmpty))
                            .keyboardShortcut(.defaultAction)
                    }
                }
            }
            if let opened {
                Section(opened.name.isEmpty ? "Send" : opened.name) {
                    Text(reveal ? opened.text : String(repeating: "•", count: min(24, max(8, opened.text.count))))
                        .font(.body.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    HStack {
                        Button(reveal ? "Hide" : "Show") { reveal.toggle() }
                        Button("Copy") { model.copy(opened.text, "Text") }
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    private func reset() {
        parts = nil
        info = nil
        name = nil
        opened = nil
        error = nil
        password = ""
        reveal = false
    }

    private func check() {
        reset()
        guard let p = ReceivedSend.parse(link) else {
            error = ReceivedSend.badLink
            return
        }
        busy = true
        Task {
            defer { busy = false }
            do {
                let got = try await ReceivedSend.fetch(p)
                parts = p
                info = got.info
                name = got.name
            } catch {
                self.error = errorMessage(error)
            }
        }
    }

    private func openIt() {
        guard let parts, let info else { return }
        busy = true
        Task {
            defer { busy = false }
            do {
                opened = try await ReceivedSend.open(parts, info, password: info.needsPassword ? password : nil)
                password = ""
                error = nil
            } catch {
                self.error = errorMessage(error)
            }
        }
    }
}
