import PassAuthKit
import SwiftUI

/// An item's earlier versions (servers with `item_history`): pick one to see it, then restore it
/// as an ordinary edit. Restoring warns when the version lacks passkeys the item has now.
struct HistoryTool: View {
    @Environment(AppModel.self) private var model
    let itemId: String
    @State private var versions: [ItemVersion] = []
    @State private var available: Bool?
    @State private var error: String?
    @State private var opened: (version: ItemVersion, item: Item)?
    @State private var confirmRestore = false
    @State private var busy = false

    var body: some View {
        let entry = model.repo.vault?.get(itemId)
        HSplitView {
            List(versions, selection: Binding(get: { opened?.version.seq }, set: { seq in if let seq { open(seq) } })) { v in
                Text(ItemHistory.label(v, me: model.repo.activeUserId ?? "", when: ToolDate.text)).tag(v.seq)
            }
            .frame(minWidth: 220, idealWidth: 240)
            .overlay {
                if available == false {
                    ContentUnavailableView("No history", systemImage: "clock", description: Text("Your server doesn't keep earlier versions of items."))
                } else if versions.isEmpty && error == nil && available == true {
                    ContentUnavailableView("No earlier versions", systemImage: "clock")
                }
            }
            VStack(alignment: .leading, spacing: 12) {
                if let error { ToolNote(text: error, warn: true) }
                if let opened, let entry {
                    VersionPreview(item: opened.item)
                    let missing = ItemHistory.passkeysMissing(from: opened.item, current: entry.item)
                    if !missing.isEmpty {
                        ToolNote(text: "This version has no copy of \(missing.count == 1 ? "1 passkey" : "\(missing.count) passkeys") saved later. They are kept when you restore it.")
                    }
                    Spacer()
                    HStack {
                        Spacer()
                        Button("Restore this version…") { confirmRestore = true }
                            .disabled(busy || entry.pending != nil)
                    }
                } else {
                    ContentUnavailableView("Choose a version", systemImage: "doc.text.magnifyingglass")
                }
            }
            .padding()
            .frame(minWidth: 300, maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .confirmationDialog("Restore this version?", isPresented: $confirmRestore) {
            Button("Restore") { restore() }
        } message: {
            Text("The item gets this version's content. What it holds now is kept as an earlier version.")
        }
        .task { await load() }
    }

    private func load() async {
        available = await model.repo.hasItemHistory()
        guard available == true else { return }
        do {
            versions = try await model.repo.listItemVersions(itemId)
            error = nil
        } catch {
            self.error = errorMessage(error)
        }
    }

    private func open(_ seq: Int64) {
        Task {
            do {
                opened = try await model.repo.openItemVersion(itemId, seq: seq)
                error = nil
            } catch {
                self.error = errorMessage(error)
            }
        }
    }

    private func restore() {
        guard let opened, let entry = model.repo.vault?.get(itemId) else { return }
        busy = true
        Task {
            defer { busy = false }
            do {
                try await model.repo.restoreItemVersion(entry, opened.item)
                model.notify("Version restored.")
                await load()
            } catch {
                self.error = errorMessage(error)
            }
        }
    }
}

/// The fields of an earlier version, read only (secrets hidden until shown).
struct VersionPreview: View {
    let item: Item
    @State private var reveal = false

    var body: some View {
        Form {
            LabeledContent("Name", value: item.name.isEmpty ? "Untitled" : item.name)
            if let l = item.login {
                if !l.username.isEmpty { LabeledContent("User name", value: l.username) }
                if !l.password.isEmpty {
                    LabeledContent("Password") {
                        HStack {
                            Text(reveal ? l.password : String(repeating: "•", count: 12)).font(.body.monospaced()).textSelection(.enabled)
                            Button(reveal ? "Hide" : "Show") { reveal.toggle() }.buttonStyle(.link)
                        }
                    }
                }
                ForEach(Array(l.urls.enumerated()), id: \.offset) { _, u in
                    LabeledContent("Website", value: u.url)
                }
                if !(l.totp ?? "").isEmpty { LabeledContent("Verification code", value: "Set") }
            }
            if let f = item.folder, !f.isEmpty { LabeledContent("Folder", value: f) }
            if !item.notes.isEmpty { LabeledContent("Notes") { Text(item.notes).textSelection(.enabled) } }
            if !item.fields.isEmpty { LabeledContent("Custom fields", value: "\(item.fields.count)") }
        }
        .formStyle(.grouped)
    }
}
