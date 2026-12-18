import PassAuthKit
import SwiftUI

/// Logins saved more than once (same vault, website, user name and password): combine each group
/// into one login (the others go to the trash, restorable) or keep them separate (remembered on
/// this Mac per account, like the web vault's "Keep separate").
struct DuplicatesTool: View {
    @Environment(AppModel.self) private var model
    @State private var kept: Set<String> = []

    var body: some View {
        let groups = model.repo.duplicateGroups().filter { !kept.contains($0.id) }
        VStack(alignment: .leading, spacing: 12) {
            ToolNote(text: "Logins with the same website, user name and password in one vault. Combining keeps one login with every website, note and passkey; the others go to the trash.")
            if model.repo.vault?.offline == true {
                ToolNote(text: Duplicates.offline, warn: true)
            }
            List(groups) { g in
                DuplicateGroupRow(group: g) { keep(g) }
            }
            .overlay {
                if groups.isEmpty { ContentUnavailableView("No duplicate logins", systemImage: "checkmark.circle") }
            }
        }
        .padding()
        .onAppear { kept = Self.loadKept(model.state.activeId) }
    }

    private func keep(_ g: DuplicateGroup) {
        kept.insert(g.id)
        UserDefaults.standard.set(Array(kept), forKey: Self.key(model.state.activeId))
    }

    static func key(_ account: String) -> String { "pa.duplicates-kept.\(account)" }
    static func loadKept(_ account: String) -> Set<String> {
        Set(UserDefaults.standard.stringArray(forKey: key(account)) ?? [])
    }
}

private struct DuplicateGroupRow: View {
    @Environment(AppModel.self) private var model
    let group: DuplicateGroup
    let onKeep: () -> Void
    @State private var name = ""
    @State private var totp = ""
    @State private var confirm = false
    @State private var busy = false

    var body: some View {
        let names = Array(Set(group.entries.map { $0.item.name.isEmpty ? "Untitled" : $0.item.name })).sorted()
        VStack(alignment: .leading, spacing: 8) {
            Text(group.site.isEmpty ? "Logins" : group.site).font(.headline)
            Text("\(group.entries.count) logins" + (group.username.isEmpty ? "" : " for \(group.username)"))
                .foregroundStyle(.secondary)
            if names.count > 1 {
                Picker("Name", selection: $name) {
                    ForEach(names, id: \.self) { Text($0).tag($0) }
                }
                .frame(maxWidth: 360)
            }
            if group.differentTotp {
                Picker("Verification code", selection: $totp) {
                    Text("Choose…").tag("")
                    ForEach(group.totps, id: \.secret) { t in Text(t.label).tag(t.secret) }
                }
                .frame(maxWidth: 360)
            }
            HStack {
                Button("Combine…") { confirm = true }
                    .disabled(busy || (group.differentTotp && totp.isEmpty))
                Button("Keep separate", action: onKeep)
            }
        }
        .padding(.vertical, 4)
        .onAppear { if name.isEmpty { name = group.keeper.item.name.isEmpty ? (names.first ?? "") : group.keeper.item.name } }
        .confirmationDialog("Combine \(group.entries.count) logins?", isPresented: $confirm) {
            Button("Combine") { combine() }
        } message: {
            Text("One login keeps everything. The other \(group.entries.count - 1 == 1 ? "login goes" : "logins go") to the trash.")
        }
    }

    private func combine() {
        busy = true
        Task {
            defer { busy = false }
            do {
                let merged = try Duplicates.merge(group, name: name.isEmpty ? nil : name, totp: group.differentTotp ? totp : nil)
                try await model.repo.combine(group, merged: merged)
                model.notify("Logins combined.")
            } catch {
                model.notify(errorMessage(error))
            }
        }
    }
}
