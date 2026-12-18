import PassAuthKit
import SwiftUI

/// The account's vaults: create, rename, delete or leave, and for shared vaults their members.
/// Owners and admins share (a signed share and member list, compared by fingerprint) and remove
/// members (the vault key is replaced in the same request).
struct VaultsTool: View {
    @Environment(AppModel.self) private var model
    @State private var selected: String?
    @State private var creating = false
    @State private var newName = ""

    var body: some View {
        let vaults = model.repo.vault?.vaults ?? []
        HSplitView {
            VStack(alignment: .leading, spacing: 0) {
                List(vaults, selection: $selected) { v in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(v.name)
                        Text(VaultSharingText.roleLabel(v.role)).font(.caption).foregroundStyle(.secondary)
                    }
                    .tag(v.id)
                }
                Divider()
                HStack {
                    Button { creating = true } label: { Label("New vault", systemImage: "plus") }
                        .buttonStyle(.borderless)
                    Spacer()
                }
                .padding(8)
            }
            .frame(minWidth: 200, idealWidth: 220)
            Group {
                if let selected, let info = vaults.first(where: { $0.id == selected }) {
                    VaultDetail(info: info) { self.selected = nil }.id(info.id)
                } else {
                    ContentUnavailableView("Choose a vault", systemImage: "shippingbox")
                }
            }
            .frame(minWidth: 340, maxWidth: .infinity, maxHeight: .infinity)
        }
        .alert("New vault", isPresented: $creating) {
            TextField("Name", text: $newName)
            Button("Create") {
                let name = newName
                newName = ""
                model.run { selected = try await model.repo.createVault(name: name) }
            }
            Button("Cancel", role: .cancel) { newName = "" }
        }
    }
}

private struct VaultDetail: View {
    @Environment(AppModel.self) private var model
    let info: VaultInfo
    let onGone: () -> Void
    @State private var members: [VaultMemberInfo] = []
    @State private var error: String?
    @State private var renaming = false
    @State private var name = ""
    @State private var confirmDelete = false
    @State private var sharing = false
    @State private var removing: VaultMemberInfo?
    @State private var pending: PendingChange?
    @State private var busy = false

    private var manages: Bool { info.role == .owner || info.role == .admin }

    var body: some View {
        Form {
            Section {
                LabeledContent("Name", value: info.name)
                LabeledContent("Your access", value: VaultSharingText.roleLabel(info.role))
                if manages {
                    Button("Rename…") { name = info.name; renaming = true }
                }
            }
            Section {
                ForEach(members) { m in memberRow(m) }
                if manages {
                    Button("Share…") { sharing = true }.disabled(busy)
                }
            } header: {
                Text("Members")
            } footer: {
                Text("Compare a person's fingerprint with them, for example on a call, before you share with them.")
            }
            if let error {
                Section { ToolNote(text: error, warn: true) }
            }
            Section {
                if info.role == .owner {
                    Button("Delete vault…", role: .destructive) { confirmDelete = true }
                } else {
                    Button("Leave vault…", role: .destructive) { confirmDelete = true }
                }
            }
        }
        .formStyle(.grouped)
        .task { await load() }
        .alert("Rename vault", isPresented: $renaming) {
            TextField("Name", text: $name)
            Button("Save") {
                let n = name
                model.run { try await model.repo.renameVault(info.id, name: n) }
            }
            Button("Cancel", role: .cancel) {}
        }
        .confirmationDialog(info.role == .owner ? "Delete \(info.name)?" : "Leave \(info.name)?", isPresented: $confirmDelete) {
            Button(info.role == .owner ? "Delete vault" : "Leave vault", role: .destructive) {
                model.run {
                    if info.role == .owner { try await model.repo.deleteVault(info.id) } else { try await model.repo.leaveVault(info.id) }
                    onGone()
                }
            }
        } message: {
            Text(info.role == .owner ? "Every item in it is deleted for everyone it is shared with. This can't be undone." : "You lose access to its items. Its owner can share it with you again.")
        }
        .confirmationDialog("Remove \(removing?.email ?? "")?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                            presenting: removing) { m in
            Button(m.invited ? "Cancel invitation" : "Remove", role: .destructive) { remove(m, reviewed: nil, confirmed: []) }
        } message: { _ in
            Text("The vault gets a new key, so they can't open anything added later. They may have copied what they could see.")
        }
        .sheet(isPresented: $sharing) {
            VaultShareSheet(vaultId: info.id) { change in
                sharing = false
                handle(change)
            }
        }
        .sheet(item: $pending) { p in
            ChangeReviewSheet(change: p) { answer in
                pending = nil
                guard let answer else { return }
                p.retry(answer.reviewed, answer.confirmed)
            }
        }
    }

    private func memberRow(_ m: VaultMemberInfo) -> some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 2) {
                Text(m.isSelf ? "\(m.email) (you)" : m.email)
                Text(VaultSharingText.roleLabel(m.role) + (m.invited ? " · Invited" : "")).font(.caption).foregroundStyle(.secondary)
                if let f = m.fingerprint, !m.isSelf {
                    Text(f).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                }
            }
            Spacer()
            if !m.isSelf, let pin = m.pin {
                Text(pinText(pin, m.verified)).font(.caption).foregroundStyle(pin == "changed" || pin == "email_conflict" ? .orange : .secondary)
            }
            if manages && !m.isSelf && Self.rank(m.role) < Self.rank(info.role) {
                Button("Remove…") { removing = m }.buttonStyle(.borderless).disabled(busy)
            }
        }
    }

    private func pinText(_ pin: String, _ verified: Bool) -> String {
        switch pin {
        case "match": verified ? SharingText.verified : SharingText.notVerified
        case "new": "Not verified"
        case "upgraded": "New signing key"
        default: "Keys changed"
        }
    }

    static func rank(_ r: Role) -> Int {
        switch r {
        case .owner: 3
        case .admin: 2
        case .write: 1
        case .read: 0
        }
    }

    private func load() async {
        do {
            members = try await model.repo.vaultMembers(info.id)
            error = nil
        } catch {
            self.error = errorMessage(error)
        }
    }

    private func remove(_ m: VaultMemberInfo, reviewed: String?, confirmed: Set<String>) {
        busy = true
        Task {
            defer { busy = false }
            do {
                let change = try await model.repo.removeMember(info.id, userId: m.userId, reviewed: reviewed, confirmed: confirmed)
                if case .done = change {
                    model.notify(m.invited ? "Invitation cancelled." : "\(m.email) removed. The vault has a new key.")
                    await load()
                } else {
                    pending = PendingChange(change: change) { r, c in remove(m, reviewed: r, confirmed: c) }
                }
            } catch {
                self.error = errorMessage(error)
            }
        }
    }

    private func handle(_ change: VaultShareSheet.Outcome) {
        switch change {
        case .finished(let invited, let email):
            model.notify(invited ? "\(email) is invited. They see the vault once they accept." : "Shared with \(email).")
            Task { await load() }
        case .needs(let p):
            pending = p
        }
    }
}

/// A share or removal waiting for the user: the first signed member list to confirm, or people
/// to confirm as gone. `retry` runs it again with the answer.
struct PendingChange: Identifiable {
    let id = UUID()
    let change: MemberChange
    let retry: (String?, Set<String>) -> Void
}

/// Share a vault: find the person by email, compare their fingerprint, pick their access.
private struct VaultShareSheet: View {
    enum Outcome { case finished(invited: Bool, email: String), needs(PendingChange) }
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let vaultId: String
    let onDone: (Outcome) -> Void
    @State private var email = ""
    @State private var person: FoundPerson?
    @State private var role: Role = .write
    @State private var error: String?
    @State private var busy = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Share vault").font(.title2)
            HStack {
                TextField("Email address", text: $email).onSubmit(find)
                Button("Find", action: find).disabled(busy || email.isEmpty)
            }
            if let person {
                VStack(alignment: .leading, spacing: 6) {
                    Text(person.name.isEmpty ? person.email : "\(person.name) (\(person.email))")
                    Text("Fingerprint").font(.caption).foregroundStyle(.secondary)
                    Text(person.fingerprint).font(.body.monospaced()).textSelection(.enabled)
                    if person.blocked {
                        ToolNote(text: SharingText.memberKeyChanged(person.email), warn: true)
                    } else if person.pin == "match" && person.verified {
                        Label(SharingText.verified, systemImage: "checkmark.seal").foregroundStyle(.green)
                    } else {
                        ToolNote(text: "Compare this fingerprint with \(person.email), for example on a call, before you share.")
                    }
                    Picker("Access", selection: $role) {
                        ForEach([Role.read, .write, .admin], id: \.self) { r in Text(VaultSharingText.roleLabel(r)).tag(r) }
                    }
                    .frame(maxWidth: 320)
                }
            }
            if let error { ToolNote(text: error, warn: true) }
            Spacer()
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Share") { share(reviewed: nil, confirmed: []) }
                    .disabled(busy || person == nil || person?.blocked == true)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(minWidth: 460, idealWidth: 500, minHeight: 380)
    }

    private func find() {
        busy = true
        person = nil
        error = nil
        Task {
            defer { busy = false }
            do { person = try await model.repo.lookupPerson(email: email) } catch { self.error = errorMessage(error) }
        }
    }

    private func share(reviewed: String?, confirmed: Set<String>) {
        guard let person else { return }
        let role = role
        busy = true
        Task {
            defer { busy = false }
            do {
                let change = try await model.repo.shareVault(vaultId, with: person, role: role, reviewed: reviewed, confirmed: confirmed)
                if case .done(let invited) = change {
                    onDone(.finished(invited: invited, email: person.email))
                } else {
                    // Asked again with the answer from the review sheet (this sheet closes first).
                    let repo = model.repo
                    let notify = model.notify
                    onDone(.needs(PendingChange(change: change) { r, c in
                        Task { @MainActor in
                            do {
                                if case .done(let invited) = try await repo.shareVault(vaultId, with: person, role: role, reviewed: r, confirmed: c) {
                                    notify(invited ? "\(person.email) is invited. They see the vault once they accept." : "Shared with \(person.email).")
                                } else {
                                    notify("The vault's members changed. Open Share again.")
                                }
                            } catch {
                                notify(errorMessage(error))
                            }
                        }
                    }))
                }
            } catch {
                self.error = errorMessage(error)
            }
        }
    }
}

/// The first signed member list (everyone with their fingerprint) to confirm before signing, or
/// the people the signed list names whom the server no longer lists, to confirm as gone.
private struct ChangeReviewSheet: View {
    let change: PendingChange
    /// nil: cancelled.
    let onAnswer: ((reviewed: String?, confirmed: Set<String>)?) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            switch change.change {
            case .review(let r):
                Text("Check the members").font(.title2)
                ToolNote(text: "This is the first signed member list of this vault. Check that these are the people who should have it, and compare fingerprints you haven't verified yet.")
                List(r.members) { m in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(m.isSelf ? "\(m.shownEmail) (you)" : m.shownEmail)
                        Text("\(VaultSharingText.roleLabel(Role(rawValue: m.role) ?? .read)) · \(m.pinLabel)").font(.caption).foregroundStyle(.secondary)
                        Text(m.fingerprint).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }
                buttons("Sign this list") { onAnswer((r.digest, [])) }
            case .confirm(let gone):
                Text("Members no longer listed").font(.title2)
                ToolNote(text: "Your server no longer lists these members of the signed list. Continue only if they really left or were removed.")
                List(gone, id: \.userId) { p in Text(p.email ?? SharingText.unknownMember) }
                buttons("They're gone, continue") { onAnswer((nil, Set(gone.map(\.userId)))) }
            case .done:
                EmptyView()
            }
        }
        .padding(20)
        .frame(minWidth: 480, idealWidth: 540, minHeight: 420, idealHeight: 500)
    }

    private func buttons(_ title: String, _ action: @escaping () -> Void) -> some View {
        HStack {
            Spacer()
            Button("Cancel") { onAnswer(nil) }.keyboardShortcut(.cancelAction)
            Button(title, action: action).keyboardShortcut(.defaultAction)
        }
    }
}
