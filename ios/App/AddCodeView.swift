import PassAuthKit
import SwiftUI

/// An authenticator key opened from an otpauth link, shown as a sheet once the vault is unlocked.
struct PendingOtp: Identifiable {
    let id = UUID()
    let key: OtpKey
}

/// Adds an opened authenticator key to a login: an existing one (best name match first) or a new one.
struct AddCodeSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let key: OtpKey
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var query = ""
    @State private var target: EditTarget?
    /// A chosen login that already has a code: asked before the new one takes its place.
    @State private var replacing: ItemSummary?

    var body: some View {
        switch target {
        case .new:
            EditView(entry: nil, kind: .login, otp: key) { _ in model.notify("Verification code saved.") }
        case .edit(let id):
            if let e = model.repo.vault?.get(id) {
                EditView(entry: e, kind: e.item.kind, otp: key) { _ in model.notify("Verification code saved.") }
            }
        case nil:
            picker
        }
    }

    private var logins: [ItemSummary] {
        guard let v = model.repo.vault else { return [] }
        let issuer = key.issuer.lowercased()
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        func related(_ s: ItemSummary) -> Bool {
            !issuer.isEmpty && (s.name.lowercased().contains(issuer) || s.host.lowercased().contains(issuer))
        }
        return v.entries
            .filter { $0.deletedAt == nil && $0.item.login != nil && v.canWrite($0) }
            .map(ItemSummary.init)
            .filter { ItemSearch.matches($0.item, q, extra: [$0.subtitle]) }
            .sorted { a, b in
                let ra = related(a), rb = related(b)
                if ra != rb { return ra }
                return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedAscending
            }
    }

    private var picker: some View {
        NavigationStack {
            List {
                Section {
                    PromptHeader(site: key.issuer, symbol: key.issuer.isEmpty ? "clock" : nil,
                                 title: key.issuer.isEmpty ? "New verification code" : "Verification code for \(key.issuer)",
                                 subtitle: key.account.isEmpty ? "Choose the login it belongs to." : key.account)
                        .promptPlainRow()
                }
                Section {
                    Button { target = .new(.login) } label: {
                        HStack(spacing: PA.Space.m) {
                            if !typeSize.isAccessibilitySize { InitialTile(symbol: "plus") }
                            VStack(alignment: .leading, spacing: 2) {
                                Text("New login").foregroundStyle(Color.paInk)
                                Text("Create a login with this code").font(.subheadline).foregroundStyle(Color.paMuted)
                            }
                        }
                    }
                    .accessibilityIdentifier("addcode.new")
                    let items = logins
                    if items.isEmpty {
                        Text(query.trimmingCharacters(in: .whitespaces).isEmpty ? "No logins in your vault yet." : "No login matches your search.")
                            .font(.subheadline).foregroundStyle(Color.paMuted)
                    }
                    ForEach(items) { s in
                        let hasCode = !(s.item.login?.totp ?? "").isEmpty
                        Button { if hasCode { replacing = s } else { target = .edit(s.id) } } label: {
                            HStack {
                                ItemRow(summary: s)
                                if hasCode {
                                    Spacer(minLength: 8)
                                    Text("Has a code").font(.footnote).foregroundStyle(Color.paMuted)
                                }
                            }
                        }
                    }
                } header: {
                    Text("Add to")
                }
                .paRow()
            }
            .listSectionSpacing(.compact)
            .paList()
            .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search logins")
            .navigationTitle("Add verification code")
            .navigationBarTitleDisplayMode(.inline)
            .paNavBar()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() }.accessibilityIdentifier("addcode.cancel") }
            }
            .alert("Replace its verification code?", isPresented: Binding(get: { replacing != nil }, set: { if !$0 { replacing = nil } }), presenting: replacing) { s in
                Button("Replace", role: .destructive) { target = .edit(s.id) }
                Button("Cancel", role: .cancel) {}
            } message: { s in
                Text("\(s.name) already has an authenticator key. Saving puts the new one in its place, and codes from the old one are gone.")
            }
        }
    }
}
