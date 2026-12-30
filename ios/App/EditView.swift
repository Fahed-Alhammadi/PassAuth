import PassAuthCore
import PassAuthKit
import SwiftUI

/// New item or edit an existing one (the web vault's item editor), shown as a sheet.
struct EditView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    /// The item as it was when editing started: if a sync brings a newer version meanwhile,
    /// saving reports the conflict (revision check) instead of silently overwriting it.
    /// Kept in state: the sheet is rebuilt with the newest entry after every sync (live sync
    /// included), but saving must use the revision editing started from.
    @State private var entry: Entry?
    let onSaved: (String?) -> Void
    @State private var original: Item
    @State private var item: Item
    @State private var vaultId: String
    @State private var busy = false
    @State private var error: String?
    @State private var conflict = false
    /// The other version waits on this device: AutoFill saved it while the editor was open.
    @State private var savedHere = false
    /// Another device moved the item to the trash meanwhile.
    @State private var trashedElsewhere = false
    @State private var confirmDiscard = false
    /// A new item's id, the same for every Save of this editor: if an earlier Save reached the
    /// server but its answer didn't come back, the next one doesn't add the item twice.
    @State private var newItemId: String
    /// What this editor's saves sent: one that was stored although its answer got lost is no other
    /// device's change.
    @State private var tries: OwnTries
    /// This editor, for the draft kept over a lock (`DraftKeeper`).
    @State private var editorId: UUID
    private let fromLink: Bool
    @FocusState private var nameFocused: Bool

    /// `otp`: a setup key to add (an otpauth:// link opened in the app); a new login also
    /// takes its issuer as the name and its account as the username.
    init(entry: Entry?, kind: ItemKind, otp: OtpKey? = nil, onSaved: @escaping (String?) -> Void) {
        _entry = State(initialValue: entry)
        _newItemId = State(initialValue: UUID().uuidString.lowercased())
        _tries = State(initialValue: OwnTries())
        _editorId = State(initialValue: UUID())
        fromLink = otp != nil
        self.onSaved = onSaved
        let start = entry?.item ?? Item.empty(kind)
        var edited = start
        if let otp {
            if edited.login == nil { edited.login = Login() }
            edited.login?.totp = otp.value
            if entry == nil {
                if edited.name.isEmpty { edited.name = otp.issuer }
                if edited.login?.username.isEmpty ?? false { edited.login?.username = otp.account }
            }
        }
        _original = State(initialValue: start)
        _item = State(initialValue: edited)
        _vaultId = State(initialValue: entry?.vaultId ?? "")
    }

    /// Go on with an edit that was open when the vault locked. `entry`: what it is saved on
    /// (`EditDraft.entry`); `editor`: the editor that held it.
    init(draft: EditDraft, editor: UUID, entry: Entry?, onSaved: @escaping (String?) -> Void = { _ in }) {
        let original = (try? ItemCodec.decode(draft.original)) ?? Item.empty(.login)
        _entry = State(initialValue: entry)
        _original = State(initialValue: original)
        _item = State(initialValue: (try? ItemCodec.decode(draft.item)) ?? original)
        _vaultId = State(initialValue: draft.vaultId)
        _newItemId = State(initialValue: draft.newItemId)
        _tries = State(initialValue: OwnTries(draft.tries ?? []))
        _editorId = State(initialValue: editor)
        fromLink = draft.fromLink
        self.onSaved = onSaved
    }

    /// Tell the draft keeper what would be lost if the vault locked now.
    private func keepDraft() {
        guard model.state.status == .unlocked else { return }
        var draft = item == original ? nil
            : EditDraft(entry: entry, original: original, item: item, vaultId: vaultId, newItemId: newItemId, fromLink: fromLink)
        if !tries.marks.isEmpty { draft?.tries = tries.marks }
        model.drafts.edited(editorId, account: model.state.activeId, draft)
    }

    private func b<T>(_ kp: WritableKeyPath<Item, T>) -> Binding<T> {
        Binding(get: { item[keyPath: kp] }, set: { item[keyPath: kp] = $0 })
    }

    private func url(_ n: Int) -> Binding<String> {
        Binding(get: { n < (item.login?.urls.count ?? 0) ? item.login!.urls[n].url : "" },
                set: { if n < (item.login?.urls.count ?? 0) { item.login!.urls[n].url = $0 } })
    }

    private func match(_ n: Int) -> Binding<UrlMatch> {
        Binding(get: { n < (item.login?.urls.count ?? 0) ? item.login!.urls[n].match : .default },
                set: { if n < (item.login?.urls.count ?? 0) { item.login!.urls[n].match = $0 } })
    }

    private func field<T>(_ n: Int, _ kp: WritableKeyPath<Field, T>, _ fallback: T) -> Binding<T> {
        Binding(get: { n < item.fields.count ? item.fields[n][keyPath: kp] : fallback },
                set: { if n < item.fields.count { item.fields[n][keyPath: kp] = $0 } })
    }

    private var totp: Binding<String> {
        Binding(get: { item.login?.totp ?? "" }, set: { item.login?.totp = $0.isEmpty ? nil : $0 })
    }

    var body: some View {
        let v = model.repo.vault
        let label = item.kind.inSentence
        NavigationStack {
            Form {
                Section {
                    LabeledInput(label: "Name", text: b(\.name), identifier: "edit.name", focus: $nameFocused)
                }
                .paRow()
                if item.login != nil { loginSections }
                if item.card != nil { cardSection }
                if item.identity != nil { identitySection }
                if item.sshKey != nil {
                    TitledSection("SSH key") {
                        PrivateKeyInput(text: b(\.sshKey!.privateKey))
                        LabeledInput(label: "Public key", text: b(\.sshKey!.publicKey), mono: true, autocap: .never, multiline: true)
                        LabeledInput(label: "Fingerprint", text: b(\.sshKey!.fingerprint), mono: true, autocap: .never)
                    }
                    .paRow()
                }
                fieldsSection
                TitledSection("Other") {
                    LabeledInput(label: "Notes", text: b(\.notes), multiline: true)
                    HStack(alignment: .bottom) {
                        LabeledInput(label: "Folder", text: Binding(get: { item.folder ?? "" }, set: { item.folder = $0.isEmpty ? nil : $0 }))
                        let folders = (v?.folders ?? []).filter { $0 != item.folder }
                        if !folders.isEmpty {
                            Menu {
                                ForEach(folders, id: \.self) { f in Button(f) { item.folder = f } }
                            } label: { Image(systemName: "folder.badge.plus") }
                                .accessibilityLabel("Choose a folder")
                                .padding(.bottom, 6)
                        }
                    }
                    if entry == nil, let writable = v?.writable, writable.count > 1 || (vaultId.isEmpty && !writable.isEmpty) {
                        Picker("Vault", selection: $vaultId) {
                            ForEach(writable) { Text($0.name).tag($0.id) }
                        }
                    }
                    Toggle("Favorite", isOn: b(\.favorite))
                }
                .paRow()
            }
            .paList()
            .navigationTitle(entry != nil ? "Edit \(label)" : "New \(label)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { if item != original { confirmDiscard = true } else { dismiss() } }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if busy { ProgressView().tint(Color.paAccent) } else { Button("Save", action: save).fontWeight(.semibold).keyboardShortcut("s", modifiers: .command).accessibilityIdentifier("edit.save") }
                }
            }
            .interactiveDismissDisabled(item != original || busy)
            .confirmationDialog("Discard your changes?", isPresented: $confirmDiscard, titleVisibility: .visible) {
                Button("Discard changes", role: .destructive) { discard() }
                Button("Keep editing", role: .cancel) {}
            }
            .alert("Couldn't save", isPresented: Binding(get: { error != nil }, set: { if !$0 { error = nil } })) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(error ?? "")
            }
            .alert(savedHere ? "This item was changed on this device meanwhile" : "This item was changed on another device", isPresented: $conflict) {
                Button("Keep my version") { save(overwrite: true) }
                Button("Use the other version", role: .destructive) {
                    if !savedHere { model.run { try await model.repo.sync() } }
                    discard()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(savedHere
                    ? "AutoFill or another window saved it after you started editing. Keep your version, or discard your edits and use the other one. If you keep yours, a password it replaces stays in the password history."
                    : "Saving now would overwrite those changes. Keep your version, or discard your edits and use the version from the other device.")
            }
            .alert(OfflineText.trashedElsewhere, isPresented: $trashedElsewhere) {
                Button(OfflineChoice.saveAsNew.title) { saveAsNew() }
                Button(OfflineChoice.discardMine.title, role: .destructive) { discard() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Your changes can't be saved to an item in the trash."
                     + (AttachmentList.any([original]) ? " " + OfflineText.filesStay : ""))
            }
            .onAppear {
                // New items go to the account's own vault unless the user picks another one.
                if vaultId.isEmpty { vaultId = v?.defaultVault?.id ?? "" }
                keepDraft()
            }
            // A new item starts with its name.
            .task {
                guard entry == nil, item.name.isEmpty else { return }
                try? await Task.sleep(for: .milliseconds(500))
                if !Task.isCancelled { nameFocused = true }
            }
            .onChange(of: vaultId) { keepDraft() }
            .onDisappear { model.drafts.left(editorId) }
            // Typing happens in the keyboard's window, which the activity recognizer doesn't see:
            // count edits as activity for the vault timeout.
            .onChange(of: item) {
                model.lockManager.touch()
                keepDraft()
            }
        }
    }

    @ViewBuilder
    private var loginSections: some View {
        TitledSection("Login credentials") {
            // No username/password content types: they make this editor look like a sign-in form,
            // and iOS then offers to save the login in Apple's Passwords after every save here.
            LabeledInput(label: "Username", text: b(\.login!.username), keyboard: .emailAddress, content: nil, autocap: .never, identifier: "edit.username")
            SecretInput(label: "Password", text: b(\.login!.password), content: nil, onGenerate: {
                if let p = GeneratorOptions.generate(model.state.settings.generator) { item.login?.password = p }
            }, identifier: "edit.password")
            StrengthMeter(password: item.login?.password ?? "")
            TotpField(value: totp)
        }
        .paRow()
        TitledSection("Websites") {
            ForEach(Array((item.login?.urls ?? []).indices), id: \.self) { n in
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .bottom) {
                        LabeledInput(label: n == 0 ? "Website" : "Website \(n + 1)", text: url(n), prompt: "https://example.com", keyboard: .URL, content: .URL, autocap: .never, identifier: "edit.url\(n)")
                        Button(role: .destructive) { item.login?.urls.remove(at: n) } label: { Image(systemName: "minus.circle.fill").iconTarget() }
                            .buttonStyle(.borderless).foregroundStyle(Color.paDanger)
                            .accessibilityLabel("Remove website")
                            .padding(.bottom, 6)
                    }
                    Picker(MatchNames.title, selection: match(n)) {
                        ForEach([.default] + MatchNames.choices, id: \.self) { Text(MatchNames.label($0)).tag($0) }
                    }
                    .font(.subheadline)
                    if match(n).wrappedValue != .default {
                        Text(MatchNames.help(match(n).wrappedValue)).font(.footnote).foregroundStyle(Color.paMuted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    // A website that runs as a regular expression (this entry's match, or
                    // "Default" under the regular-expression setting): what the core says about
                    // the pattern. Saving stays possible.
                    switch UrlMatcher.patternNote(url: url(n).wrappedValue, match: match(n).wrappedValue, defaultMatch: model.state.settings.defaultMatch) {
                    case .error(let reason)?:
                        WarningNote(text: reason, identifier: "edit.url\(n).patternError")
                    case .warning?:
                        WarningNote(text: UrlMatcher.patternWarning, identifier: "edit.url\(n).patternWarning")
                    case nil:
                        EmptyView()
                    }
                }
            }
            Button { item.login?.urls.append(LoginUrl()) } label: { Label("Add website", systemImage: "plus") }
        }
        .paRow()
        if !(original.login?.passkeys.isEmpty ?? true) || !(item.login?.passkeys.isEmpty ?? true) { passkeysSection }
    }

    private var passkeysSection: some View {
        TitledSection("Passkeys") {
            ForEach(item.login?.passkeys ?? [], id: \.credentialId) { p in
                HStack(alignment: .center) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(p.userName.isEmpty ? p.rpId : p.userName).foregroundStyle(Color.paInk)
                        Text("\(p.rpId) · Created \(formatDate(p.createdAt))").font(.caption).foregroundStyle(Color.paMuted)
                    }
                    Spacer()
                    Button(role: .destructive) { item.login?.passkeys.removeAll { $0.credentialId == p.credentialId } } label: {
                        Image(systemName: "minus.circle.fill").iconTarget()
                    }
                    .buttonStyle(.borderless).foregroundStyle(Color.paDanger)
                    .accessibilityLabel("Remove passkey for \(p.rpId)")
                    .accessibilityIdentifier("edit.passkey.remove")
                }
            }
            let removed = (original.login?.passkeys.count ?? 0) - (item.login?.passkeys.count ?? 0)
            if removed > 0 {
                Text("\(removed == 1 ? "1 passkey is" : "\(removed) passkeys are") deleted when you save. PassAuth can't sign in with \(removed == 1 ? "it" : "them") after that. The website may still list \(removed == 1 ? "it" : "them") in its security settings; remove \(removed == 1 ? "it" : "them") there too.")
                    .font(.footnote).foregroundStyle(Color.paMuted)
            }
        }
        .paRow()
    }

    private var cardSection: some View {
        TitledSection("Card details") {
            LabeledInput(label: "Cardholder name", text: b(\.card!.cardholderName), content: .name)
            LabeledInput(label: "Card number", text: Binding(get: { item.card?.number ?? "" }, set: { item.card?.number = $0.filter { $0.isNumber || $0 == " " } }),
                         mono: true, keyboard: .numberPad, content: .creditCardNumber)
            LabeledInput(label: "Brand", text: b(\.card!.brand))
            HStack(spacing: 12) {
                LabeledInput(label: "Expiry month", text: b(\.card!.expMonth), keyboard: .numberPad)
                LabeledInput(label: "Expiry year", text: b(\.card!.expYear), keyboard: .numberPad)
            }
            SecretInput(label: "Security code", text: b(\.card!.code), content: nil)
        }
        .paRow()
    }

    private var identitySection: some View {
        TitledSection("Personal details") {
            LabeledInput(label: "Title", text: b(\.identity!.title))
            HStack(spacing: 12) {
                LabeledInput(label: "First name", text: b(\.identity!.firstName), content: .givenName)
                LabeledInput(label: "Last name", text: b(\.identity!.lastName), content: .familyName)
            }
            LabeledInput(label: "Middle name", text: b(\.identity!.middleName), content: .middleName)
            LabeledInput(label: "Username", text: b(\.identity!.username), autocap: .never)
            LabeledInput(label: "Email", text: b(\.identity!.email), keyboard: .emailAddress, content: .emailAddress, autocap: .never)
            LabeledInput(label: "Phone", text: b(\.identity!.phone), keyboard: .phonePad, content: .telephoneNumber)
            LabeledInput(label: "Company", text: b(\.identity!.company), content: .organizationName)
            LabeledInput(label: "Address", text: b(\.identity!.address1), content: .streetAddressLine1)
            LabeledInput(label: "Address line 2", text: b(\.identity!.address2), content: .streetAddressLine2)
            HStack(spacing: 12) {
                LabeledInput(label: "City", text: b(\.identity!.city), content: .addressCity)
                LabeledInput(label: "State", text: b(\.identity!.state), content: .addressState)
            }
            HStack(spacing: 12) {
                LabeledInput(label: "Postal code", text: b(\.identity!.postalCode), content: .postalCode)
                LabeledInput(label: "Country", text: b(\.identity!.country), content: .countryName)
            }
            SecretInput(label: "National ID number", text: b(\.identity!.ssn), content: nil)
            LabeledInput(label: "Passport number", text: b(\.identity!.passportNumber), autocap: .characters)
            LabeledInput(label: "Licence number", text: b(\.identity!.licenseNumber), autocap: .characters)
        }
        .paRow()
    }

    private var fieldsSection: some View {
        TitledSection("Custom fields") {
            ForEach(Array(item.fields.indices), id: \.self) { n in
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .bottom) {
                        LabeledInput(label: "Field name", text: field(n, \.name, ""))
                        Button(role: .destructive) { item.fields.remove(at: n) } label: { Image(systemName: "minus.circle.fill").iconTarget() }
                            .buttonStyle(.borderless).foregroundStyle(Color.paDanger)
                            .accessibilityLabel("Remove field")
                            .padding(.bottom, 6)
                    }
                    Picker("Type", selection: Binding(get: { n < item.fields.count ? item.fields[n].type : .text }, set: { t in
                        guard n < item.fields.count else { return }
                        item.fields[n].type = t
                        if t == .boolean { item.fields[n].value = "false" }
                    })) {
                        Text("Text").tag(FieldType.text)
                        Text("Hidden").tag(FieldType.hidden)
                        Text("Yes/No").tag(FieldType.boolean)
                    }
                    .pickerStyle(.segmented)
                    switch n < item.fields.count ? item.fields[n].type : .text {
                    case .boolean:
                        Toggle(item.fields[n].name.isEmpty ? "Value" : item.fields[n].name,
                               isOn: Binding(get: { n < item.fields.count && item.fields[n].value == "true" }, set: { v in if n < item.fields.count { item.fields[n].value = v ? "true" : "false" } }))
                    case .hidden:
                        SecretInput(label: "Field value", text: field(n, \.value, ""), content: nil)
                    case .text:
                        LabeledInput(label: "Field value", text: field(n, \.value, ""))
                    }
                }
                .padding(.vertical, 4)
            }
            Button { item.fields.append(Field()) } label: { Label("Add field", systemImage: "plus") }
        }
        .paRow()
    }

    /// The SSH private key: hidden until Show, when it is there already. A password box has one line
    /// and would lose the line breaks, so the readable box takes the place of the hidden row.
    private struct PrivateKeyInput: View {
        @Binding var text: String
        @State private var shown: Bool

        init(text: Binding<String>) {
            _text = text
            _shown = State(initialValue: text.wrappedValue.isEmpty)
        }

        var body: some View {
            if shown {
                LabeledInput(label: "Private key", text: $text, mono: true, autocap: .never, multiline: true)
                if !text.isEmpty { Button("Hide private key") { shown = false }.font(.subheadline) }
            } else {
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Private key").font(.caption).foregroundStyle(Color.paMuted)
                        Text("••••••••").font(.body.monospaced()).foregroundStyle(Color.paInk).accessibilityLabel("hidden")
                    }
                    .accessibilityElement(children: .combine)
                    Spacer(minLength: 0)
                    Button("Show") { shown = true }
                        .buttonStyle(.borderless)
                        .frame(minWidth: 44, minHeight: 44)
                        .accessibilityLabel("Show private key")
                }
                .padding(.vertical, 2)
            }
        }
    }

    private func cleaned() -> Item {
        var c = item
        c.name = c.name.trimmingCharacters(in: .whitespacesAndNewlines)
        c.folder = c.folder?.trimmingCharacters(in: .whitespacesAndNewlines)
        if c.folder?.isEmpty == true { c.folder = nil }
        if var l = c.login {
            l.urls = l.urls.compactMap { u in
                let t = u.url.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !t.isEmpty else { return nil }
                // The entry itself, so fields a newer app added to it are kept.
                var kept = u
                kept.url = t
                return kept
            }
            let t = l.totp?.trimmingCharacters(in: .whitespacesAndNewlines)
            l.totp = (t?.isEmpty ?? true) ? nil : OtpAuth.normalize(t!)
            c.login = l
        }
        return c
    }

    private func discard() {
        model.drafts.closed(editorId)
        dismiss()
    }

    private func save() { save(overwrite: false) }

    /// The item is in the trash on the server: this version becomes an item of its own.
    private func saveAsNew() {
        guard !busy else { return }
        error = nil
        let clean = cleaned()
        busy = true
        // A new item's own id is the one in the trash.
        if entry == nil { newItemId = UUID().uuidString.lowercased() }
        Task {
            do {
                let id = try await model.repo.saveAsNewItem(clean, vaultId: entry?.vaultId ?? vaultId, id: newItemId)
                model.notify(model.repo.lastWriteQueued ? OfflineText.savedWaiting : "Your version was saved as a new item.")
                onSaved(id)
                model.drafts.saved(editorId)
                dismiss()
            } catch {
                // That new item arrived at an earlier try and was changed elsewhere since: the next try is another one.
                if error is ConflictError { newItemId = UUID().uuidString.lowercased() }
                self.error = errorMessage(error)
                keepDraft()
            }
            busy = false
        }
    }

    private func save(overwrite: Bool) {
        guard !busy else { return }
        error = nil
        if item.name.trimmingCharacters(in: .whitespaces).isEmpty { error = "Give this item a name."; return }
        if entry == nil && vaultId.isEmpty {
            error = (model.repo.vault?.writable.isEmpty ?? true) ? "You don't have a vault you can write to." : "Choose a vault for this item."
            return
        }
        let clean = cleaned()
        busy = true
        Task {
            do {
                if let entry {
                    if overwrite {
                        // On top of the newer version from the server.
                        try await model.repo.overwriteItem(entry.id, with: clean, tries: tries)
                    } else {
                        // The editor never changes the file list: the item as last synced keeps its
                        // files (an overwrite too), as in the web vault.
                        try await model.repo.updateItem(entry, AttachmentList.withAttachments(of: entry.item, clean), tries: tries)
                    }
                    model.notify(model.repo.lastWriteQueued ? OfflineText.savedWaiting : "Changes saved.")
                    onSaved(entry.id)
                } else if overwrite {
                    // Its first save arrived although it seemed to have failed, and another device changed it since.
                    try await model.repo.overwriteItem(newItemId, with: AttachmentList.set(clean, []), tries: tries)
                    model.notify(model.repo.lastWriteQueued ? OfflineText.savedWaiting : "Item saved.")
                    onSaved(newItemId)
                } else {
                    let id = try await model.repo.createItem(AttachmentList.set(clean, []), vaultId: vaultId, id: newItemId)
                    model.notify(model.repo.lastWriteQueued ? OfflineText.savedWaiting : "Item saved.")
                    onSaved(id)
                }
                model.drafts.saved(editorId)
                dismiss()
            } catch let e as ConflictError {
                if await model.repo.trashedElsewhere(e.itemId) { trashedElsewhere = true } else {
                    savedHere = model.repo.changeWaitsHere(e.itemId)
                    conflict = true
                }
            } catch is TrashedElsewhereError {
                trashedElsewhere = true
            } catch {
                self.error = errorMessage(error)
                keepDraft()
            }
            busy = false
        }
    }
}
