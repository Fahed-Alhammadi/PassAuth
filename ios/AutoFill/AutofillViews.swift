import PassAuthKit
import SwiftUI

/// The extension's screens. Every one is a prompt with the same anatomy (`ios/UI/DecisionSheet.swift`):
/// brand bar, context row (what is decided, for which site), choices, verification, actions.
struct AutofillRoot: View {
    @Bindable var model: AutofillModel

    var body: some View {
        NavigationStack {
            content
                .promptBar(closeText: model.screen == .configured ? "Done" : nil, closeIdentifier: "autofillCancel") {
                    if model.screen == .configured { model.finishConfiguration() } else { model.cancel() }
                }
        }
        .tint(Color.paAccentInk)
        #if DEBUG
        // Memory measured around unlocking, read by the UI tests (debug builds only).
        .overlay(alignment: .topLeading) {
            Text(model.memoryNote).font(.system(size: 1)).foregroundStyle(.clear)
                .accessibilityIdentifier("autofillMemory").allowsHitTesting(false)
        }
        #endif
    }

    @ViewBuilder private var content: some View {
        switch model.screen {
        case .loading:
            ZStack { PaGround(); ProgressView().accessibilityLabel("Opening your vault") }
        case .signedOut:
            InfoView(symbol: "person.crop.circle.badge.questionmark", title: "Sign in to PassAuth",
                     text: "Open the PassAuth app and sign in to your account. Then your logins and passkeys are available here.") { model.cancel() }
        case .unlock:
            UnlockScreen(model: model)
        case .list:
            ListScreen(model: model)
        case .confirmPasskey:
            PasskeyScreen(model: model)
        case .reviewPasskey:
            PasskeyReview(model: model)
        case .message(let title, let text):
            InfoView(symbol: "exclamationmark.triangle", title: title, text: text) { model.cancel() }
        case .confirmSave:
            SaveScreen(model: model)
        case .generate:
            GenerateScreen(model: model)
        case .addSite:
            AddSitePicker(model: model)
        case .confirmAddSite:
            AddSiteConfirm(model: model)
        case .configured:
            InfoView(symbol: "checkmark.circle", title: "AutoFill is ready",
                     text: "PassAuth now suggests your logins above the keyboard and offers to save and use passkeys. For its suggestions, iOS learns the website, user name, item name and passkey ID of your logins, never passwords or codes.")
        }
    }
}

/// A state with nothing to decide (signed out, ready, something went wrong): centred, like an empty state.
private struct InfoView: View {
    let symbol: String
    let title: String
    let text: String
    /// The way out, when the bar's button isn't the only one worth offering.
    var close: (() -> Void)? = nil

    var body: some View {
        ContentUnavailableView {
            Label(title, systemImage: symbol)
        } description: {
            Text(text).paNote().accessibilityIdentifier("autofillMessage")
        } actions: {
            if let close {
                Button("Close", action: close).buttonStyle(.bordered).controlSize(.large)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background { PaGround() }
    }
}

// MARK: Unlock

private struct UnlockScreen: View {
    @Bindable var model: AutofillModel
    @State private var password = ""
    @State private var secretKey = ""
    @State private var triedBiometric = false
    @FocusState private var passwordFocused: Bool

    var body: some View {
        let state = model.state
        let needKey = state.secretKeyRequired && !state.secretKeyStored
        let bio = BiometryKind.current
        let canBio = state.biometricEnabled && bio.available
        let fits = model.masterPasswordFits
        PromptScaffold(error: model.error) {
            Section {
                PromptHeader(site: model.requestHost ?? "", symbol: model.requestHost == nil ? "lock.fill" : nil,
                             title: model.unlockTitle, subtitle: model.requestHost ?? state.email)
                    .promptPlainRow()
            }
            if fits {
                Section {
                    // After one wrong password the Secret Key field shows too, but the kept key is still tried.
                    SecretInput(label: "Master password", text: $password, mono: false, submit: { if !needKey || state.secretKeyKept { submit() } }, focus: $passwordFocused)
                    if needKey { SecretInput(label: "Secret Key", text: $secretKey, content: nil, submit: submit) }
                } footer: {
                    Text("Your vault is locked. Enter the master password for \(state.email).").paNote()
                }
                .paRow()
            } else {
                Section {
                    Notice(text: AutofillUnlock.sheetNote(on: state.biometricEnabled, current: bio, denied: BiometryKind.denied))
                        .promptPlainRow()
                        .accessibilityIdentifier("autofillUnlockNote")
                }
            }
        } actions: {
            if fits {
                PrimaryButton(title: model.busy ? "Unlocking…" : "Unlock", busy: model.busy, enabled: !password.isEmpty, action: submit)
                if canBio {
                    QuietActions {
                        QuietButton(title: "Use \(bio.name)", symbol: bio.symbol) { model.unlockWithBiometric() }
                            .disabled(model.busy)
                            .accessibilityIdentifier("autofillBiometric")
                    }
                }
            } else if canBio {
                PrimaryButton(title: "Unlock with \(bio.name)", busy: model.busy) { model.unlockWithBiometric() }
                    .accessibilityIdentifier("autofillBiometric")
            }
        }
        .task {
            if canBio && !triedBiometric {
                triedBiometric = true
                try? await Task.sleep(for: .milliseconds(350))
                model.unlockWithBiometric()
            } else if fits && !canBio {
                // Nothing else to do here but type the password.
                try? await Task.sleep(for: .milliseconds(450))
                passwordFocused = true
            }
        }
    }

    private func submit() {
        model.unlock(password: password, secretKey: secretKey)
    }
}

// MARK: List (choose a login, a passkey or a verification code)

private struct ListScreen: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    @Bindable var model: AutofillModel
    @State private var query = ""
    /// A website asked for a passkey and the vault has some: choose one and sign in. Off once
    /// the user asks for a password instead.
    @State private var passkeyPrompt = true
    /// `model.suggestions` / `passkeyChoices` match every login against the pages: computed
    /// when the list appears and when what they depend on changes, not per render or key press.
    @State private var suggestions: [Entry] = []
    @State private var passkeys: [(Entry, Passkey)] = []
    @State private var loaded = false

    var body: some View {
        Group {
            if !loaded {
                PaGround()
            } else if passkeyPrompt && !passkeys.isEmpty {
                PasskeySignIn(model: model, passkeys: passkeys) { passkeyPrompt = false }
            } else {
                picker
            }
        }
        .onAppear {
            recompute()
            loaded = true
        }
        .onChange(of: model.listInputs) { recompute() }
    }

    private func recompute() {
        suggestions = model.suggestions
        passkeys = model.passkeyChoices
    }

    private var picker: some View {
        let searching = !query.trimmingCharacters(in: .whitespaces).isEmpty
        let host = model.requestHost
        return List {
            // Very large text: a bar under the list would leave no room for the logins.
            if typeSize.isAccessibilitySize { Section { notes.promptPlainRow() } }
            if !searching {
                Section {
                    PromptHeader(site: host ?? "", symbol: host == nil ? (model.onlyCodes ? "clock" : "key.fill") : nil,
                                 title: model.onlyCodes ? "Choose a verification code" : "Choose a login", subtitle: host)
                        .promptPlainRow()
                } footer: {
                    if let note = model.accountNote { Text(note).paNote().accessibilityIdentifier("autofillAccount") }
                }
            }
            if !searching && !passkeys.isEmpty {
                TitledSection("Passkeys") {
                    ForEach(passkeys, id: \.1.credentialId) { e, p in
                        Button { model.pickPasskey(e, p) } label: {
                            Row(title: p.userName.isEmpty ? e.item.name : p.userName, subtitle: passkeyDetail(e, p), symbol: "person.badge.key")
                        }
                        .accessibilityIdentifier("passkey-\(p.userName)")
                    }
                }
                .paRow()
            }
            if !searching && !model.pages.isEmpty {
                Section {
                    if suggestions.isEmpty {
                        Text(model.noMatchText)
                            .font(.subheadline).foregroundStyle(Color.paMuted)
                            .accessibilityIdentifier("autofillNoMatch")
                    }
                    ForEach(suggestions) { e in entryRow(e) }
                    if model.addSitePage != nil {
                        // One account used on several sites: add this one to it instead of saving a copy.
                        Button { model.openAddSite() } label: {
                            Row(title: "Add this site to a login…", subtitle: suggestions.isEmpty ? "Use a login you saved for another site" : "", symbol: "plus")
                        }
                        .accessibilityIdentifier("addSite")
                    }
                } header: {
                    Text("For this site").paNote()
                }
                .paRow()
            }
            // Other logins (the suggestions aren't repeated), or the search results.
            let shown = Set(suggestions.map(\.id))
            let results = model.searchResults(query).filter { searching || !shown.contains($0.id) }
            if searching || !results.isEmpty {
                TitledSection(searching ? "Results" : model.pages.isEmpty ? "All logins" : "Other logins") {
                    if results.isEmpty { Text("No login matches “\(query.trimmingCharacters(in: .whitespaces))”.").foregroundStyle(Color.paMuted) }
                    ForEach(results) { e in entryRow(e) }
                }
                .paRow()
            }
        }
        .listStyle(.insetGrouped)
        .listSectionSpacing(.compact)
        .contentMargins(.top, PA.Space.s, for: .scrollContent)
        .paList()
        .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search logins")
        .safeAreaInset(edge: .bottom, spacing: 0) { if !typeSize.isAccessibilitySize { notes } }
    }

    /// What the user should know about this copy, under the list (never on top of the logins).
    @ViewBuilder private var notes: some View {
        let vault = model.repo.vault
        let warning = vault?.fillWarning
        let unchecked = warning == nil ? vault?.notCheckedVaults.first : nil
        if warning != nil || unchecked != nil || model.showsDeviceCopy {
            VStack(spacing: PA.Space.xs) {
                // Vault manifests and older items: logins still fill, from this list where the
                // warning is seen; nothing is saved into a warned vault.
                if let warning {
                    Text(warning).foregroundStyle(Color.paDanger)
                        .accessibilityIdentifier("autofillManifestWarning")
                }
                if let unchecked {
                    Text("\(unchecked.name): \(ManifestText.notChecked)").foregroundStyle(Color.paMuted)
                        .accessibilityIdentifier("autofillNotChecked")
                }
                if model.showsDeviceCopy {
                    Text("Showing the copy on this device.").foregroundStyle(Color.paMuted)
                        .accessibilityIdentifier("autofillOffline")
                }
            }
            .font(.caption)
            .multilineTextAlignment(.center)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity)
            .padding(.horizontal, PA.Space.l)
            .padding(.vertical, PA.Space.s)
            // Solid: logins scroll behind it.
            .background(Color.paSolid)
        }
    }

    private func entryRow(_ e: Entry) -> some View {
        Button { model.pick(e) } label: {
            Row(title: e.item.name, subtitle: e.item.login?.username ?? "", letter: e.item.name, globe: !model.repo.state.showSiteIcons, hasCode: Clipboard.totp(e.item.login?.totp) != nil)
        }
        .accessibilityIdentifier("login-\(e.item.name)")
    }
}

/// "Lumen Mail · 29 Oct 2026": the login a passkey is in and the day it was saved.
private func passkeyDetail(_ e: Entry, _ p: Passkey) -> String {
    guard p.createdAt > 0 else { return e.item.name }
    let day = Date(timeIntervalSince1970: TimeInterval(p.createdAt)).formatted(date: .abbreviated, time: .omitted)
    return e.item.name.isEmpty ? "Saved \(day)" : "\(e.item.name) · \(day)"
}

/// Sign in with a passkey: choose the account (the newest passkey is preselected), one button.
private struct PasskeySignIn: View {
    @Bindable var model: AutofillModel
    let passkeys: [(Entry, Passkey)]
    let usePassword: () -> Void
    @State private var chosen = ""

    var body: some View {
        let selected = passkeys.first { $0.1.credentialId == chosen } ?? passkeys.first
        PromptScaffold(error: model.error) {
            Section {
                PromptHeader(site: model.passkeyRpId ?? "", title: "Sign in with a passkey", subtitle: model.passkeyRpId)
                    .promptPlainRow()
            }
            Section {
                ForEach(passkeys, id: \.1.credentialId) { e, p in
                    ChoiceRow(title: p.userName.isEmpty ? e.item.name : p.userName, detail: passkeyDetail(e, p), symbol: "person.badge.key",
                              selected: selected?.1.credentialId == p.credentialId) { chosen = p.credentialId }
                        .accessibilityIdentifier("passkey-\(p.userName)")
                }
            } header: {
                if passkeys.count > 1 { Text("Choose an account").paNote() }
            } footer: {
                VStack(alignment: .leading, spacing: PA.Space.s) {
                    if let warning = model.repo.vault?.fillWarning { WarningNote(text: warning, identifier: "passkeyVaultWarning") }
                    if let note = model.accountNote { Text(note).paNote().accessibilityIdentifier("autofillAccount") }
                }
            }
            .paRow()
        } actions: {
            PrimaryButton(title: model.busy ? "Signing in…" : "Sign in", busy: model.busy, enabled: selected != nil) {
                if let (e, p) = selected { model.pickPasskey(e, p) }
            }
            .accessibilityIdentifier("passkeySignIn")
            QuietActions {
                QuietButton(title: "Use a password instead", action: usePassword)
                    .accessibilityIdentifier("passkeyUsePassword")
            }
        }
    }
}

/// The passkey was picked in the system's sheet, but its vault carries a warning: seen first, then
/// one button to sign in with it anyway.
private struct PasskeyReview: View {
    @Bindable var model: AutofillModel

    var body: some View {
        if let r = model.passkeyReview {
            PromptScaffold(error: model.error) {
                Section {
                    PromptHeader(site: r.rpId, title: "Sign in with this passkey?", subtitle: r.rpId).promptPlainRow()
                }
                Section {
                    DetailRow(label: "Passkey for", value: r.passkey.userName.isEmpty ? r.entry.item.name : r.passkey.userName, identifier: "passkeyUser")
                } footer: {
                    if let warning = model.repo.vault?.fillWarning { WarningNote(text: warning, identifier: "passkeyVaultWarning") }
                }
                .paRow()
            } actions: {
                PrimaryButton(title: model.busy ? "Signing in…" : "Sign in", busy: model.busy, action: model.confirmPasskeyReview)
                    .accessibilityIdentifier("passkeySignIn")
                QuietActions {
                    QuietButton(title: "Cancel") { model.cancel() }.disabled(model.busy)
                }
            }
        }
    }
}

private struct Row: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    let title: String
    let subtitle: String
    var symbol: String? = nil
    var letter: String = ""
    /// Website icons are off: the neutral globe instead of the letter.
    var globe = false
    var hasCode = false

    var body: some View {
        HStack(spacing: PA.Space.m) {
            if !typeSize.isAccessibilitySize { InitialTile(text: letter, symbol: symbol, globe: globe) }
            VStack(alignment: .leading, spacing: 2) {
                Text(title.isEmpty ? "Untitled" : title).foregroundStyle(Color.paInk)
                if !subtitle.isEmpty { Text(subtitle).font(.subheadline).foregroundStyle(Color.paMuted) }
            }
            .lineLimit(typeSize.isAccessibilitySize ? nil : 1)
            Spacer(minLength: 0)
            if hasCode {
                Image(systemName: "clock.badge.checkmark").foregroundStyle(Color.paMuted).accessibilityLabel("Has verification code")
            }
        }
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

// MARK: Passkey registration

private struct PasskeyScreen: View {
    @Bindable var model: AutofillModel

    var body: some View {
        let r = model.registration
        let rp = r?.rpId ?? ""
        PromptScaffold(error: model.error) {
            Section {
                PromptHeader(site: rp, title: "Save a passkey", subtitle: rp).promptPlainRow()
            }
            Section {
                DetailRow(label: "Passkey for", value: (r?.user ?? "").isEmpty ? rp : r?.user ?? "", identifier: "passkeyUser")
            } footer: {
                if model.passkeyTargets.isEmpty { Text("Saved as a new login for \(rp) in your vault (\(model.state.email)).").paNote() }
            }
            .paRow()
            if !model.passkeyTargets.isEmpty {
                Section {
                    ForEach(model.passkeyTargets, id: \.id) { e in
                        // A login in a vault somebody shared says so (its vault's name); it is never preselected.
                        let user = (e.item.login?.username ?? "").isEmpty ? "No username" : e.item.login?.username ?? ""
                        ChoiceRow(title: e.item.name.isEmpty ? rp : e.item.name,
                                  detail: model.sharedVaultName(e).map { "\(user) · shared vault \($0)" } ?? user,
                                  selected: model.passkeyTarget == e.id) { model.passkeyTarget = e.id }
                            .accessibilityIdentifier("saveIn-\(e.id)")
                    }
                    ChoiceRow(title: "New login", detail: rp, symbol: "plus", selected: model.passkeyTarget == PasskeyLogic.newLogin) {
                        model.passkeyTarget = PasskeyLogic.newLogin
                    }
                    .accessibilityIdentifier("saveInNew")
                } header: {
                    Text("Save in").paNote()
                } footer: {
                    // A login in a shared vault is never preselected: only a deliberate pick, with this warning.
                    if let warning = model.passkeyWarning {
                        WarningNote(text: warning, identifier: "passkeyWarning")
                    } else {
                        Text(passkeyFooter).paNote()
                    }
                }
                .paRow()
                .disabled(model.busy)
            }
        } actions: {
            PrimaryButton(title: model.busy ? "Saving…" : "Save passkey", busy: model.busy, action: model.savePasskey)
                .accessibilityIdentifier("savePasskey")
            QuietActions {
                QuietButton(title: "Cancel") { model.cancel() }.disabled(model.busy)
            }
        }
    }
}

private extension PasskeyScreen {
    /// Where the passkey goes when it stays in the user's own vault (a shared vault's login gets
    /// `AutofillModel.passkeyWarning` instead).
    var passkeyFooter: String {
        model.passkeyTarget == PasskeyLogic.newLogin
            ? "Saved as a new login for \(model.registration?.rpId ?? "this site") in your vault (\(model.state.email))."
            : "The passkey is kept with that login in your vault (\(model.state.email))."
    }
}

// MARK: Add this site to a login

/// Choose the login this site is added to: editable logins none of whose websites match it yet.
private struct AddSitePicker: View {
    @Bindable var model: AutofillModel
    @State private var query = ""
    /// `AddSite.targets` matches every login against the page: computed once per vault change.
    @State private var targets: [Entry] = []
    @State private var loaded = false

    var body: some View {
        let host = model.addSiteHost
        let q = query.trimmingCharacters(in: .whitespaces)
        let shown = q.isEmpty ? targets : AutofillMatcher.search(q, targets)
        PromptScaffold(error: model.error) {
            if q.isEmpty {
                Section {
                    PromptHeader(site: host, title: "Add this site to a login", subtitle: host).promptPlainRow()
                } footer: {
                    Text("Pick the login you use on \(host). PassAuth adds this site to it, so it is suggested here from now on.").paNote()
                }
            }
            Section {
                if loaded && shown.isEmpty {
                    Text(q.isEmpty ? "No logins to add this site to. Logins already saved for this site are in the list." : "No login matches “\(q)”.")
                        .foregroundStyle(Color.paMuted)
                        .accessibilityIdentifier("addSiteEmpty")
                }
                ForEach(shown) { e in
                    Button { model.chooseAddSite(e) } label: {
                        Row(title: AddSite.name(e), subtitle: detail(e), letter: AddSite.name(e), globe: !model.repo.state.showSiteIcons)
                    }
                    .accessibilityIdentifier("addSite-\(e.item.name)")
                }
            } header: {
                Text(q.isEmpty ? "Your logins" : "Results").paNote()
            }
            .paRow()
        } actions: {
            QuietActions {
                QuietButton(title: "Back", symbol: "chevron.backward") { model.addSiteBack() }
                    .accessibilityIdentifier("addSiteBack")
            }
        }
        .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search logins")
        .onAppear {
            targets = model.addSiteTargets
            loaded = true
        }
        .onChange(of: model.listInputs) { targets = model.addSiteTargets }
    }

    /// "alex@example.com · gmail.com", and the vault's name for a login somebody shared.
    private func detail(_ e: Entry) -> String {
        var parts = [e.item.login?.username ?? "", AddSite.site(e)].filter { !$0.isEmpty }
        if let shared = model.sharedVaultName(e) { parts.append("shared vault \(shared)") }
        return parts.joined(separator: " · ")
    }
}

/// Confirm adding this site to the chosen login; then it is filled.
private struct AddSiteConfirm: View {
    @Bindable var model: AutofillModel

    var body: some View {
        let host = model.addSiteHost
        let e = model.addSiteChoice
        PromptScaffold(error: model.error) {
            Section {
                PromptHeader(site: host, title: "Add \(host) to \(e.map(AddSite.name) ?? "this login")?",
                             subtitle: e?.item.login?.username.isEmpty == false ? e?.item.login?.username : nil)
                    .promptPlainRow()
            }
            if let e {
                Section {
                    Text(AddSite.confirmText(e, host: host))
                        .accessibilityIdentifier("addSiteText")
                    if let warning = model.addSiteWarning(e) {
                        WarningNote(text: warning, identifier: "addSiteWarning")
                    }
                }
                .paRow()
            }
        } actions: {
            PrimaryButton(title: model.busy ? "Adding…" : "Add site and fill", busy: model.busy, enabled: e != nil, action: model.confirmAddSite)
                .accessibilityIdentifier("addSiteConfirm")
            QuietActions {
                QuietButton(title: "Back") { model.addSiteBack() }.disabled(model.busy)
                    .accessibilityIdentifier("addSiteBack")
            }
        }
    }
}

// MARK: Saving a login

private struct SaveScreen: View {
    @Bindable var model: AutofillModel
    @State private var reveal = false

    var body: some View {
        let info = model.saveInfo
        let user = (info?.username ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let password = info?.password ?? ""
        let update = model.saveUpdates
        let addTo = model.saveAddsTo
        let choices = !model.saveTargets.isEmpty || !model.addToTargets.isEmpty
        PromptScaffold(error: model.error) {
            Section {
                PromptHeader(site: model.saveHost, title: addTo != nil ? "Add site to login?" : update == nil ? "Save login?" : "Update login?", subtitle: model.saveHost)
                    .promptPlainRow()
            }
            Section {
                DetailRow(label: "Username", value: user.isEmpty ? "No username" : user, muted: user.isEmpty,
                          spoken: user.isEmpty ? "none" : user, identifier: "saveUser")
                DetailRow(label: "Password", value: reveal ? password : String(repeating: "•", count: 8), mono: reveal,
                          spoken: reveal ? password : "hidden", identifier: "savePassword") {
                    Button { reveal.toggle() } label: {
                        Image(systemName: reveal ? "eye.slash" : "eye").frame(minWidth: 44, minHeight: 44).contentShape(Rectangle())
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel(reveal ? "Hide password" : "Show password")
                }
            } footer: {
                if !choices { summary(update, user: user, password: password) }
            }
            .paRow()
            if choices {
                Section {
                    ForEach(model.saveTargets, id: \.id) { e in
                        // A login in a vault somebody shared says so (its vault's name).
                        let user = (e.item.login?.username ?? "").isEmpty ? "No username" : e.item.login?.username ?? ""
                        ChoiceRow(title: e.item.name.isEmpty ? model.saveHost : e.item.name,
                                  detail: model.sharedVaultName(e).map { "\(user) · shared vault \($0)" } ?? user,
                                  selected: model.saveTarget == e.id) { model.chooseSaveTarget(e.id) }
                            .accessibilityIdentifier("saveIn-\(e.id)")
                    }
                    // The same account saved for another site (only when nothing here can be updated).
                    ForEach(model.addToTargets, id: \.id) { e in
                        let site = AddSite.site(e)
                        ChoiceRow(title: AddSite.name(e), detail: site.isEmpty ? "Add this site" : "Add this site · \(site)", symbol: "plus.circle",
                                  selected: model.saveTarget == e.id) { model.chooseSaveTarget(e.id) }
                            .accessibilityIdentifier("addTo-\(e.id)")
                    }
                    ChoiceRow(title: "New login", detail: model.saveHost, symbol: "plus", selected: model.saveTarget == SaveLogic.newLogin) {
                        model.chooseSaveTarget(SaveLogic.newLogin)
                    }
                    .accessibilityIdentifier("saveInNew")
                } header: {
                    Text("Save in").paNote()
                } footer: {
                    VStack(alignment: .leading, spacing: PA.Space.s) {
                        // A login in a shared vault is never preselected: only a deliberate pick, with this warning.
                        if let addTo {
                            WarningNote(text: AddSite.warning(addTo, host: model.saveHost), identifier: "addSiteWarning")
                            Text(AddSite.describe(addTo, host: model.saveHost)).paNote().accessibilityIdentifier("saveSummary")
                        } else {
                            if let warning = model.saveWarning { WarningNote(text: warning, identifier: "saveWarning") }
                            summary(update, user: user, password: password)
                        }
                    }
                }
                .paRow()
                .disabled(model.busy)
            }
        } actions: {
            PrimaryButton(title: model.busy ? "Saving…" : addTo != nil ? "Add site" : update == nil ? "Save" : "Update", busy: model.busy, action: model.confirmSave)
                .accessibilityIdentifier("saveLogin")
            QuietActions {
                QuietButton(title: "Not now") { model.cancel() }
                    .accessibilityIdentifier("saveNotNow")
                QuietButton(title: "Never for this site") { model.neverSaveHere() }
                    .accessibilityIdentifier("saveNever")
            }
            .disabled(model.busy)
        }
    }

    private func summary(_ update: Entry?, user: String, password: String) -> some View {
        Text(SaveSummary.text(update: update?.item, user: user, password: password, host: model.saveHost, account: model.state.email))
            .paNote()
            .accessibilityIdentifier("saveSummary")
    }
}

/// What the save prompt is about to do, in words (names the username and the site or login).
/// A login in a shared vault gets the sheet's warning on top (`SaveLogic.sharedWarning`).
enum SaveSummary {
    static func text(update: Item?, user: String, password: String, host: String, account: String) -> String {
        guard let item = update, let login = item.login else {
            return user.isEmpty
                ? "Saves this password as a new login for \(host) in your vault (\(account))."
                : "Saves \(user) as a new login for \(host) in your vault (\(account))."
        }
        let name = item.name.isEmpty ? "this login" : item.name
        let saved = login.username.trimmingCharacters(in: .whitespacesAndNewlines)
        let history = login.password.isEmpty ? "" : " The old password stays in its password history."
        let newPassword = login.password != password
        if user.isEmpty || saved.lowercased() == user.lowercased() {
            return login.password.isEmpty ? "Adds this password to \(name)." : "Updates the password of \(name).\(history)"
        }
        if saved.isEmpty {
            return newPassword ? "Adds the username \(user) to \(name) and updates its password.\(history)" : "Adds the username \(user) to \(name)."
        }
        return newPassword
            ? "Replaces the username (\(saved)) and password of \(name) with \(user) and this password.\(history)"
            : "Replaces the username of \(name) (\(saved)) with \(user)."
    }
}

// MARK: Generating a password

private struct GenerateScreen: View {
    @Bindable var model: AutofillModel
    @State private var index = 0

    var body: some View {
        let list = model.generated
        let current = list.indices.contains(index) ? list[index] : list.first
        let page = model.generateInfo?.page.map(AutofillMatcher.displayHost)
        let noun = current?.kind == .passphrase ? "passphrase" : "password"
        PromptScaffold {
            Section {
                PromptHeader(site: page ?? "", symbol: page == nil ? "key.fill" : nil, title: "Use a new \(noun)", subtitle: page)
                    .promptPlainRow()
            }
            if list.count > 1 {
                Section {
                    Picker("Type", selection: $index) {
                        ForEach(list.indices, id: \.self) { i in Text(label(list[i].kind)).tag(i) }
                    }
                    .pickerStyle(.segmented)
                    .accessibilityIdentifier("generateType")
                    .promptPlainRow()
                }
            }
            Section {
                Text(current?.value ?? "")
                    .speechSpellsOutCharacters()
                    .font(.system(.title3, design: .monospaced))
                    .foregroundStyle(Color.paInk)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                    .accessibilityIdentifier("generatedPassword")
                StrengthMeter(password: current?.value ?? "")
            } footer: {
                if let note { Text(note).paNote().accessibilityIdentifier("generateNote") }
            }
            .paRow()
        } actions: {
            PrimaryButton(title: "Use this \(noun)", enabled: current != nil) {
                if let current { model.useGenerated([current]) }
            }
            .accessibilityIdentifier("useGenerated")
            QuietActions {
                QuietButton(title: "Regenerate", symbol: "arrow.clockwise") { model.regenerate() }
                    .accessibilityIdentifier("regenerate")
            }
        }
        .onChange(of: list.count) { if index >= list.count { index = 0 } }
    }

    private var note: String? {
        guard let plan = model.generatePlan else { return nil }
        if plan.rules == nil { return "Made with your PassAuth generator settings." }
        return plan.followsRules
            ? "Follows this website's password rules."
            : "This website's password rules can't be met, so your PassAuth generator settings are used. The website may not accept it."
    }

    private func label(_ k: PasswordGeneration.Kind) -> String {
        switch k {
        case .strong: "Strong"
        case .alphanumeric: "No symbols"
        case .passphrase: "Passphrase"
        }
    }
}
