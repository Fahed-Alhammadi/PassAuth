import AuthenticationServices
import PassAuthKit
import SwiftUI

private func backgroundSyncLabel(_ minutes: Int) -> String {
    switch minutes {
    case 0: "Off"
    case 60: "Every hour"
    case ..<60: "Every \(minutes) minutes"
    default: "Every \(minutes / 60) hours"
    }
}

private func lastSyncText(_ t: Double) -> String {
    guard t > 0 else { return "never" }
    let d = Date(timeIntervalSince1970: t)
    return Calendar.current.isDateInToday(d) ? "today at \(d.formatted(date: .omitted, time: .standard))" : d.formatted(date: .abbreviated, time: .shortened)
}

enum SettingsPage: String, Hashable, CaseIterable {
    case account, security, autofill, vault, appearance, about, export

    var title: String {
        switch self {
        case .account: "Account"
        case .security: "Account security"
        case .autofill: "AutoFill"
        case .vault: "Vault options"
        case .appearance: "Appearance"
        case .about: "About PassAuth"
        case .export: "Export vault"
        }
    }

    var symbol: String {
        switch self {
        case .account: "person.crop.circle"
        case .security: "lock.shield.fill"
        case .autofill: "key.fill"
        case .vault: "archivebox.fill"
        case .appearance: "paintpalette.fill"
        case .about: "info"
        case .export: "square.and.arrow.up"
        }
    }

    var tint: Color {
        switch self {
        case .security, .account: Color.Tile.blue
        case .autofill: Color.Tile.orange
        case .about: Color.Tile.gray
        case .vault, .export: Color.Tile.purple
        case .appearance: Color.Tile.pink
        }
    }
}

/// A settings row label: white symbol on a coloured rounded square (growing with the text size, like the Settings
/// app), the title, and an optional trailing accessory (a count or a warning).
struct TileLabel<Trailing: View>: View {
    let title: String
    let symbol: String
    let tint: Color
    @ViewBuilder var trailing: Trailing
    @ScaledMetric(relativeTo: .body) private var scale: CGFloat = 1

    var body: some View {
        HStack(spacing: 14) {
            let side = 31 * min(scale, 1.5)
            Image(systemName: symbol)
                .font(.system(size: side * 0.5, weight: .semibold))
                .foregroundStyle(.white)
                .frame(width: side, height: side)
                .background(RoundedRectangle(cornerRadius: side * 0.28, style: .continuous).fill(tint))
                .accessibilityHidden(true)
            Text(title).foregroundStyle(Color.paInk)
            Spacer(minLength: 8)
            trailing
        }
    }
}

extension TileLabel where Trailing == EmptyView {
    init(title: String, symbol: String, tint: Color) {
        self.init(title: title, symbol: symbol, tint: tint) { EmptyView() }
    }
}

/// How many wait for the user, at the end of a row.
private struct CountBadge: View {
    let count: Int
    let tint: Color
    var body: some View {
        Text("\(count)")
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.white)
            .padding(.horizontal, 8).padding(.vertical, 2)
            .background(tint, in: Capsule())
    }
}

/// "Needs attention" mark at the end of a row.
private struct AttentionMark: View {
    var body: some View {
        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Color.paDanger)
            .accessibilityLabel("Needs attention")
    }
}

/// A row that stands its parts under each other at the largest text sizes, where an icon, a name and
/// a badge don't fit side by side.
struct WrapRow<Content: View>: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    var alignment: VerticalAlignment = .center
    var spacing: CGFloat = PA.Space.m
    @ViewBuilder let content: Content

    var body: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: PA.Space.s)) : AnyLayout(HStackLayout(alignment: alignment, spacing: spacing))
        layout { content }
    }
}

/// Settings: the account on top, then one group per job without header labels (like the Settings app): what you do
/// with the vault, how it's protected and filled, how the app looks and what it may use, and About. Everything about
/// the account itself (switching, adding, locking, signing out, deleting) is on the Account page behind the card.
struct SettingsTab: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationStack {
            List {
                Section {
                    NavigationLink(value: SettingsPage.account) { AccountCard() }
                        .accessibilityIdentifier("settings.account")
                        .paRow()
                    // Vaults shared with the user and waiting for an answer.
                    if let waiting = model.repo.vault?.invitations.count {
                        NavigationLink {
                            InvitationsPage()
                        } label: {
                            TileLabel(title: InvitationText.pageTitle, symbol: "envelope.badge.fill", tint: Color.Tile.blue) {
                                if waiting > 0 {
                                    CountBadge(count: waiting, tint: Color.paAccentFill)
                                }
                            }
                            .accessibilityElement(children: .ignore)
                            .accessibilityLabel(waiting > 0 ? "\(InvitationText.pageTitle), \(waiting) waiting" : InvitationText.pageTitle)
                        }
                        .accessibilityIdentifier("settings.invitations")
                        .paRow()
                    }
                }
                Section {
                    NavigationLink { HealthView() } label: {
                        TileLabel(title: "Password health", symbol: "checkmark.shield.fill", tint: Color.Tile.green)
                    }
                    .accessibilityIdentifier("settings.health")
                    NavigationLink { SendsPage() } label: {
                        TileLabel(title: "Send", symbol: "paperplane.fill", tint: Color.Tile.teal)
                    }
                    .accessibilityIdentifier("settings.send")
                    // Signed sharing: the shared vaults and who signed them.
                    if let v = model.repo.vault {
                        NavigationLink { SharedVaultsPage() } label: {
                            TileLabel(title: SharingText.sharedVaultsTitle, symbol: "person.2.fill", tint: Color.Tile.indigo) {
                                if !v.refused.isEmpty { AttentionMark() }
                            }
                        }
                        .accessibilityIdentifier("settings.sharedVaults")
                    }
                    NavigationLink { EmergencyPage() } label: {
                        let requests = model.repo.emergencyRequests
                        TileLabel(title: "Emergency access", symbol: "lifepreserver.fill", tint: Color.Tile.red) {
                            if requests > 0 {
                                CountBadge(count: requests, tint: Color.paDanger)
                                    .accessibilityLabel(requests == 1 ? "1 request waiting for your answer" : "\(requests) requests waiting for your answer")
                            } else if model.repo.emergencyNotice != nil {
                                AttentionMark()
                            }
                        }
                    }
                    .accessibilityIdentifier("settings.emergency")
                    NavigationLink { TrashPage() } label: {
                        let trashed = model.repo.vault?.trash.count ?? 0
                        TileLabel(title: "Trash", symbol: "trash.fill", tint: Color.Tile.gray) {
                            if trashed > 0 { Text("\(trashed)").foregroundStyle(Color.paMuted) }
                        }
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel(trashed == 1 ? "Trash, 1 item" : "Trash, \(trashed) items")
                    }
                    .accessibilityIdentifier("settings.trash")
                    pageLink(.vault)
                }
                .paRow()
                Section {
                    pageLink(.security)
                    pageLink(.autofill)
                }
                .paRow()
                Section {
                    pageLink(.appearance)
                }
                .paRow()
                Section {
                    pageLink(.about)
                } footer: {
                    Text("Version \(AppVersion.current.name)").paNote()
                        .frame(maxWidth: .infinity)
                        .padding(.top, PA.Space.s)
                }
                .paRow()
            }
            .listStyle(.insetGrouped)
            .paList()
            .navigationTitle("Settings")
            .tabTitle()
            .navigationDestination(for: SettingsPage.self) { p in
                SettingsPageView(page: p)
            }
        }
    }

    private func pageLink(_ p: SettingsPage) -> some View {
        NavigationLink(value: p) { TileLabel(title: p.title, symbol: p.symbol, tint: p.tint) }
            .accessibilityIdentifier("settings.\(p.rawValue)")
    }
}

/// The account card at the top of Settings: avatar, name, email and server.
private struct AccountCard: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let s = model.state
        let lines: Int? = typeSize.isAccessibilitySize ? nil : 1
        WrapRow(spacing: 14) {
            AccountAvatar(id: s.activeId, name: s.name, email: s.email, size: 52)
            VStack(alignment: .leading, spacing: 2) {
                Text(s.name.isEmpty ? s.email : s.name).font(.title3.weight(.semibold)).foregroundStyle(Color.paInk).lineLimit(lines)
                if !s.name.isEmpty { Text(s.email).font(.subheadline).foregroundStyle(Color.paMuted).lineLimit(lines) }
                HStack(spacing: 4) {
                    Image(systemName: "server.rack").imageScale(.small)
                    Text(hostOf(s.server)).lineLimit(lines)
                }
                .font(.footnote).foregroundStyle(Color.paMuted)
            }
        }
        .padding(.vertical, 6)
        .accessibilityElement(children: .combine)
    }
}

struct SettingsPageView: View {
    @Environment(AppModel.self) private var model
    let page: SettingsPage
    @State private var confirmLogout = false
    @State private var editingName = false

    var body: some View {
        Form {
            switch page {
            case .account: AccountPage(confirmLogout: $confirmLogout, editingName: $editingName)
            case .security: SecurityPage()
            case .autofill: AutofillPage()
            case .vault: VaultOptionsPage()
            case .appearance: AppearancePage()
            case .about: AboutPage()
            case .export: ExportPage()
            }
        }
        .paList()
        .navigationTitle(page.title)
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $editingName) { ProfileNameSheet(name: model.state.name) }
        .sheet(isPresented: $confirmLogout) { SignOutQuestion() }
    }
}

@MainActor
private func update(_ model: AppModel, _ f: @escaping @Sendable (inout Settings) -> Void) {
    Task { @MainActor in await model.repo.updateSettings(f) }
}

// MARK: Account

enum AccountText {
    /// Under the account's email, with a link to that page of its web vault.
    static let changeEmail = "To change your email address, use the web vault."
}

/// Settings → Account: everything about the signed-in account in one place. Who and where, the sharing identity,
/// the accounts on this device (switch, add), then Lock and Sign out, then Delete account at the bottom.
private struct AccountPage: View {
    @Environment(AppModel.self) private var model
    // The page shows both sheets: on its row a sheet closes when the row leaves the screen, as when an iPad turns.
    @Binding var confirmLogout: Bool
    @Binding var editingName: Bool

    var body: some View {
        let s = model.state
        Section {
            VStack(spacing: PA.Space.s) {
                AccountPageAvatar(size: 72)
                VStack(spacing: PA.Space.s) {
                    Text(s.name.isEmpty ? s.email : s.name).font(.title2.weight(.semibold)).foregroundStyle(Color.paInk)
                        .multilineTextAlignment(.center)
                    if !s.name.isEmpty { Text(s.email).font(.subheadline).foregroundStyle(Color.paMuted) }
                }
                .accessibilityElement(children: .combine)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, PA.Space.s)
            .listRowBackground(Color.clear)
        }
        Section {
            Button { editingName = true } label: {
                LabeledContent {
                    HStack(spacing: 6) {
                        Text(s.name.isEmpty ? "Add your name" : s.name).paNote().lineLimit(2)
                        Image(systemName: "pencil").imageScale(.small).foregroundStyle(Color.paAccent).accessibilityHidden(true)
                    }
                } label: {
                    Text("Name").foregroundStyle(Color.paInk)
                }
            }
            .accessibilityHint("Changes your name")
            .accessibilityIdentifier("account.name")
            VStack(alignment: .leading, spacing: 4) {
                LabeledContent("Email") { Text(s.email).textSelection(.enabled).paNote() }
                Button { model.openWebVault("/settings/account") } label: {
                    Text(AccountText.changeEmail).font(.footnote).foregroundStyle(Color.paAccentInk).multilineTextAlignment(.leading)
                        .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.borderless)
                .accessibilityAddTraits(.isLink)
                .accessibilityIdentifier("account.changeEmail")
            }
            LabeledContent("Server") { Text(s.server).textSelection(.enabled).paNote().lineLimit(2) }
        } footer: {
            Text("To use another PassAuth server, add an account or sign out and choose \"Change server\" on the sign-in screen.").paNote()
        }
        .paRow()
        SigningIdentitySection()
        Section {
            ForEach(s.accounts) { a in
                Button {
                    if a.id != s.activeId { model.run { try await model.repo.switchAccount(a.id) } }
                } label: {
                    HStack {
                        AccountRow(account: a)
                        if a.id == s.activeId { Image(systemName: "checkmark").foregroundStyle(Color.paAccent).accessibilityLabel("Current account") }
                    }
                }
                .buttonStyle(.plain)
            }
            if s.accounts.count < maxAccounts {
                Button { model.run { try await model.repo.addAccount() } } label: { Label("Add account", systemImage: "person.badge.plus") }
                    .accessibilityIdentifier("account.add")
            }
        } header: {
            Text("Accounts on this device").paNote()
        } footer: {
            Text("Up to \(maxAccounts) accounts, on the same or different PassAuth servers. Tap one to switch.").paNote()
        }
        .paRow()
        Section {
            Button { model.run { await model.repo.lockActive() } } label: { Label("Lock", systemImage: "lock") }
                .accessibilityIdentifier("account.lock")
            Button(role: .destructive) { confirmLogout = true } label: { Label("Sign out", systemImage: "rectangle.portrait.and.arrow.right").foregroundStyle(Color.paDanger) }
                .accessibilityIdentifier("logout")
        } footer: {
            Text("Locking keeps the encrypted vault on this device. Signing out removes it.").paNote()
        }
        .paRow()
        Section {
            NavigationLink {
                DeleteAccountPage()
            } label: {
                Label("Delete account", systemImage: "person.crop.circle.badge.xmark").foregroundStyle(Color.paDanger)
            }
            .accessibilityIdentifier("deleteAccount")
        } footer: {
            Text("Permanently deletes \(s.email) from \(hostOf(s.server)), with every vault you own and every item in them.").paNote()
        }
        .paRow()
    }
}

// MARK: Security

/// Items and storage against the server's limits (`GET /account`).
private struct StorageSection: View {
    @Environment(AppModel.self) private var model
    @State private var usage: AccountUsage?
    @State private var failed = false

    var body: some View {
        Section {
            if let u = usage {
                if let line = u.itemsLine, let used = u.itemsUsed { row("Items", line, used) }
                if let line = u.storageLine, let used = u.storageUsed { row("Storage", line, used) }
                if !u.limited { Text("Your server's admin set no limits.").foregroundStyle(Color.paMuted) }
                if u.full { Notice(text: quotaExceededMessage, kind: .error) }
            } else if failed {
                Text("Couldn't load your storage use.").foregroundStyle(Color.paMuted)
                Button("Try again") { Task { await load() } }
            } else {
                Text("Loading…").foregroundStyle(Color.paMuted)
            }
        } header: {
            Text("Storage").paNote()
        } footer: {
            if usage?.limited == true { Text("Limits set by your server's admin. Items in the vaults you own count, including the trash.").paNote() }
        }
        .paRow()
        .task(id: model.state.activeId) { await load() }
    }

    private func load() async {
        failed = false
        do { usage = try await model.repo.accountUsage() } catch { failed = usage == nil }
    }

    private func row(_ title: String, _ value: String, _ used: Double) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            LabeledContent(title) { Text(value).paNote() }
            ProgressView(value: used).tint(used >= 1 ? Color.paDanger : Color.paAccent)
        }
        .accessibilityElement(children: .combine)
        .padding(.vertical, 2)
    }
}

private struct SecurityPage: View {
    @Environment(AppModel.self) private var model
    /// Read so the page looks at the biometrics permission again when back from the Settings app.
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        let s = model.state.settings
        let _ = scenePhase
        let bio = BiometryKind.current
        let denied = BiometryKind.denied
        // The servers' longest allowed timeout (policy; the strictest of the signed-in accounts).
        let limit = model.state.timeoutLimit
        Section {
            Picker("Lock after", selection: Binding(get: { s.vaultTimeout }, set: { v in
                update(model) {
                    $0.vaultTimeout = v
                    $0.vaultTimeoutLowered = false
                }
            })) {
                ForEach(PolicyRules.timeoutOptions(max: limit), id: \.self) { Text($0.label).tag($0) }
            }
            .accessibilityIdentifier("vaultTimeout")
            if s.vaultTimeout == .never {
                Notice(text: "With \"Never\", your vault key is kept on this device without the master password protecting it. Anyone who can unlock this device and open PassAuth can open your vault.", kind: .error)
            }
            Picker("When time is up", selection: Binding(get: { s.timeoutAction }, set: { v in update(model) { $0.timeoutAction = v } })) {
                Text("Lock").tag(TimeoutAction.lock)
                Text("Sign out").tag(TimeoutAction.logout)
            }
        } footer: {
            VStack(alignment: .leading, spacing: 6) {
                Text(s.timeoutAction == .lock
                     ? "Locking keeps your encrypted vault here; unlock with your master password or \(bio.available ? bio.name : "biometrics")."
                     : "Signing out removes the vault from this device; sign in again (with two-step login) to use it.").paNote()
                if limit > 0 {
                    Text(PolicyRules.timeoutLimitNote(limit) + (s.vaultTimeoutLowered ? " " + PolicyRules.timeoutLoweredNote(s.vaultTimeout) : "")).paNote()
                        .accessibilityIdentifier("vaultTimeout.limit")
                }
            }
        }
        .paRow()
        Section {
            Toggle(isOn: Binding(get: { model.state.biometricEnabled }, set: { on in toggleBiometric(on, bio) })) {
                Label("Unlock with \(bio.available ? bio.name : "Face ID")", systemImage: bio.available ? bio.symbol : "faceid")
            }
            .disabled(!bio.available && !model.state.biometricEnabled)
            .accessibilityIdentifier("biometricToggle")
            if denied != nil {
                Button("Open Settings") { Task { await PermissionCenter.openAppSettings() } }
                    .accessibilityIdentifier("biometric.openSettings")
            }
            Button { model.run { await model.repo.lockActive() } } label: { Label("Lock now", systemImage: "lock") }
                .accessibilityIdentifier("lockNow")
        } footer: {
            Text(bio.available
                 ? "Unlock this account with \(bio.name). It turns off by itself if the \(bio.name) set-up on this device changes."
                 : denied.map(BiometryKind.deniedNote) ?? "Set up Face ID or Touch ID in the Settings app to use this.").paNote()
        }
        .paRow()
        PushSettingsSection()
        Section {
            NavigationLink { ChangePasswordPage() } label: {
                PageRow(title: "Change master password", help: "Also turns the Secret Key on or off.", symbol: "key")
            }
            .accessibilityIdentifier("settings.changePassword")
            NavigationLink { EmergencyKitPage() } label: {
                PageRow(title: "Emergency Kit", help: "See your Secret Key and save the kit again.", symbol: "doc.text")
            }
            .accessibilityIdentifier("settings.emergencyKit")
            NavigationLink { TwoStepPage() } label: {
                PageRow(title: "Two-step login", help: "Authenticator app, email codes, security keys and recovery codes.", symbol: "lock.rotation")
            }
            .accessibilityIdentifier("settings.twoStep")
            NavigationLink { SessionsPage() } label: {
                PageRow(title: "Signed-in devices", help: "Where your account is signed in, and signing devices out.", symbol: "laptopcomputer.and.iphone")
            }
            .accessibilityIdentifier("settings.sessions")
        } header: {
            Text("Master password and sign-in").paNote()
        }
        .paRow()
        StorageSection()
    }

    private func toggleBiometric(_ on: Bool, _ bio: BiometryKind) {
        if !on {
            model.repo.disableBiometric()
            model.notify("\(bio.available ? bio.name : "Biometric") unlock is off.")
            return
        }
        guard bio.available else {
            model.notify(BiometryKind.denied.map(BiometryKind.deniedNote) ?? "Set up Face ID or Touch ID in the Settings app first.")
            return
        }
        model.run {
            guard await BiometryKind.confirm(reason: "Turn on \(bio.name) unlock for PassAuth") else { return }
            try await model.repo.enableBiometric()
            model.notify("\(bio.name) unlock is on.")
        }
    }
}

/// A settings row that opens a page: icon, title and a line of help.
private struct PageRow: View {
    let title: String
    let help: String
    let symbol: String

    var body: some View {
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).foregroundStyle(Color.paInk)
                Text(help).font(.footnote).foregroundStyle(Color.paMuted)
            }
        } icon: {
            Image(systemName: symbol).foregroundStyle(Color.paAccent)
        }
    }
}

private struct WebLink: View {
    @Environment(AppModel.self) private var model
    let title: String
    let help: String
    let path: String

    var body: some View {
        Button { model.openWebVault(path) } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).foregroundStyle(Color.paInk)
                    Text(help).font(.footnote).foregroundStyle(Color.paMuted)
                }
                Spacer()
                Image(systemName: "arrow.up.forward.square").foregroundStyle(Color.paMuted)
            }
        }
        .accessibilityHint("Opens in the browser")
    }
}

// MARK: AutoFill

/// Where iOS keeps the AutoFill switch: iOS 18 moved it.
private var autofillSettingsPath: String {
    if #available(iOS 18.0, *) { "Settings → General → AutoFill & Passwords" } else { "Settings → Passwords → Password Options" }
}

private struct AutofillPage: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var enabled: Bool?

    var body: some View {
        let s = model.state.settings
        Section {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: enabled == true ? "checkmark.circle.fill" : "key.viewfinder")
                    .font(.title2).foregroundStyle(enabled == true ? Color.paOk : Color.paAccent)
                VStack(alignment: .leading, spacing: 4) {
                    Text(enabled == true ? "PassAuth fills passwords and passkeys" : "Use PassAuth for AutoFill").font(.headline)
                    Text(enabled == true
                        ? "Your logins appear above the keyboard in Safari and apps, and PassAuth offers to save and use passkeys."
                        : "Fill logins, passkeys and verification codes in Safari and other apps. Tap “Open AutoFill settings” and turn on PassAuth, or find it in \(autofillSettingsPath).")
                        .font(.subheadline).foregroundStyle(Color.paMuted)
                }
            }
            .padding(.vertical, 4)
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("autofillStatus")
            .accessibilityValue(enabled == true ? "on" : enabled == false ? "off" : "unknown")
            if enabled == false, #available(iOS 18.0, *) {
                Button {
                    Task { if let on = await PermissionCenter.turnOnAutofill(model.repo) { enabled = on } }
                } label: { Label("Turn on AutoFill", systemImage: "switch.2") }
            }
            Button {
                Task { await PermissionCenter.openAutofillSettings() }
            } label: { Label("Open AutoFill settings", systemImage: "gear") }
        } footer: {
            VStack(alignment: .leading, spacing: 6) {
                if model.state.accounts.count > 1 {
                    Text("AutoFill uses the logins of \(model.state.email), the account that is active in this app. Switch accounts to fill from another one.").paNote()
                        .accessibilityIdentifier("autofill.account")
                }
                Text("iOS learns the website, user name, item name and passkey ID of your logins for its suggestions, never passwords or codes.").paNote()
            }
        }
        .paRow()
        .task(id: scenePhase) { await refreshState() }
        if let note = AutofillUnlock.settingsNote(kdfMemoryKiB: model.repo.kdfMemoryKiB, timeout: s.vaultTimeout, on: model.state.biometricEnabled,
                                                  current: BiometryKind.current, denied: BiometryKind.denied) {
            Section {
                Notice(text: note).accessibilityIdentifier("autofill.unlockNote")
                NavigationLink(value: SettingsPage.security) {
                    Label { Text("Account security").foregroundStyle(Color.paInk) } icon: { Image(systemName: "lock.shield").foregroundStyle(Color.paAccent) }
                }
                .accessibilityIdentifier("autofill.security")
            } footer: {
                Text("iOS gives AutoFill too little memory to unlock with your master password.").paNote()
            }
            .paRow()
        }
        Section {
            Toggle(isOn: Binding(get: { s.askToSave }, set: { v in update(model) { $0.askToSave = v } })) {
                Text("Ask to save and update logins")
            }
            .accessibilityIdentifier("settings.askToSave")
        } footer: {
            Text("When you sign up or change a password in Safari or an app, PassAuth offers to save the login or update its password (iOS 26.2 or later).").paNote()
        }
        .paRow()
        Section {
            if s.neverSave.isEmpty {
                Text("No sites. Choose \"Never for this site\" when PassAuth offers to save a login.").font(.subheadline).foregroundStyle(Color.paMuted)
            }
            ForEach(s.neverSave.sorted(), id: \.self) { site in
                HStack {
                    Text(site).foregroundStyle(Color.paInk)
                    Spacer()
                    Button {
                        update(model) { $0.neverSave.removeAll { $0 == site } }
                    } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(Color.paMuted).iconTarget() }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("Remove \(site)")
                }
                .accessibilityIdentifier("neverSave-\(site)")
            }
        } header: {
            Text("Never save on").paNote()
        } footer: {
            if !s.neverSave.isEmpty { Text("PassAuth doesn't offer to save logins on these sites and their subdomains.").paNote() }
        }
        .paRow()
        Section {
            MatchPicker(selection: Binding(get: { s.defaultMatch }, set: { v in update(model) { $0.defaultMatch = v } }), choices: MatchNames.choices)
        } footer: {
            Text("Decides on which pages PassAuth suggests a login. \(MatchNames.help(s.defaultMatch)) Applies to websites set to \"Default\" in an item.").paNote()
        }
        .paRow()
        Section {
            Toggle(isOn: Binding(get: { s.autoCopyTotp }, set: { v in update(model) { $0.autoCopyTotp = v } })) {
                Text("Copy verification code after filling")
            }
        } footer: {
            Text("After filling a login that has a setup key, the current code is copied so you can paste it.").paNote()
        }
        .paRow()
        Section {
            Picker("Clear clipboard", selection: Binding(get: { s.clearClipboard }, set: { v in update(model) { $0.clearClipboard = v } })) {
                Text("Never").tag(0)
                ForEach([10, 20, 30, 60, 120, 300], id: \.self) { Text("After \(secondsLabel($0))").tag($0) }
            }
        } footer: {
            Text("Applies to everything PassAuth copies: passwords, usernames and verification codes. Copies stay on this device (no Universal Clipboard).").paNote()
        }
        .paRow()
    }
}

extension AutofillPage {
    @MainActor
    func refreshState() async {
        guard scenePhase == .active else { return }
        let on = await CredentialIdentitySync.isEnabled()
        if on && enabled != true {
            // Just turned on: write the identities again.
            model.repo.identities.invalidate()
            model.repo.refreshIdentities()
        }
        enabled = on
    }
}

// MARK: Vault options

private struct VaultOptionsPage: View {
    @Environment(AppModel.self) private var model
    @State private var syncing = false

    var body: some View {
        Section {
            Button {
                syncing = true
                Task {
                    do {
                        try await model.repo.sync()
                        model.notify("Sync complete. Your vault is up to date.")
                    } catch { model.notify("Sync failed: \(errorMessage(error))") }
                    syncing = false
                }
            } label: {
                HStack {
                    Label(syncing ? "Syncing…" : "Sync vault now", systemImage: "arrow.triangle.2.circlepath")
                    if syncing { Spacer(); ProgressView() }
                }
            }
            .disabled(syncing)
        } footer: {
            Text("Last sync: \(lastSyncText(model.state.lastSync))" + (model.repo.offlineUnreadable ? ". " + OfflineText.cantOpen : OfflineText.status(model.repo.offlineChanges).map { ". " + $0 + "." } ?? "")).paNote()
        }
        .paRow()
        Section {
            Picker("Background sync", selection: Binding(get: { model.state.settings.backgroundSyncMinutes }, set: { v in update(model) { $0.backgroundSyncMinutes = v } })) {
                ForEach([0, 30, 60, 120, 360, 720], id: \.self) { Text(backgroundSyncLabel($0)).tag($0) }
            }
            .accessibilityIdentifier("backgroundSync")
        } footer: {
            Text("Keeps your offline copy up to date while the app is in the background. iOS decides when it runs.").paNote()
        }
        .paRow()
        if PolicyRules.exportAllowed(model.state.policies) {
            Section {
                NavigationLink(value: SettingsPage.export) {
                    Label { Text("Export vault").foregroundStyle(Color.paInk) } icon: { Image(systemName: "square.and.arrow.up").foregroundStyle(Color.paAccent) }
                }
                .accessibilityIdentifier("settings.export")
            } footer: {
                Text("Save a copy of your items as a file, encrypted or not.").paNote()
            }
            .paRow()
        } else {
            Section {
                Label { Text("Export vault").foregroundStyle(Color.paMuted) } icon: { Image(systemName: "square.and.arrow.up").foregroundStyle(Color.paMuted) }
                    .accessibilityIdentifier("settings.exportOff")
            } footer: {
                Text(PolicyRules.exportDisabledFooter).paNote()
            }
            .paRow()
        }
        TitledSection("In the web vault") {
            WebLink(title: "Vaults", help: "Create vaults and share them with others.", path: "/settings/vaults")
            WebLink(title: "Import items", help: "From another password manager or a PassAuth export.", path: "/import")
            WebLink(title: "Open web vault", help: "Everything else, in the browser.", path: "/vault")
        }
        .paRow()
    }
}

// MARK: Appearance

private struct AppearancePage: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let s = model.state.settings
        Section {
            Picker("Theme", selection: Binding(get: { s.theme }, set: { v in update(model) { $0.theme = v } })) {
                Text("Same as system").tag(ThemeMode.system)
                Text("Light").tag(ThemeMode.light)
                Text("Dark").tag(ThemeMode.dark)
            }
            .pickerStyle(.inline)
            .labelsHidden()
        } header: { Text("Theme").paNote() }
        .paRow()
        Section {
            Toggle("Show website icons", isOn: Binding(get: { s.showIcons }, set: { v in update(model) { $0.showIcons = v } }))
        } footer: {
            // On, but the server's icon service is off (API 2 servers list it as a feature).
            Text("Icons are fetched by your PassAuth server, which learns the website addresses but never your vault contents."
                 + (s.showIcons && !model.state.showSiteIcons ? " Your server doesn't offer website icons right now." : "")).paNote()
        }
        .paRow()
    }
}

// MARK: About

enum AboutLinks {
    static let website = URL(string: "https://fahed-alhammadi.github.io/PassAuth/")!
    static let ownServer = URL(string: "https://fahed-alhammadi.github.io/PassAuth/#install")!
    static let help = URL(string: "https://fahed-alhammadi.github.io/PassAuth/support.html")!
    static let feedback = URL(string: "https://github.com/Fahed-Alhammadi/PassAuth/issues")!
    static let source = URL(string: "https://github.com/Fahed-Alhammadi/PassAuth")!
    static let privacy = URL(string: "https://fahed-alhammadi.github.io/PassAuth/privacy.html")!
}

/// Texts bundled with the app (copied from the repository by project.yml), readable offline.
private enum AboutTexts {
    static func load(_ name: String, _ ext: String?) -> String {
        guard let url = Bundle.main.url(forResource: name, withExtension: ext),
              let text = try? String(contentsOf: url, encoding: .utf8) else { return "" }
        return text.trimmingCharacters(in: .whitespacesAndNewlines)
    }
    static var license: String { load("LICENSE", nil) }
    static var thirdParty: String { load("THIRD_PARTY_NOTICES", "txt") }
    /// The release notes without the "Please test:" steps meant for TestFlight testers (same file).
    static var whatsNew: String {
        let text = load("en-US", "txt")
        guard let r = text.range(of: "\nPlease test:") else { return text }
        return text[..<r.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

/// Settings → About PassAuth: the brand panel (icon, name, version, developer), then Support, Project and Legal,
/// and the copyright line. Nothing about the account lives here.
private struct AboutPage: View {
    var body: some View {
        let version = AppVersion.current.name
        Section {
            BrandPanel()
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
        }
        Section {
            Link(destination: AboutLinks.help) { AboutRow(title: "Help and documentation", icon: "questionmark.circle") }
            Link(destination: AboutLinks.feedback) { AboutRow(title: "Send feedback", icon: "bubble.left") }
        } header: { Text("Support").paNote() }
        .paRow()
        Section {
            Link(destination: AboutLinks.website) { AboutRow(title: "Official website", icon: "globe") }
            Link(destination: AboutLinks.source) { AboutRow(title: "Source code", icon: "chevron.left.forwardslash.chevron.right") }
            NavigationLink {
                AboutTextPage(title: version.isEmpty ? "What's new" : "What's new in \(version)",
                              text: AboutTexts.whatsNew, monospaced: false)
            } label: { AboutRow(title: "What's new", icon: "sparkles", opensBrowser: false) }
            .accessibilityIdentifier("about.whatsNew")
        } header: { Text("Project").paNote() }
        .paRow()
        Section {
            Link(destination: AboutLinks.privacy) { AboutRow(title: "Privacy policy", icon: "hand.raised") }
            NavigationLink {
                AboutTextPage(title: "Software license", text: AboutTexts.license, monospaced: true)
            } label: { AboutRow(title: "Software license", detail: "MIT", icon: "doc.text", opensBrowser: false) }
            .accessibilityIdentifier("about.license")
            NavigationLink {
                AboutTextPage(title: "Third-party licenses", text: AboutTexts.thirdParty, monospaced: true)
            } label: { AboutRow(title: "Third-party licenses", icon: "doc.on.doc", opensBrowser: false) }
            .accessibilityIdentifier("about.thirdParty")
        } header: { Text("Legal").paNote() } footer: {
            Text(verbatim: "© \(copyrightYear()) Fahed Alhammadi").paNote()
                .font(.footnote)
                .foregroundStyle(Color.paMuted)
                .frame(maxWidth: .infinity)
                .multilineTextAlignment(.center)
                .padding(.top, PA.Space.l)
        }
        .paRow()
    }
}

/// The brand panel: navy into the brand blue (the shield's own gradient), a large faint shield behind, the app icon
/// on its pale tile, "PassAuth", the version (tap to copy) and the developer. Its height follows the content.
private struct BrandPanel: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let version = AppVersion.current.name
        VStack(spacing: 0) {
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(LinearGradient(colors: [.white, Color(red: 0xDC / 255, green: 0xE7 / 255, blue: 0xFD / 255)], startPoint: .top, endPoint: .bottom))
                .frame(width: 72, height: 72)
                .overlay(LogoMark(height: 46))
                .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).stroke(.white.opacity(0.25), lineWidth: 1))
                .shadow(color: .black.opacity(0.35), radius: 12, y: 6)
                .accessibilityHidden(true)
            Text(verbatim: "PassAuth")
                .font(.largeTitle.bold()).foregroundStyle(.white)
                .padding(.top, 12)
            if !version.isEmpty {
                Button {
                    UIPasteboard.general.string = version
                    model.notify("Version copied")
                } label: {
                    Text("Version \(version)")
                        .font(.footnote.weight(.medium).monospacedDigit())
                        .foregroundStyle(Color.Brand.cyan)
                        .padding(.horizontal, 12).padding(.vertical, 5)
                        .background(Capsule().fill(.white.opacity(0.1)))
                        .frame(minHeight: 44)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityHint("Copies the version")
                .accessibilityIdentifier("version")
                .padding(.top, 4)
            }
            Text(verbatim: "Developed by Fahed Alhammadi")
                .font(.footnote).foregroundStyle(.white.opacity(0.75))
                .multilineTextAlignment(.center)
        }
        .padding(.horizontal, PA.Space.xl)
        .padding(.top, 24).padding(.bottom, 22)
        .frame(maxWidth: .infinity)
        .background {
            ZStack {
                LinearGradient(colors: [Color.Brand.navy, Color(red: 0x0A / 255, green: 0x3F / 255, blue: 0xA8 / 255)],
                               startPoint: .topLeading, endPoint: .bottomTrailing)
                GeometryReader { geo in
                    LogoMark(height: geo.size.height * 1.15)
                        .opacity(0.05)
                        .position(x: geo.size.width * 0.9, y: geo.size.height * 0.62)
                }
            }
            .clipped()
            .accessibilityHidden(true)
        }
        .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
        .accessibilityElement(children: .contain)
    }
}

/// An About row: symbol in the accent colour, the title, an optional grey detail on the right, and ↗ for a link that
/// leaves the app (in-app pages get the list's own chevron).
private struct AboutRow: View {
    let title: String
    var detail: String? = nil
    let icon: String
    var opensBrowser = true

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: icon).font(.body.weight(.medium)).foregroundStyle(Color.paAccent).frame(width: 24)
                .accessibilityHidden(true)
            Text(title).foregroundStyle(Color.paInk)
            Spacer(minLength: 8)
            if let detail { Text(verbatim: detail).foregroundStyle(Color.paMuted) }
            if opensBrowser {
                Image(systemName: "arrow.up.forward").font(.footnote.weight(.semibold)).foregroundStyle(Color.paMuted)
                    .accessibilityHidden(true)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityHint(opensBrowser ? "Opens in the browser" : "")
    }
}

/// A bundled text (release notes, license), scrollable and selectable.
private struct AboutTextPage: View {
    let title: String
    let text: String
    let monospaced: Bool

    var body: some View {
        ScrollView {
            Text(verbatim: text.isEmpty ? "This text isn't available." : text)
                .font(monospaced ? .system(.footnote, design: .monospaced) : .body)
                .foregroundStyle(Color.paInk)
                .textSelection(.enabled)
                .frame(maxWidth: 640, alignment: .leading)
                .padding(PA.Space.l)
                .paPanel()
                .padding(PA.Space.l)
                .frame(maxWidth: .infinity)
        }
        .background { PaGround() }
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// The App Store's in-app account deletion: warning, master password (server
/// re-authentication), `DELETE /api/account`, then the account is forgotten on this device.
struct DeleteAccountPage: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var secretKey = ""
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        let s = model.state
        let needsSecretKey = s.secretKeyRequired && !s.secretKeyStored
        PromptScaffold(error: error) {
            Section {
                VStack(alignment: .leading, spacing: PA.Space.m) {
                    Text("This permanently deletes \(s.email) from your PassAuth server, with every vault you own and every item in them. People you shared those vaults with lose access too. Vaults others shared with you are not deleted. Deletion happens right away; backups your server's admin made earlier may keep a copy until they're removed.")
                        .foregroundStyle(Color.paInk)
                    Notice(text: "This can't be undone. Export your vault first if you want to keep a copy.", kind: .error)
                    if let lost = OfflineText.lost(model.repo.offlineCount()) {
                        Notice(text: lost, kind: .error).accessibilityIdentifier("delete.offlineChanges")
                    }
                }
                .promptPlainRow()
            }
            Section {
                SecretInput(label: "Master password", text: $password, mono: false, identifier: "delete.password", submit: submit)
                if needsSecretKey {
                    LabeledInput(label: "Secret Key", text: $secretKey, mono: true, autocap: .characters)
                }
            } footer: {
                Text("Your server checks the master password before it deletes anything.").paNote()
            }
            .paRow()
        } actions: {
            PrimaryButton(title: busy ? "Deleting…" : "Delete account", busy: busy, destructive: true, action: submit)
                .accessibilityIdentifier("delete.confirm")
        }
            .navigationTitle("Delete account")
            .navigationBarTitleDisplayMode(.inline)
            .navigationBarBackButtonHidden(busy)
    }

    private func submit() {
        guard !busy else { return }
        if password.isEmpty { error = "Enter your master password."; return }
        let account = model.state.activeId
        busy = true
        error = nil
        Task {
            do {
                try await model.repo.deleteAccount(password: password, secretKey: secretKey.isEmpty ? nil : secretKey)
                password = ""
                model.forgetUnfinished(account)
                dismiss()
                model.notify("Your account has been deleted.")
            } catch {
                self.error = errorMessage(error)
            }
            busy = false
        }
    }
}
