import PassAuthCore
import AuthenticationServices
import PassAuthKit
import SwiftUI
import UniformTypeIdentifiers

private struct LinkRow: View {
    let text: String
    let action: String
    let run: () -> Void
    var body: some View {
        HStack(spacing: 4) {
            Text(text).foregroundStyle(Color.paMuted)
            Button(action, action: run).fontWeight(.medium)
        }
        .font(.subheadline)
    }
}

// MARK: Setup

struct SetupView: View {
    @Environment(AppModel.self) private var model
    var initial = ""
    var onCancel: (() -> Void)? = nil
    /// Called after the server is saved. The root view only switches screens when the app phase changes,
    /// which doesn't happen when the sign-in screen changes server, so the caller must close this view.
    var onConnected: (() -> Void)? = nil
    @State private var url = ""
    @State private var busy = false
    @State private var error: String?
    @State private var lanHost: String?
    /// PassAuth isn't allowed to use the local network, where this server is.
    @State private var localNetworkDenied = false

    var body: some View {
        AuthFrame(title: "Connect to your PassAuth server") {
            PendingCodeNote()
            Text("PassAuth keeps your vault on a server that you or someone you trust runs. If someone runs it for you, ask them for the address.")
                .font(.subheadline).foregroundStyle(Color.paInk).frame(maxWidth: .infinity, alignment: .leading)
            AuthField(label: "Server address", text: $url, keyboard: .URL, content: .URL, prompt: "https://vault.example.com", submit: submit)
            Text("Use an https:// address. Plain http works only for test servers on this device or your local network.")
                .font(.footnote).foregroundStyle(Color.paMuted).frame(maxWidth: .infinity, alignment: .leading)
            ErrorText(text: error)
            if localNetworkDenied {
                QuietActions { QuietButton(title: "Open Settings") { Task { await PermissionCenter.openAppSettings() } } }
            }
            PrimaryButton(title: busy ? "Checking…" : "Connect", busy: busy, enabled: !url.trimmingCharacters(in: .whitespaces).isEmpty, action: submit)
            if let onCancel { QuietActions { QuietButton(title: "Cancel", action: onCancel) } }
            OtherAccounts()
            VStack(spacing: 0) {
                Link(destination: AboutLinks.ownServer) { Text("How to set up a server").frame(minHeight: 44) }
                QuietActions {
                    Link(destination: AboutLinks.help) { Text("Help").frame(minHeight: 44) }
                    Link(destination: AboutLinks.privacy) { Text("Privacy policy").frame(minHeight: 44) }
                }
            }
            .font(.subheadline.weight(.medium))
            .accessibilityHint("Opens in the browser")
        }
        .onAppear { if url.isEmpty { url = initial } }
        .alert("Use plain http?", isPresented: Binding(get: { lanHost != nil }, set: { if !$0 { lanHost = nil } })) {
            Button("Connect anyway", role: .destructive) { connect(allowLanHttp: true) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("\(lanHost ?? "This server") isn't using https. Anyone on this network could read your sign-in and change what the server sends. Only continue on a network you trust, such as a test server at home.")
        }
    }

    private func submit() { connect(allowLanHttp: false) }

    private func connect(allowLanHttp: Bool) {
        guard !busy, !url.trimmingCharacters(in: .whitespaces).isEmpty else { return }
        busy = true
        error = nil
        localNetworkDenied = false
        Task {
            // A server on the local network: iOS asks for the local network now.
            guard await model.permissions.ensureLocalNetwork(for: url) else {
                localNetworkDenied = true
                error = Self.localNetworkOff
                busy = false
                return
            }
            do {
                try await model.repo.setServer(url, allowLanHttp: allowLanHttp)
                busy = false
                onConnected?()
                return
            } catch let e as PlainHttpConfirmation {
                lanHost = e.host
            } catch {
                self.error = errorMessage(error)
                // Local Network may have been turned off in the Settings app since it was allowed.
                if await !model.permissions.ensureLocalNetwork(for: url, recheck: true) {
                    localNetworkDenied = true
                    self.error = Self.localNetworkOff
                }
            }
            busy = false
        }
    }

    private static let localNetworkOff = "PassAuth isn't allowed to use your local network, so it can't reach this server. Turn on Local Network for PassAuth in the Settings app."
}

// MARK: Login

struct LoginView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var changingServer = false
    /// Offline changes of this account wait on the device: Change server says they will be lost.
    @State private var confirmChangeServer = false
    @State private var creating = false
    @State private var withDevice = false
    /// The server offers signing in with another device (`login_with_device`); nil until it
    /// answered or when it can't be reached (the button then works and says what went wrong).
    @State private var deviceLoginOffered: Bool?
    @State private var email = ""
    @State private var password = ""
    @State private var secretKey = ""
    @State private var needKey = false
    /// The address the server wants confirmed before it signs anyone in: offer a new link.
    @State private var unconfirmed: String?
    /// Two-step login after the master password, or after another device approved (`fromDevice`).
    @State private var challenge: (token: String, providers: [String], fromDevice: Bool)?
    /// Another device approved: the code it shows comes next (the email the request was for).
    @State private var deviceCode: String?
    @State private var busy = false
    @State private var error: String?
    @FocusState private var focus: AuthFocus?

    var body: some View {
        let state = model.state
        if changingServer {
            SetupView(initial: state.server, onCancel: { changingServer = false }, onConnected: { changingServer = false })
        } else if creating {
            RegisterView(onSignIn: { e, p, sk in
                creating = false
                email = e
                if let p { signIn(e, p, sk) }
            }, onBack: { creating = false })
        } else if let mail = deviceCode {
            DeviceCodeView(email: mail, onStopped: { message in
                // Three wrong codes (or an approval that can't be used): back to the start.
                deviceCode = nil
                error = message
            }, onCancel: {
                model.repo.cancelDeviceLogin()
                deviceCode = nil
            })
        } else if let c = challenge {
            TwoStepView(token: c.token, providers: c.providers, email: email, onCancel: {
                // Back: the other device's approval (its key in memory) is dropped too.
                if c.fromDevice { model.repo.cancelDeviceLogin() }
                challenge = nil
            }, onDeviceCode: {
                challenge = nil
                deviceCode = email
            })
        } else if withDevice {
            DeviceLoginView(initialEmail: email, onTwoFactor: { token, providers, e in
                email = e
                withDevice = false
                challenge = (token, providers, true)
            }, onCode: { e in
                email = e
                withDevice = false
                deviceCode = e
            }, onBack: { withDevice = false })
        } else {
            AuthFrame(title: "Sign in to PassAuth") {
                PendingCodeNote()
                AuthField(label: "Email", text: $email, keyboard: .emailAddress, content: .username, focus: $focus, field: .email, next: .password)
                AuthField(label: "Master password", text: $password, secure: true, content: .password, submit: submit,
                          focus: $focus, field: .password, next: needKey ? .secretKey : nil)
                if needKey {
                    AuthField(label: "Secret Key", text: $secretKey, mono: true, prompt: "PA1-XXXXXX-…", submit: submit, focus: $focus, field: .secretKey)
                }
                ErrorText(text: error)
                if let unconfirmed { ResendLinkButton(email: unconfirmed) }
                PrimaryButton(title: busy ? "Signing in…" : "Sign in", busy: busy, enabled: !email.trimmingCharacters(in: .whitespaces).isEmpty && !password.isEmpty, action: submit)
                // Always shown; off with a note when the server doesn't offer it.
                VStack(spacing: 6) {
                    Button {
                        error = nil
                        unconfirmed = nil
                        withDevice = true
                    } label: {
                        Label(DeviceLogin.link, systemImage: "iphone.and.arrow.forward").fontWeight(.medium).frame(maxWidth: .infinity, minHeight: 30)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .disabled(busy || deviceLoginOffered == false)
                    .accessibilityIdentifier("signInWithDevice")
                    if deviceLoginOffered == false { ServerFeatureNote(text: ServerFeatureText.deviceLogin) }
                }
                LinkRow(text: hostOf(state.server), action: "Change server") {
                    if model.repo.offlineCount() > 0 { confirmChangeServer = true } else { changingServer = true }
                }
                LinkRow(text: "New to PassAuth?", action: "Create account") { creating = true }
                OtherAccounts()
            }
            .onAppear { if email.isEmpty { email = state.email } }
            // Asked again when the app is back on screen (the network may be back too).
            .task(id: state.server + "|\(scenePhase == .active)") {
                guard scenePhase == .active else { return }
                deviceLoginOffered = await model.repo.deviceLoginOffered() ?? deviceLoginOffered
            }
            .confirmationDialog("Change server?", isPresented: $confirmChangeServer, titleVisibility: .visible) {
                Button("Change server", role: .destructive) { changingServer = true }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(OfflineText.lost(model.repo.offlineCount()) ?? "")
            }
        }
    }

    private func submit() {
        guard !busy, !email.trimmingCharacters(in: .whitespaces).isEmpty, !password.isEmpty else { return }
        signIn(email, password, secretKey.isEmpty ? nil : secretKey)
    }

    private func signIn(_ e: String, _ p: String, _ sk: String?) {
        busy = true
        error = nil
        unconfirmed = nil
        Task {
            do {
                if case .twoFactor(let token, let providers) = try await model.repo.login(email: e, password: p, secretKey: sk) {
                    challenge = (token, providers, false)
                }
            } catch {
                if needsTypedSecretKey(error) {
                    needKey = true
                    focus = .secretKey
                }
                if isEmailUnconfirmed(error) { unconfirmed = e }
                self.error = errorMessage(error)
            }
            busy = false
        }
    }
}

/// "Send a new link" for an email address that isn't confirmed yet. Off while it is asked for and
/// for a minute after (the server allows a few an hour).
struct ResendLinkButton: View {
    @Environment(AppModel.self) private var model
    let email: String
    @State private var busy = false
    @State private var sent = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            QuietActions {
                QuietButton(title: busy ? "Sending…" : "Send a new link", symbol: "envelope", action: send)
                    .disabled(busy || sent)
                    .accessibilityIdentifier("resendLink")
            }
            if sent { Notice(text: "If \(email) needs confirming, a new link is on its way. Check your inbox, then sign in.", kind: .ok) }
            ErrorText(text: error)
        }
        .onChange(of: email) { _, _ in
            sent = false
            error = nil
        }
        .task(id: sent) {
            guard sent else { return }
            try? await Task.sleep(for: .seconds(60))
            if !Task.isCancelled { sent = false }
        }
    }

    private func send() {
        guard !busy, !sent else { return }
        busy = true
        error = nil
        Task {
            do {
                try await model.repo.resendConfirmation(email: email)
                sent = true
                UIAccessibility.post(notification: .announcement, argument: "A new link is on its way.")
            } catch { self.error = errorMessage(error) }
            busy = false
        }
    }
}

// MARK: Sign in with another device

/// Sign in with another device's approval: the email, then the five words the other device asks
/// for and a countdown while it decides (`VaultRepository.beginDeviceLogin` / `awaitDeviceLogin`).
/// The request key lives in the repository for as long as the wait does.
struct DeviceLoginView: View {
    @Environment(AppModel.self) private var model
    let initialEmail: String
    /// Approved, but two-step login first: token, providers, email.
    let onTwoFactor: (String, [String], String) -> Void
    /// Approved: the code the other device shows comes next (email).
    let onCode: (String) -> Void
    let onBack: () -> Void
    @State private var email = ""
    @State private var request: DeviceLoginRequest?
    @State private var busy = false
    @State private var error: String?
    /// Approved, but the server wants this address confirmed first: offer a new link.
    @State private var unconfirmed: String?

    var body: some View {
        if let r = request {
            AuthFrame(title: DeviceLogin.waitTitle) {
                Text(DeviceLogin.waitText(email: r.email))
                    .font(.subheadline).foregroundStyle(Color.paInk)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Text(r.phrase)
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(Color.paInk)
                    .multilineTextAlignment(.center)
                    .padding(PA.Space.l)
                    .frame(maxWidth: .infinity)
                    .background(Color.paSurface2, in: RoundedRectangle(cornerRadius: PA.Radius.control, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: PA.Radius.control, style: .continuous).stroke(Color.paStroke))
                    .accessibilityIdentifier("deviceLogin.phrase")
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    Text(DeviceLogin.expiresIn(expiresAt: r.expiresAt, now: context.date.timeIntervalSince1970))
                        .font(.subheadline.monospacedDigit()).foregroundStyle(Color.paMuted)
                }
                HStack(spacing: 8) {
                    ProgressView()
                    Text(DeviceLogin.waiting)
                }
                .font(.subheadline).foregroundStyle(Color.paMuted)
                .accessibilityElement(children: .combine)
                QuietActions { QuietButton(title: "Cancel", action: cancel) }
            }
            .task(id: r.id) { await waitForAnswer(r) }
        } else {
            AuthFrame(title: DeviceLogin.title, subtitle: DeviceLogin.intro) {
                AuthField(label: "Email", text: $email, keyboard: .emailAddress, content: .username, submit: send)
                ErrorText(text: error)
                if let unconfirmed { ResendLinkButton(email: unconfirmed) }
                PrimaryButton(title: busy ? "Sending…" : DeviceLogin.send, busy: busy, enabled: !email.trimmingCharacters(in: .whitespaces).isEmpty, action: send)
                QuietActions { QuietButton(title: "Back", action: onBack).disabled(busy) }
            }
            .onAppear { if email.isEmpty { email = initialEmail } }
        }
    }

    private func send() {
        guard !busy, !email.trimmingCharacters(in: .whitespaces).isEmpty else { return }
        busy = true
        error = nil
        unconfirmed = nil
        Task {
            do {
                request = try await model.repo.beginDeviceLogin(email: email)
            } catch {
                self.error = errorMessage(error)
            }
            busy = false
        }
    }

    /// Runs while the waiting screen is up; leaving it (Cancel, another screen) cancels the wait.
    private func waitForAnswer(_ r: DeviceLoginRequest) async {
        do {
            switch try await model.repo.awaitDeviceLogin() {
            case .enterCode: onCode(r.email)
            case .twoFactor(let token, let providers): onTwoFactor(token, providers, r.email)
            }
        } catch {
            guard !Task.isCancelled, !(error is CancellationError) else { return }
            if isEmailUnconfirmed(error) { unconfirmed = r.email }
            self.error = errorMessage(error)
            request = nil
        }
    }

    private func cancel() {
        model.repo.cancelDeviceLogin()
        request = nil
    }
}

private func providerLabel(_ p: String) -> String {
    switch p {
    case "totp": "Authenticator app"
    case "email": "Email code"
    case "recovery": "Recovery code"
    case SecurityKeyHandoff.provider: SecurityKeyHandoff.methodName
    default: p
    }
}

/// Shown when the account's only two-step method besides recovery codes is a security key
/// (WebAuthn) and the server has no key page for apps (`SecurityKeyHandoff.feature`).
let securityKeyUnsupportedMessage = "This account uses a security key for two-step login, but this server has no page this app can open for it. Use a recovery code, or sign in with the web vault."

/// The code that the device which approved this sign-in shows (sign in with another device), the
/// last step before the vault opens: three wrong codes end the sign-in (`DeviceLoginStopped`).
struct DeviceCodeView: View {
    @Environment(AppModel.self) private var model
    let email: String
    /// The sign-in was stopped (its message goes to the start screen).
    let onStopped: (String) -> Void
    let onCancel: () -> Void
    @State private var code = ""
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        AuthFrame(title: DeviceLogin.codeTitle, subtitle: email) {
            Text(DeviceLogin.codePrompt)
                .font(.subheadline).foregroundStyle(Color.paInk)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
            AuthField(label: DeviceLogin.codeLabel, text: $code, mono: true, keyboard: .numberPad, submit: confirm)
            ErrorText(text: error)
            PrimaryButton(title: busy ? "Checking…" : DeviceLogin.codeConfirm, busy: busy,
                          enabled: AccountSecurityLogic.isTotpCode(code), action: confirm)
                .accessibilityIdentifier("deviceLogin.confirm")
            QuietActions { QuietButton(title: "Cancel", action: onCancel).disabled(busy) }
        }
    }

    private func confirm() {
        guard !busy, AccountSecurityLogic.isTotpCode(code) else { return }
        busy = true
        error = nil
        let typed = code
        Task {
            do {
                try await model.repo.confirmDeviceLogin(code: typed)
                // Signed in: the root view moves on.
            } catch let e as DeviceLoginStopped {
                onStopped(e.message)
            } catch {
                code = ""
                self.error = errorMessage(error)
            }
            busy = false
        }
    }
}

struct TwoStepView: View {
    @Environment(AppModel.self) private var model
    let token: String
    let providers: [String]
    let email: String
    let onCancel: () -> Void
    /// Another device approved this sign-in: its code comes next.
    var onDeviceCode: () -> Void = {}
    @State private var provider = ""
    @State private var code = ""
    @State private var remember = true
    @State private var busy = false
    @State private var error: String?
    @State private var note: String?
    /// The server has the key page for apps (`/api/config` `features`), so a security key works here.
    @State private var keyPage: Bool?
    /// The browser hand-off of a security key sign-in while it runs (Cancel stops it).
    @State private var keyTask: Task<Void, Never>?
    @Environment(\.webAuthenticationSession) private var webAuth

    private var choices: [String] {
        // The security key is always listed when the account has one; without the server's key
        // page its step says so instead of the option disappearing.
        let usable = ["totp", "email", "recovery", SecurityKeyHandoff.provider]
        let known = providers.filter { usable.contains($0) }
        return known.isEmpty ? ["totp"] : known
    }

    var body: some View {
        AuthFrame(title: "Two-step login") {
            if choices.count > 1 {
                Group {
                    // The security key's long name doesn't fit a segmented control.
                    if choices.contains(SecurityKeyHandoff.provider) {
                        Picker("Verify with", selection: $provider) { methodOptions }
                            .pickerStyle(.menu)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    } else {
                        Picker("Verify with", selection: $provider) { methodOptions }
                            .pickerStyle(.segmented)
                    }
                }
                .disabled(keyTask != nil)
                .accessibilityIdentifier("twoStep.method")
                .onChange(of: provider) { code = ""; error = nil }
            }
            if provider == SecurityKeyHandoff.provider {
                securityKeyStep
            } else {
                codeStep
            }
        }
        .onAppear { if provider.isEmpty { provider = choices[0] } }
        .task {
            keyPage = await model.repo.publicConfig()?.features.contains(SecurityKeyHandoff.feature)
            if !choices.contains(provider) { provider = choices[0] }
        }
        .onDisappear { keyTask?.cancel() }
    }

    private var methodOptions: some View {
        ForEach(choices, id: \.self) { Text(providerLabel($0)).tag($0) }
    }

    private var rememberToggle: some View {
        Toggle(isOn: $remember) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Remember this device")
                Text("Skip two-step login on this device for a while.").font(.footnote).foregroundStyle(Color.paMuted)
            }
        }
    }

    /// Security key or passkey: the server's key page opens in the browser.
    @ViewBuilder private var securityKeyStep: some View {
        Text(SecurityKeyHandoff.explanation)
            .font(.subheadline).foregroundStyle(Color.paInk)
            .frame(maxWidth: .infinity, alignment: .leading)
            .fixedSize(horizontal: false, vertical: true)
        rememberToggle.disabled(keyTask != nil)
        ErrorText(text: error)
        if keyPage == false {
            Notice(text: securityKeyUnsupportedMessage)
            QuietActions { QuietButton(title: "Back", action: onCancel) }
        } else if keyTask != nil {
            Notice(text: SecurityKeyHandoff.waiting)
            Text(SecurityKeyHandoff.warning)
                .font(.footnote).foregroundStyle(Color.paMuted)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("twoStep.keyWarning")
            QuietActions { QuietButton(title: "Cancel") { keyTask?.cancel() } }
        } else {
            PrimaryButton(title: SecurityKeyHandoff.button, busy: busy, action: useSecurityKey)
                .accessibilityIdentifier("twoStep.useSecurityKey")
            QuietActions { QuietButton(title: "Back", action: onCancel) }
        }
    }

    private func useSecurityKey() {
        guard !busy, keyTask == nil else { return }
        error = nil
        let keep = remember
        keyTask = Task {
            defer { keyTask = nil; busy = false }
            do {
                let plan = try await model.repo.startSecurityKey(token: token)
                try Task.checkCancellation()
                let callback = try await openKeyPage(plan.url)
                try Task.checkCancellation()
                switch SecurityKeyHandoff.answer(callback, for: plan) {
                case .cancelled?:
                    return
                case .credential(let credential)?:
                    busy = true
                    if try await model.repo.finishSecurityKey(token: token, credential: credential, remember: keep) == .enterDeviceCode {
                        onDeviceCode()
                    }
                case nil:
                    error = "The answer from the browser doesn't belong to this sign-in. Try again."
                }
            } catch is CancellationError {
                // Cancelled here: back to the choice.
            } catch let e as ASWebAuthenticationSessionError where e.code == .canceledLogin {
                // Closed in the browser: back to the choice.
            } catch {
                self.error = errorMessage(error)
            }
        }
    }

    /// The key page in an ephemeral browser session; its answer comes back as `passauth://two-step-key#…`.
    private func openKeyPage(_ url: URL) async throws -> URL {
        if #available(iOS 17.4, *) {
            return try await webAuth.authenticate(using: url, callback: .customScheme(SecurityKeyHandoff.callbackScheme),
                                                  preferredBrowserSession: .ephemeral, additionalHeaderFields: [:])
        }
        return try await webAuth.authenticate(using: url, callbackURLScheme: SecurityKeyHandoff.callbackScheme, preferredBrowserSession: .ephemeral)
    }

    /// Authenticator app, email or recovery code.
    @ViewBuilder private var codeStep: some View {
            AuthField(label: provider == "recovery" ? "Recovery code" : "6-digit code", text: $code, mono: true,
                      keyboard: provider == "recovery" ? .asciiCapable : .numberPad, content: .oneTimeCode, submit: verify)
            if provider == "email" {
                Button {
                    Task {
                        do {
                            try await model.repo.sendTwoFactorEmail(token: token)
                            note = "Code sent to \(email)."
                        } catch { self.error = errorMessage(error) }
                    }
                } label: {
                    Label("Email me a code", systemImage: "envelope").frame(minHeight: 44)
                }
                .buttonStyle(.borderless).font(.subheadline.weight(.medium))
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            rememberToggle
            if let note { Notice(text: note, kind: .ok) }
            ErrorText(text: error)
            PrimaryButton(title: busy ? "Verifying…" : "Verify and sign in", busy: busy, enabled: !code.trimmingCharacters(in: .whitespaces).isEmpty, action: verify)
            QuietActions { QuietButton(title: "Back", action: onCancel) }
    }

    private func verify() {
        guard !busy, !code.trimmingCharacters(in: .whitespaces).isEmpty else { return }
        busy = true
        error = nil
        Task {
            do {
                if try await model.repo.verifyTwoFactor(token: token, provider: provider, code: code, remember: remember) == .enterDeviceCode {
                    busy = false
                    onDeviceCode()
                }
            } catch {
                self.error = errorMessage(error)
                busy = false
            }
        }
    }
}

// MARK: Register

/// A text file for the Emergency Kit (saved with the system's file picker).
struct TextFile: FileDocument {
    static let readableContentTypes: [UTType] = [.plainText]
    var text: String
    init(text: String) { self.text = text }
    init(configuration: ReadConfiguration) throws { text = "" }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: Data(text.utf8)) }
}

/// Create an account (the web vault's Register). `onSignIn(email, password?, secretKey?)`.
struct RegisterView: View {
    @Environment(AppModel.self) private var model
    let onSignIn: (String, String?, String?) -> Void
    let onBack: () -> Void
    @State private var email = ""
    @State private var name = ""
    @State private var password = ""
    @State private var confirm = ""
    @State private var hinted = false
    @State private var withSecretKey = false
    @State private var busy = false
    @State private var error: String?
    @State private var done: Registered?
    @State private var saved = false
    @State private var closed = false
    @State private var exporting = false
    /// The server's account policies (master password length, Secret Key), from `/api/config`.
    @State private var policies = Policies()
    @FocusState private var focus: AuthFocus?

    var body: some View {
        if let d = done {
            AuthFrame(title: "Your vault is ready") {
                if let sk = d.secretKey {
                    Text("This is your Secret Key. You need it, together with your master password, to sign in on a new device. Save it now: PassAuth can't recover it, and shows it again only on a device where you are signed in.")
                        .font(.subheadline).foregroundStyle(Color.paInk)
                    Text(sk)
                        .font(.body.monospaced())
                        .multilineTextAlignment(.center)
                        .padding(14)
                        .frame(maxWidth: .infinity)
                        .background(Color.paSurface2, in: RoundedRectangle(cornerRadius: PA.Radius.control, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: PA.Radius.control, style: .continuous).stroke(Color.paStroke))
                        .accessibilityIdentifier("secretKey")
                    QuietActions {
                        QuietButton(title: "Save Emergency Kit", symbol: "square.and.arrow.down") { exporting = true }
                        QuietButton(title: "Copy Secret Key", symbol: "doc.on.doc") { model.copy(sk, "Secret Key") }
                    }
                    Toggle("I saved my Secret Key somewhere safe", isOn: $saved).accessibilityIdentifier("savedToggle")
                }
                if d.emailVerificationRequired {
                    Notice(text: "We sent a verification link to \(email). Open it, then sign in.", kind: .ok)
                    ResendLinkButton(email: email)
                }
                PrimaryButton(title: d.emailVerificationRequired ? "Go to sign in" : "Open my vault", enabled: d.secretKey == nil || saved) {
                    model.showsSecret = false
                    if let sk = d.secretKey { model.repo.secretKeySaved(sk) }
                    onSignIn(email, d.emailVerificationRequired ? nil : password, d.secretKey)
                }
            }
            .onAppear { model.showsSecret = d.secretKey != nil }
            .onDisappear { model.showsSecret = false }
            .fileExporter(isPresented: $exporting, document: TextFile(text: EmergencyKit.text(server: model.state.server, email: email, secretKey: d.secretKey ?? "")),
                          contentType: .plainText, defaultFilename: "PassAuth-Emergency-Kit.txt") { result in
                if case .success = result { model.notify("Emergency Kit saved.") }
            }
        } else {
            AuthFrame(title: "Create your PassAuth account", subtitle: "Everything is encrypted on this device before it reaches the server.") {
                if closed {
                    Notice(text: "Sign-ups are closed on this server. Ask the administrator for an invitation, then create your account with the invited email address.")
                }
                AuthField(label: "Email", text: $email, keyboard: .emailAddress, content: .username, focus: $focus, field: .email, next: .name)
                AuthField(label: "Your name", text: $name, content: .name, focus: $focus, field: .name, next: .password)
                AuthField(label: "Master password", text: Binding(get: { password }, set: { password = $0; hinted = false }), secure: true,
                          focus: $focus, field: .password, next: .confirm)
                StrengthMeter(password: password, reserveSpace: true, scale: .masterPassword)
                AuthField(label: "Confirm master password", text: $confirm, secure: true, submit: submit, focus: $focus, field: .confirm)
                Notice(text: "Your master password can't be reset. If you forget it, the data in your vault can't be recovered by anyone, including the server administrator.")
                Toggle(isOn: Binding(get: { withSecretKey || policies.requireSecretKey }, set: { withSecretKey = $0 })) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Add a Secret Key")
                        Text("A second, random key that never leaves your devices. Even if the server is breached, your vault can't be cracked by guessing your password. You'll enter it once on each new device."
                             + (policies.requireSecretKey ? " " + PolicyRules.secretKeyRequiredNote : ""))
                            .font(.footnote).foregroundStyle(Color.paMuted)
                    }
                }
                .disabled(policies.requireSecretKey)
                .accessibilityIdentifier("secretKeyToggle")
                ErrorText(text: error)
                PrimaryButton(title: busy ? "Creating account…" : "Create account", busy: busy, enabled: !email.trimmingCharacters(in: .whitespaces).isEmpty && !password.isEmpty, action: submit)
                LinkRow(text: "Already have an account?", action: "Sign in", run: onBack)
            }
            .task {
                let config = await model.repo.publicConfig()
                closed = config?.signupsAllowed == false
                policies = config?.policies ?? Policies()
            }
        }
    }

    private func submit() {
        guard !busy, !email.trimmingCharacters(in: .whitespaces).isEmpty, !password.isEmpty else { return }
        error = nil
        let minLength = PolicyRules.minPasswordLength(policies)
        if password.count < minLength { error = "Use at least \(minLength) characters for your master password."; return }
        if password != confirm { error = "The two passwords don't match."; return }
        if estimateBits(password: password) < AccountSecurityLogic.weakBits && !hinted {
            hinted = true
            error = "This password is easy to guess. Choose a longer one, or select Create account again to use it anyway."
            return
        }
        busy = true
        Task {
            do {
                done = try await model.repo.register(email: email, name: name, password: password, withSecretKey: withSecretKey || policies.requireSecretKey)
            } catch { self.error = errorMessage(error) }
            busy = false
        }
    }
}

// MARK: Unlock

struct UnlockView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var confirmLogout = false
    @State private var password = ""
    @State private var secretKey = ""
    @State private var busy = false
    @State private var error: String?
    @State private var triedBiometric = false
    @FocusState private var focus: AuthFocus?

    var body: some View {
        let state = model.state
        let needKey = state.secretKeyRequired && !state.secretKeyStored
        let bio = BiometryKind.current
        let canBio = state.biometricEnabled && bio.available
        AuthFrame(title: "Unlock PassAuth", subtitle: state.email) {
            PendingCodeNote()
            AuthField(label: "Master password", text: $password, secure: true, content: .password, submit: submit,
                      focus: $focus, field: .password, next: needKey ? .secretKey : nil)
            if needKey { AuthField(label: "Secret Key", text: $secretKey, mono: true, submit: submit, focus: $focus, field: .secretKey) }
            ErrorText(text: error)
            PrimaryButton(title: busy ? "Unlocking…" : "Unlock", busy: busy, enabled: !password.isEmpty, action: submit)
            QuietActions {
                if canBio {
                    QuietButton(title: "Use \(bio.name)", symbol: bio.symbol, action: biometric).disabled(busy)
                }
                QuietButton(title: "Sign out") { confirmLogout = true }
            }
            // Biometric unlock is on, but iOS doesn't let PassAuth use it: say so, with the way back.
            if state.biometricEnabled, let off = BiometryKind.denied {
                VStack(spacing: 6) {
                    ServerFeatureNote(text: BiometryKind.deniedNote(off))
                    QuietActions { QuietButton(title: "Open Settings") { Task { await PermissionCenter.openAppSettings() } } }
                }
            }
            OtherAccounts()
        }
        .sheet(isPresented: $confirmLogout) { SignOutQuestion() }
        // Offer Face ID / Touch ID right away, once, and only while the app is on screen (with
        // "Immediately" the vault locks as the app goes to the background, where the Keychain
        // refuses the biometric read).
        .task(id: scenePhase == .active) {
            guard scenePhase == .active, !triedBiometric else { return }
            guard canBio else {
                // The password is the only way in: ready to type. With biometrics it waits for
                // their prompt, which the keyboard would otherwise sit under.
                focus = .password
                return
            }
            triedBiometric = true
            try? await Task.sleep(for: .milliseconds(350))
            guard scenePhase == .active else { triedBiometric = false; return }
            biometric(auto: true)
        }
    }

    private func submit() {
        guard !busy, !password.isEmpty else { return }
        busy = true
        error = nil
        Task {
            do {
                try await model.repo.unlock(password: password, secretKey: secretKey.isEmpty ? nil : secretKey)
            } catch {
                self.error = errorMessage(error)
                busy = false
            }
        }
    }

    private func biometric() { biometric(auto: false) }

    private func biometric(auto: Bool) {
        guard !busy else { return }
        busy = true
        error = nil
        Task {
            do {
                let done = try await model.repo.unlockWithBiometric(reason: "Unlock PassAuth")
                // Not shown (the app left the screen meanwhile): offer it again when it's back.
                if !done && auto && scenePhase != .active { triedBiometric = false } else if !done { focus = .password }
            } catch {
                self.error = errorMessage(error)
                focus = .password
            }
            busy = false
        }
    }
}

/// The sign-out confirmation, in the same words wherever it is asked.
enum LogoutCopy {
    /// `pending`: offline changes not sent yet (they are lost with the account's copy).
    static func message(email: String, others: Bool, pending: Int = 0) -> String {
        let text = others
            ? "This removes \(email) from this device, with its offline copy and biometric unlock. Your vault stays on your server."
            : "This device forgets the offline copy of your vault, and you'll need your master password to sign in again. Your vault stays on your server."
        return OfflineText.lost(pending).map { $0 + " " + text } ?? text
    }

    /// `device`: `DeviceWord.current`.
    static func forgetKey(_ device: String) -> String { "Also forget the Secret Key on this \(device)" }
    static let forgetKeyHelp = "You'll need your Emergency Kit to sign in here again."
    /// A new Secret Key was made and never confirmed as saved.
    static func unsavedKey(_ device: String) -> String {
        "You haven't confirmed that you saved your new Secret Key, so it stays on this \(device)."
    }
}

/// A verification code opened from a link or the Camera waits for the vault: said on every screen
/// before it, with a way to drop it.
struct PendingCodeNote: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let p = model.pendingOtp {
            VStack(alignment: .leading, spacing: PA.Space.xs) {
                Notice(text: Self.text(label: p.key.label, locked: model.state.status == .locked && !model.state.twoStepRequired))
                    .accessibilityIdentifier("pendingCode")
                Button("Discard the code") { model.pendingOtp = nil }
                    .font(.subheadline.weight(.medium))
                    .buttonStyle(.borderless)
                    .frame(minHeight: 44)
                    .accessibilityIdentifier("pendingCode.discard")
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    static func text(label: String, locked: Bool) -> String {
        "\(label.isEmpty ? "A verification code" : "The verification code for \(label)") is waiting. \(locked ? "Unlock" : "Sign in to") PassAuth to save it."
    }
}

// MARK: Other accounts

func statusLabel(_ s: Status) -> String {
    switch s {
    case .unlocked: "Unlocked"
    case .locked: "Locked"
    case .loggedOut: "Signed out"
    case .setup: ""
    }
}

/// On the setup, sign-in and unlock screens: switch to another account, or cancel adding one.
struct OtherAccounts: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let state = model.state
        let others = state.accounts.filter { $0.id != state.activeId }
        if !others.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                Text(state.adding ? "Or go back to" : "Switch account").font(.footnote.weight(.medium)).foregroundStyle(Color.paMuted)
                ForEach(others) { a in
                    Button {
                        model.run {
                            if state.adding { await model.repo.cancelAddAccount(to: a.id) } else { try await model.repo.switchAccount(a.id) }
                        }
                    } label: {
                        AccountRow(account: a)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.top, 12)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

struct AccountRow: View {
    let account: AccountSummary
    var body: some View {
        HStack(spacing: 12) {
            AccountAvatar(id: account.id, name: account.name, email: account.email, size: 34)
            VStack(alignment: .leading, spacing: 1) {
                Text(account.name.isEmpty ? account.email : account.name).foregroundStyle(Color.paInk).lineLimit(1)
                Text(hostOf(account.server)).font(.footnote).foregroundStyle(Color.paMuted).lineLimit(1)
            }
            Spacer()
            Text(statusLabel(account.status)).font(.caption).foregroundStyle(Color.paMuted)
        }
        .padding(.vertical, 6)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}
