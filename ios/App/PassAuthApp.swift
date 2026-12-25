import PassAuthKit
import SwiftUI

@main
struct PassAuthApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .tint(Color.paAccent)
        }
    }
}

/// Registers the Background App Refresh handler and the notification delegate before the app
/// finishes launching (a tap that launched the app is delivered right after), and passes the
/// APNs device token on.
final class AppDelegate: NSObject, UIApplicationDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        BackgroundRefresh.register()
        PushCenter.shared.start()
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        PushCenter.shared.received(token: deviceToken)
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        // No token (no network, simulator without push, entitlement missing): nothing registers.
    }
}

/// Picks the screen for the active account's status, plus app-wide overlays.
struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var window: UIWindow?

    var body: some View {
        let state = model.state
        ZStack {
            Color.paBackground.ignoresSafeArea()
            if !state.loaded {
                ProgressView()
            } else {
                Group {
                    switch state.status {
                    // The server requires two-step login and the account has none yet: only
                    // setting a method up (or signing out) until then.
                    case .locked where state.twoStepRequired, .unlocked where state.twoStepRequired:
                        TwoStepRequiredView()
                    case .setup: SetupView()
                    case .loggedOut: LoginView()
                    case .locked: UnlockView()
                    case .unlocked: MainView()
                    }
                }
                // Switching accounts starts each screen fresh.
                .id(state.activeId + "|\(state.status)|\(state.twoStepRequired)")
            }
        }
        .background(WindowReader { w in
            guard window !== w else { return }
            window = w
            let r = ActivityRecognizer(target: nil, action: nil)
            let lock = model.lockManager
            r.onTouch = { lock?.touch() }
            w.addGestureRecognizer(r)
            // Notices and the privacy cover, above sheets too.
            if let scene = w.windowScene { model.overlay.attach(to: scene, model: model) }
            applyTheme(state.settings.theme)
        })
        .onOpenURL { model.open($0) }
        // A new Secret Key whose change got no answer, or that was never confirmed as saved.
        .onChange(of: model.repo.recoveredSecretKey, initial: true) { _, r in
            guard let r else { return }
            if case .secretKey(r.key, _, _)? = model.unsavedSecret?.kind { return }
            model.unsavedSecret = UnsavedSecret(accountId: r.accountId, kind: .secretKey(r.key, email: r.email, server: r.server))
        }
        .onChange(of: model.repo.pendingNotice) { _, text in
            guard let text else { return }
            model.notify(text)
            model.repo.pendingNotice = nil
        }
        // Typing happens in the keyboard's window, which the activity recognizer doesn't see:
        // every edit counts as activity for the vault timeout.
        .onReceive(NotificationCenter.default.publisher(for: UITextField.textDidChangeNotification)) { _ in model.lockManager.touch() }
        .onReceive(NotificationCenter.default.publisher(for: UITextView.textDidChangeNotification)) { _ in model.lockManager.touch() }
        .task {
            ExportFile.removeTemporaryCopies()
            await model.repo.start()
            await GeneratorOptions.migrate(model.repo)
        }
        .onChange(of: scenePhase) { _, phase in
            // App switcher snapshot and other apps on top: hide the vault. The cover stays until the
            // app is back, also when the vault locks meanwhile (an open sheet is still closing then).
            if phase == .active { model.covered = false } else if state.status == .unlocked || model.showsSecret { model.covered = true }
            model.lockManager.scenePhaseChanged(phase)
            if phase == .active {
                // The AutoFill extension may have rotated tokens or saved a passkey meanwhile.
                model.repo.store.reload()
                Task { await model.repo.refreshIfStale() }
                // PassAuth may have been turned on for AutoFill in the Settings app meanwhile.
                Task { await model.repo.refreshIdentitiesIfTurnedOn() }
                // Notifications may have been turned on or off in the Settings app meanwhile.
                Task { await model.push.refreshPermission() }
            }
            if phase == .background { model.backgroundRefresh.schedule() }
        }
        .onChange(of: state.settings.backgroundSyncMinutes) { _, _ in model.backgroundRefresh.schedule() }
        // Live sync: only while on screen with the active account unlocked.
        .onChange(of: "\(scenePhase == .active)|\(state.activeId)|\(state.status)|\(state.twoStepRequired)", initial: true) { _, _ in
            model.liveSync.update(foreground: scenePhase == .active)
            // Sign-in requests from new devices: asked again on unlock and when back on screen;
            // locked, signed out or another account: none.
            if state.status == .unlocked && !state.twoStepRequired {
                if scenePhase == .active { Task { await model.askForSignInRequests() } }
            } else {
                model.authRequests.clear()
            }
        }
        // A sign-in (or another account signed in): register this device for sign-in request notifications.
        .onChange(of: state.accounts.filter { $0.status == .locked || $0.status == .unlocked }.map(\.id).joined(separator: ","), initial: true) { _, _ in
            Task { await model.push.sync() }
        }
        // A sign-in request notification was tapped (or arrived on screen): ask for the open
        // requests now; locked, the unlock screen is shown and unlocking asks.
        .onChange(of: model.push.signInRequests) { _, _ in
            if state.status == .unlocked && !state.twoStepRequired { Task { await model.askForSignInRequests() } }
        }
        // Tapped (also the tap that launched the app): other accounts may be meant.
        .onChange(of: model.push.signInTaps, initial: true) { _, taps in
            if taps > 0 { model.signInRequestTapped() }
        }
        .onChange(of: state.settings.theme) { _, t in applyTheme(t) }
        .onChange(of: state.settings.vaultTimeout) { _, _ in model.lockManager.settingsChanged() }
    }

    private func applyTheme(_ t: ThemeMode) {
        let style: UIUserInterfaceStyle = t == .light ? .light : t == .dark ? .dark : .unspecified
        for scene in UIApplication.shared.connectedScenes {
            (scene as? UIWindowScene)?.windows.forEach { $0.overrideUserInterfaceStyle = style }
        }
    }
}

struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Color.paBackground.ignoresSafeArea()
            VStack(spacing: 14) {
                LogoMark(height: 72)
                Wordmark(size: 24)
            }
        }
        .accessibilityHidden(true)
    }
}

/// Short notices at the bottom (copy confirmations, errors of quick actions).
struct NoticeView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        if let text = model.notice {
            Text(text)
                .font(.subheadline)
                .foregroundStyle(.white)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .background(Color(white: 0.12).opacity(0.94), in: RoundedRectangle(cornerRadius: 20, style: .continuous))
                .padding(.horizontal, 24)
                .padding(.bottom, 64)
                .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
                .accessibilityIdentifier("notice")
                .allowsHitTesting(false)
        }
    }
}

/// The unlocked app: Vault, Generator, Settings.
struct MainView: View {
    enum Tab: Hashable { case vault, generator, settings }
    @Environment(AppModel.self) private var model
    @State private var tab: Tab = .vault
    /// An edit that was open when the vault locked, going on after the unlock.
    @State private var draft: RestoredDraft?
    @State private var draftChecked = false

    private struct RestoredDraft: Identifiable {
        let id: UUID
        let draft: EditDraft
    }

    var body: some View {
        TabView(selection: $tab) {
            VaultTab()
                .tabItem { Label("Vault", systemImage: "lock.shield") }
                .tag(Tab.vault)
            GeneratorTab()
                .tabItem { Label("Generator", systemImage: "dice") }
                .tag(Tab.generator)
            SettingsTab()
                .tabItem { Label("Settings", systemImage: "gearshape") }
                .tag(Tab.settings)
        }
        .sheet(item: Binding(get: { draftChecked ? model.pendingOtp : nil }, set: { model.pendingOtp = $0 })) { p in
            AddCodeSheet(key: p.key)
        }
        // A new device asks to sign in to this account: one request at a time, frozen while it
        // is shown (`ApprovalQueue`). Only the sheet's own buttons close it (it can't be swiped
        // away), so a dismissal can never be taken for the next request's.
        .sheet(item: Binding(get: { model.authRequests.shown }, set: { _ in })) { shown in
            AuthRequestSheet(initial: shown)
        }
        .sheet(item: $draft) { d in EditView(draft: d.draft, editor: d.id, entry: d.draft.entry(in: model.repo.vault)) }
        .task(id: model.repo.vault != nil) { restoreDraft() }
        .unsavedSecretSheet()
        .signInElsewhereAlert()
        // Hardware keyboards: Command-L locks from every tab.
        .background {
            ShortcutButton(title: "Lock PassAuth", key: "l") { model.run { await model.repo.lockActive() } }
        }
    }

    private func restoreDraft() {
        guard model.repo.vault != nil else { return }
        draftChecked = true
        switch model.drafts.take(model.state.activeId, open: { try model.repo.openAfterLock($0) }) {
        case .none: break
        case .gone: model.notify(DraftKeeper.gone)
        case .back(let d, let editor):
            // The editor "Add verification code" opened: the draft holds that key.
            if d.fromLink { model.pendingOtp = nil }
            tab = .vault
            draft = RestoredDraft(id: editor, draft: d)
            model.notify(DraftKeeper.back)
        }
    }
}

/// A keyboard shortcut for something the page also offers by touch: listed when Command is held,
/// not seen and not spoken.
struct ShortcutButton: View {
    let title: String
    let key: KeyEquivalent
    var modifiers: EventModifiers = .command
    let action: () -> Void

    var body: some View {
        Button(title, action: action)
            .keyboardShortcut(key, modifiers: modifiers)
            .frame(width: 0, height: 0)
            .opacity(0)
            .accessibilityHidden(true)
    }
}
