import Observation
import PassAuthCore
import PassAuthKit
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// App-wide services for the UI: the repository, vault timeout, clipboard, icons, notices.
@MainActor
@Observable
final class AppModel {
    let repo: VaultRepository
    let icons: IconLoader
    /// Sign-in requests from new devices waiting for this app's answer.
    let authRequests: AuthRequestInbox
    @ObservationIgnored private(set) var lockManager: LockManager!
    @ObservationIgnored private(set) var liveSync: LiveSync!
    @ObservationIgnored private(set) var backgroundRefresh: BackgroundRefresh!
    /// The OS's view of the network (offline changes: saves wait, sending resumes when it's back).
    @ObservationIgnored private(set) var network: NetworkWatch!
    let permissions: PermissionCenter
    /// Sign-in request notifications (permission, APNs token, registration with the servers).
    let push = PushCenter.shared
    /// Password health of the unlocked vault (Settings → Password health, notes on item pages).
    let health: HealthSession
    /// Attachment uploads in progress (item pages).
    let uploads = AttachmentUploads()
    /// Attachment downloads in progress (stopped when the vault closes).
    let downloads = AttachmentDownloads()

    /// The current notice (toast) text.
    private(set) var notice: String? { didSet { overlay.update(self) } }
    @ObservationIgnored private var noticeTask: Task<Void, Never>?

    /// A screen shows a secret outside the unlocked vault (the new Secret Key): cover it in the app switcher.
    var showsSecret = false
    /// The privacy cover is up (the app isn't on screen).
    var covered = false { didSet { overlay.update(self) } }
    /// How much of the screen's bottom the keyboard covers (`OverlayWindow`: notices go above it).
    var keyboardHeight: CGFloat = 0
    /// The window notices and the privacy cover are shown in, above sheets.
    @ObservationIgnored let overlay = OverlayWindow()

    /// A new Secret Key or recovery codes the user hasn't confirmed as saved.
    var unsavedSecret: UnsavedSecret?
    /// Two-step setups under way, by account: leaving for the authenticator or mail app may lock
    /// the vault, and the setup then goes on where it was (for ten minutes).
    @ObservationIgnored var totpSetups: [String: (setup: TotpSetup, at: Date)] = [:]
    @ObservationIgnored var emailCodesSent: [String: Date] = [:]
    static let setupKept: TimeInterval = 600

    /// The user confirmed they saved it.
    func secretSaved() {
        if case .secretKey(let key, _, _)? = unsavedSecret?.kind { repo.secretKeySaved(key) }
        unsavedSecret = nil
    }

    /// What an open item editor holds, kept sealed over a lock (`Drafts.swift`).
    @ObservationIgnored let drafts = DraftKeeper()

    /// A tapped sign-in request may be for another account of this device: offer to switch.
    var signInElsewhere: SignInElsewhere?
    /// When a sign-in request notification was tapped and not looked into yet (locked, say).
    @ObservationIgnored private var requestTapped: Date?

    /// A sign-in request notification was tapped.
    func signInRequestTapped() { requestTapped = Date() }

    /// List the active account's open sign-in requests; after a tap that finds none, ask whether
    /// one is open for another account.
    func askForSignInRequests() async {
        let id = state.activeId
        let asked = await authRequests.refresh()
        guard let at = requestTapped, state.activeId == id, state.status == .unlocked, !state.twoStepRequired else { return }
        requestTapped = nil
        // A request is open for 15 minutes.
        guard authRequests.shown == nil, Date().timeIntervalSince(at) < 900 else { return }
        var found = await SignInElsewhere.find(repo)
        found.activeAsked = asked
        guard authRequests.shown == nil, state.activeId == id, state.status == .unlocked else { return }
        if found.message == nil { notify(found.notice) } else { signInElsewhere = found }
    }

    /// Forget what the account's screens had under way (signed out, deleted).
    func forgetUnfinished(_ accountId: String) {
        if unsavedSecret?.accountId == accountId { unsavedSecret = nil }
        totpSetups[accountId] = nil
        emailCodesSent[accountId] = nil
        drafts.forget(accountId)
    }

    /// A setup key from an opened otpauth link, waiting for the vault to be unlocked: the setup,
    /// sign-in and unlock screens say so (`PendingCodeNote`).
    var pendingOtp: PendingOtp?

    /// Notices dismissed in this app run, per account: the invitations (`InvitationText.key`)
    /// and policy violations (`PolicyRules.violationsKey`) they were about. A changed set shows
    /// the notice again.
    var dismissedInvitations: [String: String] = [:]
    var dismissedViolations: [String: String] = [:]
    /// The signed sharing notice (refused shared vaults, a problem with the account's keys).
    var dismissedSharing: [String: String] = [:]

    /// otpauth:// and apple-otpauth:// links (QR codes from the Camera, Set Up Codes In, links in Safari).
    func open(_ url: URL) {
        guard let scheme = url.scheme?.lowercased(), scheme == "otpauth" || scheme == "apple-otpauth" else { return }
        let text = "otpauth" + url.absoluteString.dropFirst(scheme.count)
        switch OtpAuth.parse(text) {
        case .valid(let key):
            pendingOtp = PendingOtp(key: key)
        case .invalid(let problem):
            notify(problem)
        }
    }

    init() {
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains("-PAResetState") { SecureStore.wipeAll() }
        #endif
        let store = SecureStore()
        let api = ApiClient(store: store)
        // A token refresh holds a lock in the shared container: finish it even if the app is
        // sent to the background meanwhile (iOS ends apps suspended while holding one).
        api.beginBackgroundWork = {
            let work = BackgroundWork()
            return { work.end() }
        }
        repo = VaultRepository(store: store, api: api)
        // Invitations and the server's policies are the app's (the AutoFill extension ignores them).
        repo.isApp = true
        // Profile pictures: cached in the app's own container (the AutoFill extension shows none).
        repo.avatarCache = AvatarCache()
        icons = IconLoader(session: api.session)
        authRequests = AuthRequestInbox(source: repo)
        lockManager = LockManager(repo: repo)
        liveSync = LiveSync(repo: repo, inbox: authRequests)
        permissions = PermissionCenter(repo: repo)
        #if DEBUG
        // UI tests: the breach check answered by a stub instead of Have I Been Pwned.
        health = ProcessInfo.processInfo.arguments.contains("-PAStubBreachCheck")
            ? HealthSession(repo: repo, checker: BreachChecker(fetch: HealthSession.stubFetch))
            : HealthSession(repo: repo)
        #else
        health = HealthSession(repo: repo)
        #endif
        backgroundRefresh = BackgroundRefresh(repo: repo)
        network = NetworkWatch(repo: repo)
        BackgroundRefresh.current = backgroundRefresh
        // Attachment files left by an earlier run (a download being shared, an upload's encrypted copy).
        AttachmentTransfer.cleanUp()
        // Locked or signed out: uploads and downloads stop, a share sheet (a decrypted file, a Send
        // link) closes, and decrypted files go (after what password health clears).
        repo.onVaultClosing = { [weak repo, drafts] id in
            guard let repo else { return }
            drafts.seal(id) { try repo.sealForLock($0, account: id) }
        }
        lockManager.onSignOut = { [drafts] in drafts.forgetAll() }
        let healthClosed = repo.onVaultClosed
        repo.onVaultClosed = { [uploads, downloads] in
            healthClosed?()
            uploads.cancelAll()
            downloads.cancelAll()
            ShareSheet.dismissAll()
            FilePreview.dismiss()
            AttachmentTransfer.cleanUp()
        }
        push.attach(repo)
        repo.onSessionReplaced = { [push] id in push.registerAgain(id) }
    }

    var state: AppState { repo.state }

    /// Sign out of the active account: this device forgets it at once. Its server ends the session
    /// in the background and drops this device's notification token with it.
    func logOut(forgetSecretKey: Bool = false) async {
        let id = state.activeId
        await repo.logout(only: id, forgetSecretKey: forgetSecretKey)
        forgetUnfinished(id)
    }

    func notify(_ text: String) {
        noticeTask?.cancel()
        notice = text
        UIAccessibility.post(notification: .announcement, argument: text)
        noticeTask = Task {
            try? await Task.sleep(for: .seconds(NoticeTime.seconds(text, voiceOver: UIAccessibility.isVoiceOverRunning)))
            if !Task.isCancelled { notice = nil }
        }
    }

    /// Run an action, showing its error as a notice.
    func run(_ body: @escaping @MainActor () async throws -> Void) {
        Task {
            do { try await body() } catch is CancellationError {} catch { notify(errorMessage(error)) }
        }
    }

    /// Copy to the clipboard: this device only (no Universal Clipboard), expiring after the user's delay.
    func copy(_ text: String, _ label: String) {
        let after = state.settings.clearClipboard
        Clipboard.copy(text, clearAfter: after)
        notify("\(label) copied." + (after > 0 ? " Clipboard clears in \(secondsLabel(after))." : ""))
    }

    func copyTotp(_ secret: String) {
        guard let c = try? totpCode(secret: secret, unixSeconds: UInt64(Date().timeIntervalSince1970)) else {
            notify("This item's setup key isn't valid.")
            return
        }
        copy(c.code, "Verification code")
    }

    func open(_ url: String) {
        guard let u = URL(string: url), let scheme = u.scheme?.lowercased(), scheme == "https" || scheme == "http" else {
            notify("This address can't be opened.")
            return
        }
        UIApplication.shared.open(u)
    }

    /// The account's web vault at a path (path routes).
    func openWebVault(_ path: String = "") {
        open(state.server + path)
    }
}

/// A background task assertion, ended once (by the caller or when the time is up).
@MainActor
final class BackgroundWork {
    private var id = UIBackgroundTaskIdentifier.invalid

    init() {
        id = UIApplication.shared.beginBackgroundTask(withName: "PassAuth token refresh") { [weak self] in
            MainActor.assumeIsolated { self?.end() }
        }
    }

    func end() {
        guard id != .invalid else { return }
        UIApplication.shared.endBackgroundTask(id)
        id = .invalid
    }
}

/// Website icons from the user's PassAuth server (`/api/icons/{host}`), which learns the
/// website addresses but never the vault contents. Misses are cached too, so a missing
/// icon is only requested once per app run.
@MainActor
final class IconLoader {
    private let session: URLSession
    private var cache: [String: UIImage?] = [:]
    private var running: [String: Task<UIImage?, Never>] = [:]

    init(session: URLSession) { self.session = session }

    func load(server: String, host: String) async -> UIImage? {
        guard !server.isEmpty, !host.isEmpty else { return nil }
        let key = "\(server)|\(host)"
        if let hit = cache[key] { return hit }
        if let t = running[key] { return await t.value }
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: ".-:[]"))
        guard let enc = host.addingPercentEncoding(withAllowedCharacters: allowed), let url = URL(string: "\(server)/api/icons/\(enc)") else { return nil }
        let session = self.session
        let task = Task<UIImage?, Never> {
            guard let (data, res) = try? await session.data(from: url), (res as? HTTPURLResponse)?.statusCode == 200 else { return nil }
            return UIImage(data: data)
        }
        running[key] = task
        let image = await task.value
        running[key] = nil
        cache[key] = image
        return image
    }
}

/// "Lock after", like the extension and the Android app: lock (or sign out of) every account
/// after the chosen minutes without use, as soon as the app leaves the screen
/// ("Immediately"), only when the app process restarts, or never.
@MainActor
final class LockManager {
    private let repo: VaultRepository
    /// Continuous clock (keeps counting while the device sleeps), nanoseconds; tests set it.
    private let now: @MainActor () -> UInt64
    private var lastActivity: UInt64
    private var lastScheduled: UInt64 = 0
    private var timer: Task<Void, Never>?

    /// Every account was signed out because the time was up.
    var onSignOut: (@MainActor () -> Void)?

    init(repo: VaultRepository, now: @escaping @MainActor () -> UInt64 = { clock_gettime_nsec_np(CLOCK_MONOTONIC) }) {
        self.repo = repo
        self.now = now
        lastActivity = now()
        // An unlock with Face ID touches nothing on the screen: without this the time would still be
        // up from before, and the vault would lock again as the prompt closes.
        repo.onUserPresent = { [weak self] in self?.touch() }
    }

    private var minutes: Int? {
        guard let m = repo.state.settings.vaultTimeout.minutes, m > 0 else { return nil }
        return m
    }

    /// Call on user interaction.
    func touch() {
        lastActivity = now()
        // Touches come in bursts: reschedule at most once a second.
        if lastActivity - lastScheduled > 1_000_000_000 { schedule() }
    }

    func scenePhaseChanged(_ phase: ScenePhase) {
        switch phase {
        case .active:
            if expired() { fire() } else { schedule() }
        case .background:
            if repo.state.settings.vaultTimeout == .immediately { fire(leaving: true) } else { schedule() }
        default:
            break
        }
    }

    /// Settings changed: start over with the new timeout.
    func settingsChanged() {
        lastActivity = now()
        schedule()
    }

    private func expired() -> Bool {
        guard let m = minutes else { return false }
        return now() - lastActivity >= UInt64(m) * 60_000_000_000
    }

    private func schedule() {
        timer?.cancel()
        lastScheduled = now()
        guard let m = minutes else { return }
        let elapsed = now() - lastActivity
        let total = UInt64(m) * 60_000_000_000
        let wait = total > elapsed ? total - elapsed : 0
        timer = Task { [weak self] in
            try? await Task.sleep(nanoseconds: wait)
            guard !Task.isCancelled else { return }
            self?.fireIfExpired()
        }
    }

    private func fireIfExpired() {
        if expired() { fire() } else { schedule() }
    }

    private func fire(leaving: Bool = false) {
        timer?.cancel()
        // Also a sign-in or an unlock still under way: it ends locked. When the time is up, not one
        // that waits for Face ID: nothing opens before the user is back (and with "Sign out" an
        // unanswered prompt would sign every account out).
        guard repo.anyUnlocked || (leaving ? repo.isOpening : repo.opensUnattended) else { return }
        let action = repo.state.settings.timeoutAction
        Task {
            if action == .logout {
                onSignOut?()
                await repo.logoutAll()
                onSignOut?()
            } else {
                await repo.lockAll()
            }
        }
    }
}

/// Reports every touch in the window (without taking part in gesture handling): the vault
/// timeout counts from the last interaction.
final class ActivityRecognizer: UIGestureRecognizer, UIGestureRecognizerDelegate {
    var onTouch: (@MainActor () -> Void)?

    override init(target: Any?, action: Selector?) {
        super.init(target: target, action: action)
        cancelsTouchesInView = false
        delaysTouchesBegan = false
        delaysTouchesEnded = false
        delegate = self
    }

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
        onTouch?()
        state = .failed
    }

    func gestureRecognizer(_ g: UIGestureRecognizer, shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer) -> Bool { true }
}

/// Gives access to the hosting window (to install the activity recognizer).
struct WindowReader: UIViewRepresentable {
    let onWindow: @MainActor (UIWindow) -> Void

    func makeUIView(context: Context) -> ReaderView {
        let v = ReaderView()
        v.onWindow = onWindow
        return v
    }

    func updateUIView(_ uiView: ReaderView, context: Context) {}

    final class ReaderView: UIView {
        var onWindow: (@MainActor (UIWindow) -> Void)?
        override func didMoveToWindow() {
            super.didMoveToWindow()
            if let window { onWindow?(window) }
        }
    }
}
