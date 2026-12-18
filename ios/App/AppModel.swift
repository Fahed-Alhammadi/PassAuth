import Observation
import PassAuthCore
import PassAuthKit
import SwiftUI
#if canImport(UIKit)
import UIKit
#endif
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
    #if os(iOS)
    @ObservationIgnored private(set) var backgroundRefresh: BackgroundRefresh!
    #endif
    /// The OS's view of the network (offline changes: saves wait, sending resumes when it's back).
    @ObservationIgnored private(set) var network: NetworkWatch!
    let permissions: PermissionCenter
    #if os(iOS)
    /// Sign-in request notifications (permission, APNs token, registration with the servers).
    let push = PushCenter.shared
    #endif
    /// Password health of the unlocked vault (Settings → Password health, notes on item pages).
    let health: HealthSession
    /// Attachment uploads in progress (item pages).
    let uploads = AttachmentUploads()
    /// Attachment downloads in progress (stopped when the vault closes).
    let downloads = AttachmentDownloads()

    /// The current notice (toast) text.
    private(set) var notice: String?
    @ObservationIgnored private var noticeTask: Task<Void, Never>?

    /// A screen shows a secret outside the unlocked vault (the new Secret Key): cover it in the app switcher.
    var showsSecret = false

    /// An authenticator key from an opened otpauth link, waiting for the vault to be unlocked.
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
            if state.status != .unlocked { notify("Unlock PassAuth to save the verification code.") }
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
        #if os(iOS)
        backgroundRefresh = BackgroundRefresh(repo: repo)
        BackgroundRefresh.current = backgroundRefresh
        #endif
        network = NetworkWatch(repo: repo)
        // Attachment files left by an earlier run (a download being shared, an upload's encrypted copy).
        AttachmentTransfer.cleanUp()
        // Locked or signed out: uploads and downloads stop, a share sheet (a decrypted file, a Send
        // link) closes, and decrypted files go (after what password health clears).
        let healthClosed = repo.onVaultClosed
        repo.onVaultClosed = { [uploads, downloads] in
            healthClosed?()
            uploads.cancelAll()
            downloads.cancelAll()
            ShareSheet.dismissAll()
            AttachmentTransfer.cleanUp()
        }
        #if os(iOS)
        push.attach(repo)
        // Vault timeout "Log out": the servers forget this device's notification token first.
        lockManager.beforeLogout = { [push] in await push.unregisterAll() }
        #endif
    }

    var state: AppState { repo.state }

    /// Log out of the active account (Log out buttons): its server forgets this device's
    /// notification token first (best effort; the server also drops it with the session).
    func logOut() async {
        #if os(iOS)
        await push.unregister(state.activeId)
        #endif
        await repo.logout()
    }

    func notify(_ text: String) {
        noticeTask?.cancel()
        notice = text
        Platform.announce(text)
        noticeTask = Task {
            try? await Task.sleep(for: .seconds(3.5))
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
            notify("This item's authenticator key isn't valid.")
            return
        }
        copy(c.code, "Verification code")
    }

    func open(_ url: String) {
        guard let u = URL(string: url), let scheme = u.scheme?.lowercased(), scheme == "https" || scheme == "http" else {
            notify("This address can't be opened.")
            return
        }
        Platform.open(u)
    }

    /// The account's web vault at a path (path routes).
    func openWebVault(_ path: String = "") {
        open(state.server + path)
    }
}

/// A background task assertion, ended once (by the caller or when the time is up).
@MainActor
final class BackgroundWork {
    #if os(iOS)
    private var id = UIBackgroundTaskIdentifier.invalid
    #endif

    #if os(iOS)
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
    #else
    // macOS keeps running apps in the background: nothing to ask for.
    func end() {}
    #endif
}

/// Website icons from the user's PassAuth server (`/api/icons/{host}`), which learns the
/// website addresses but never the vault contents. Misses are cached too, so a missing
/// icon is only requested once per app run.
@MainActor
final class IconLoader {
    private let session: URLSession
    private var cache: [String: PlatformImage?] = [:]
    private var running: [String: Task<PlatformImage?, Never>] = [:]

    init(session: URLSession) { self.session = session }

    func load(server: String, host: String) async -> PlatformImage? {
        guard !server.isEmpty, !host.isEmpty else { return nil }
        let key = "\(server)|\(host)"
        if let hit = cache[key] { return hit }
        if let t = running[key] { return await t.value }
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: ".-:[]"))
        guard let enc = host.addingPercentEncoding(withAllowedCharacters: allowed), let url = URL(string: "\(server)/api/icons/\(enc)") else { return nil }
        let session = self.session
        let task = Task<PlatformImage?, Never> {
            guard let (data, res) = try? await session.data(from: url), (res as? HTTPURLResponse)?.statusCode == 200 else { return nil }
            return PlatformImage(data: data)
        }
        running[key] = task
        let image = await task.value
        running[key] = nil
        cache[key] = image
        return image
    }
}

/// Vault timeout, like the extension and the Android app: lock (or log out) every account
/// after the chosen minutes without use, as soon as the app leaves the screen
/// ("Immediately"), only when the app process restarts, or never.
@MainActor
final class LockManager {
    private let repo: VaultRepository
    private var lastActivity = LockManager.now()
    private var lastScheduled: UInt64 = 0
    private var timer: Task<Void, Never>?
    /// Runs before the "Log out" timeout action signs every account out.
    var beforeLogout: (@MainActor () async -> Void)?

    init(repo: VaultRepository) { self.repo = repo }

    /// Continuous clock (keeps counting while the device sleeps), nanoseconds.
    private static func now() -> UInt64 { clock_gettime_nsec_np(CLOCK_MONOTONIC) }

    private var minutes: Int? {
        guard let m = repo.state.settings.vaultTimeout.minutes, m > 0 else { return nil }
        return m
    }

    /// Call on user interaction.
    func touch() {
        lastActivity = Self.now()
        // Touches come in bursts: reschedule at most once a second.
        if lastActivity - lastScheduled > 1_000_000_000 { schedule() }
    }

    func scenePhaseChanged(_ phase: ScenePhase) {
        switch phase {
        case .active:
            if expired() { fire() } else { schedule() }
        case .background:
            if repo.state.settings.vaultTimeout == .immediately { fire() } else { schedule() }
        default:
            break
        }
    }

    /// Lock (or log out, by the timeout action) every account now: the Mac's system triggers
    /// ("On system lock": screen lock, sleep, switching user).
    func lockNow() { fire() }

    /// Settings changed: start over with the new timeout.
    func settingsChanged() {
        lastActivity = Self.now()
        schedule()
    }

    private func expired() -> Bool {
        guard let m = minutes else { return false }
        return Self.now() - lastActivity >= UInt64(m) * 60_000_000_000
    }

    private func schedule() {
        timer?.cancel()
        lastScheduled = Self.now()
        guard let m = minutes else { return }
        let elapsed = Self.now() - lastActivity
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

    private func fire() {
        timer?.cancel()
        guard repo.anyUnlocked else { return }
        let action = repo.state.settings.timeoutAction
        let before = beforeLogout
        Task {
            if action == .logout {
                // Lock first (nothing stays open while the servers are asked), then sign out.
                await repo.lockAll()
                await before?()
                await repo.logoutAll()
            } else { await repo.lockAll() }
        }
    }
}

#if os(iOS)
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
#endif
