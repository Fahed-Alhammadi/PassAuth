import AppKit
import PassAuthKit
import SwiftUI

/// The app delegate: PassAuth keeps running in the menu bar when its last window closes, and a login-item
/// launch starts without a window.
@MainActor
final class MacAppDelegate: NSObject, NSApplicationDelegate {
    func applicationWillFinishLaunching(_ notification: Notification) {
        MacShell.shared.willFinishLaunching()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        MacShell.shared.didFinishLaunching()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

/// What the Mac app does around its windows (decisions in App/MacShellPolicy.swift), as the desktop app's shell:
/// - the Dock icon (`DockPolicy`): menu bar only while no window is open, unless "Keep Dock icon" is on;
/// - start at login, hidden (`LoginItem`);
/// - the vault timeout's Mac triggers: keyboard and mouse activity restart the minutes (`LockManager.touch`),
///   closing or minimising every PassAuth window counts as the iOS app going to the background ("Immediately"),
///   screen lock / sleep / switching user lock with "On system lock" and "Immediately";
/// - background sync (`BackgroundSyncPolicy`): every `backgroundSyncMinutes`, after wake and when PassAuth comes
///   to the front after a while: a revision check and a fresh live connection;
/// - what follows the account state with or without a window: live sync, the extensions' sign-in hand-off,
///   the theme.
@MainActor
@Observable
final class MacShell {
    static let shared = MacShell()
    /// The main window group's id (`WindowGroup(id:)`); its windows' identifiers start with it.
    static let mainWindowId = "main"

    /// File → New Item: the kind the main window opens the editor for (it clears it).
    var newItemRequest: ItemKind?

    @ObservationIgnored private var model: AppModel?
    @ObservationIgnored private var startHidden = false
    @ObservationIgnored private var started = false
    @ObservationIgnored private var observers: [NSObjectProtocol] = []
    @ObservationIgnored private var activityMonitor: Any?
    @ObservationIgnored private var ticker: Task<Void, Never>?
    @ObservationIgnored private var lastTick = Date()
    @ObservationIgnored private var lastCheck = Date()
    @ObservationIgnored private var last: Snapshot?
    /// Whether a main window was on screen at the last look (closing the last one locks with "Immediately").
    @ObservationIgnored private var mainShown = false

    /// The parts of the state the shell follows.
    private struct Snapshot: Equatable {
        var loaded: Bool
        var activeId: String
        var status: Status
        var twoStepRequired: Bool
        var handoff: String
        var timeout: VaultTimeout
        var theme: ThemeMode
    }

    /// Called once from the app's init, with the app's model.
    func attach(_ model: AppModel) {
        guard self.model == nil else { return }
        self.model = model
    }

    private var unlocked: Bool {
        guard let s = model?.state else { return false }
        return s.loaded && s.status == .unlocked && !s.twoStepRequired
    }

    // MARK: Launch

    func willFinishLaunching() {
        startHidden = LoginItemPolicy.startHidden(launchedAsLoginItem: LoginItem.launchedAsLoginItem(), showOnce: false)
        // No Dock icon flashing up for a login-item start (no window will be open).
        if startHidden, DockPolicy.activation(keepDock: DockPolicy.keepDock(.standard), windowsOpen: false) == .accessory {
            NSApp.setActivationPolicy(.accessory)
        }
    }

    func didFinishLaunching() {
        guard !started, let model else { return }
        started = true
        // The accounts load once, here: a login-item start has no window to do it.
        Task { await model.repo.start() }
        LoginItem.shared.refresh()
        observeState()
        observeWindows()
        observeSystem()
        startTicker()
        activityMonitor = NSEvent.addLocalMonitorForEvents(matching: MacTimeoutPolicy.activityMask) { event in
            MainActor.assumeIsolated { model.lockManager.touch() }
            return event
        }
        if startHidden {
            // SwiftUI opens the main window at launch: close it again (now and once it is on screen).
            closeMainWindows()
            DispatchQueue.main.async { [weak self] in
                self?.closeMainWindows()
                self?.windowsChanged()
            }
        }
        windowsChanged()
    }

    private func closeMainWindows() {
        for w in mainWindows() { w.close() }
    }

    // MARK: Windows and the Dock

    private func mainWindows() -> [NSWindow] {
        NSApp.windows.filter { $0.identifier?.rawValue.hasPrefix(Self.mainWindowId) == true }
    }

    /// A main window on screen (not closed, not minimised).
    private var mainOnScreen: Bool {
        mainWindows().contains { $0.isVisible && !$0.isMiniaturized } && !NSApp.isHidden
    }

    /// Any of PassAuth's own windows open (minimised counts: it is in the Dock), the menu bar's panel aside.
    private var windowsOpen: Bool {
        NSApp.windows.contains { w in
            !(w is NSPanel) && w.level == .normal && w.canBecomeMain && (w.isVisible || w.isMiniaturized)
        }
    }

    private func observeWindows() {
        let center = NotificationCenter.default
        let names: [Notification.Name] = [
            NSWindow.willCloseNotification, NSWindow.didMiniaturizeNotification, NSWindow.didDeminiaturizeNotification,
            NSWindow.didBecomeKeyNotification, NSApplication.didHideNotification, NSApplication.didUnhideNotification,
        ]
        for name in names {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { _ in
                // A closing window is still listed now: look once it has gone.
                DispatchQueue.main.async { MainActor.assumeIsolated { MacShell.shared.windowsChanged() } }
            })
        }
        observers.append(center.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { MacShell.shared.check(.focus) }
        })
    }

    private func windowsChanged() {
        guard let model else { return }
        let keep = DockPolicy.keepDock(.standard)
        let policy: NSApplication.ActivationPolicy = DockPolicy.activation(keepDock: keep, windowsOpen: windowsOpen) == .regular ? .regular : .accessory
        if NSApp.activationPolicy() != policy { NSApp.setActivationPolicy(policy) }
        let shown = mainOnScreen
        if shown != mainShown {
            mainShown = shown
            if shown {
                // Back on screen: lock now if the minutes ran out meanwhile (as the iOS app becoming active).
                model.lockManager.scenePhaseChanged(.active)
            } else if MacTimeoutPolicy.locksWhenWindowsGone(model.state.settings.vaultTimeout) {
                model.lockManager.lockNow()
            }
        }
    }

    /// The "Keep Dock icon" switch changed.
    func keepDockChanged() { windowsChanged() }

    /// Open PassAuth: the main window to the front (a new one if none is open), and the app active.
    func showMainWindow(_ openWindow: OpenWindowAction) {
        if NSApp.activationPolicy() != .regular { NSApp.setActivationPolicy(.regular) }
        NSApp.unhide(nil)
        if let w = mainWindows().first(where: { $0.isVisible || $0.isMiniaturized }) {
            if w.isMiniaturized { w.deminiaturize(nil) }
            w.makeKeyAndOrderFront(nil)
        } else {
            openWindow(id: Self.mainWindowId)
        }
        NSApp.activate(ignoringOtherApps: true)
    }

    /// Edit → Find: the search field in the front window's toolbar.
    func focusSearch() {
        guard let w = NSApp.keyWindow ?? mainWindows().first(where: \.isVisible) else { return }
        for item in w.toolbar?.items ?? [] {
            if let search = item as? NSSearchToolbarItem {
                w.makeFirstResponder(search.searchField)
                return
            }
        }
    }

    // MARK: Account state

    private func snapshot(_ model: AppModel) -> Snapshot {
        let s = model.state
        return Snapshot(loaded: s.loaded, activeId: s.activeId, status: s.status, twoStepRequired: s.twoStepRequired,
                        handoff: "\(s.secretKeyStored)|\(s.server)|\(s.email)|\(s.accounts.map { "\($0.id):\($0.status)" })",
                        timeout: s.settings.vaultTimeout, theme: s.settings.theme)
    }

    private func observeState() {
        guard let model else { return }
        let now = withObservationTracking { snapshot(model) } onChange: {
            Task { @MainActor in MacShell.shared.observeState() }
        }
        stateChanged(now)
    }

    private func stateChanged(_ now: Snapshot) {
        guard let model, now != last else { return }
        let before = last
        last = now
        // Live sync and sign-in requests from new devices: while the active account is unlocked, window
        // or not (PassAuth keeps running in the menu bar, as the desktop app does).
        model.liveSync.update(foreground: true)
        if !unlocked { model.authRequests.clear() }
        if before?.timeout != now.timeout { model.lockManager.settingsChanged() }
        if before?.theme != now.theme { MacTheme.apply(now.theme) }
        // The Safari and AutoFill extensions' sign-in hint (server, email, Secret Key; never tokens).
        MacHandoff.update(model.repo)
        if before?.status != .unlocked && now.status == .unlocked {
            lastCheck = Date()
        }
    }

    // MARK: System events

    private func observeSystem() {
        let workspace = NSWorkspace.shared.notificationCenter
        // Sleep and switching to another user: "On system lock" (and "Immediately") lock.
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            observers.append(workspace.addObserver(forName: name, object: nil, queue: .main) { _ in
                MainActor.assumeIsolated { MacShell.shared.systemLocked() }
            })
        }
        observers.append(workspace.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { MacShell.shared.woke() }
        })
        // The screen locks (no public constant; the desktop app listens to the same one).
        observers.append(DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main
        ) { _ in
            MainActor.assumeIsolated { MacShell.shared.systemLocked() }
        })
    }

    private func systemLocked() {
        guard let model, MacTimeoutPolicy.locksOnSystemEvent(model.state.settings.vaultTimeout) else { return }
        model.lockManager.lockNow()
    }

    private func woke() {
        guard let model else { return }
        // The timer slept too: lock now if the minutes ran out meanwhile, else count on.
        if mainShown { model.lockManager.scenePhaseChanged(.active) }
        check(.wake)
    }

    // MARK: Background sync

    private func startTicker() {
        lastTick = Date()
        lastCheck = Date()
        ticker = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(BackgroundSyncPolicy.tickSeconds))
                guard let self, !Task.isCancelled else { return }
                self.check(.tick)
            }
        }
    }

    private func check(_ reason: BackgroundSyncPolicy.Reason) {
        let now = Date()
        let sinceTick = now.timeIntervalSince(lastTick)
        if reason == .tick { lastTick = now }
        guard let model, BackgroundSyncPolicy.shouldCheck(
            reason, unlocked: unlocked, minutes: model.state.settings.backgroundSyncMinutes,
            sinceLastCheck: now.timeIntervalSince(lastCheck), sinceLastTick: sinceTick
        ) else { return }
        resync()
    }

    /// A revision check (sync if anything changed) and a fresh live connection.
    private func resync() {
        guard let model else { return }
        lastCheck = Date()
        model.liveSync.update(foreground: false)
        model.liveSync.update(foreground: true)
        Task {
            model.repo.store.reload()
            await model.repo.refreshIfStale()
        }
    }

    /// File → Sync Now: a full sync, and a fresh live connection.
    func syncNow() {
        guard let model, unlocked else { return }
        lastCheck = Date()
        model.liveSync.update(foreground: false)
        model.liveSync.update(foreground: true)
        model.run {
            try await model.repo.sync()
            model.notify("Vault synced.")
        }
    }

    /// Lock every account (File → Lock, the menu bar).
    func lockAll() {
        guard let model else { return }
        Task { await model.repo.lockAll() }
    }
}
