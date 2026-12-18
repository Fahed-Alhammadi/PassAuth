import AppKit
import PassAuthKit
import SwiftUI

/// The app delegate: PassAuth keeps running in the menu bar when its last window closes, and a login-item
/// launch starts without a window.
@MainActor
final class MacAppDelegate: NSObject, NSApplicationDelegate, NSMenuItemValidation {
    func applicationWillFinishLaunching(_ notification: Notification) {
        MacShell.shared.willFinishLaunching()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        MacShell.shared.didFinishLaunching()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    /// The Dock icon clicked (or the app opened again from Finder): the main window to the front, a new one if
    /// none is open (returning true lets SwiftUI create it).
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        MacShell.shared.reopen()
    }

    // MARK: Edit → Find → Find… (⌘F)

    // The system's Edit menu stays whole (Find Next, Spelling and Grammar, Substitutions…). Its Find… item sends
    // these actions along the responder chain: a text view that can search takes them first; otherwise they reach
    // the app delegate, which puts the focus in the vault's search field.

    @objc func performTextFinderAction(_ sender: Any?) {
        if Self.isShowFind(sender) { MacShell.shared.focusSearch() }
    }

    @objc func performFindPanelAction(_ sender: Any?) {
        if Self.isShowFind(sender) { MacShell.shared.focusSearch() }
    }

    func validateMenuItem(_ menuItem: NSMenuItem) -> Bool {
        switch menuItem.action {
        case #selector(performTextFinderAction(_:)), #selector(performFindPanelAction(_:)):
            return Self.isShowFind(menuItem) && MacShell.shared.canFocusSearch
        default:
            return true
        }
    }

    /// Find… (`NSTextFinder.Action.showFindInterface` and `NSFindPanelAction.showFindPanel` are both tag 1);
    /// Find Next and the others have nothing to act on in the vault.
    private static func isShowFind(_ sender: Any?) -> Bool {
        (sender as? NSValidatedUserInterfaceItem)?.tag == NSTextFinder.Action.showFindInterface.rawValue
    }
}

/// What the Mac app does around its windows (decisions in App/MacShellPolicy.swift), as the desktop app's shell:
/// - the Dock icon (`DockPolicy`): menu bar only while no window is open, unless "Keep Dock icon" is on;
/// - start at login, hidden (`LoginItem`; also the old desktop app's `--hidden` login item);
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
    @ObservationIgnored private var launchedAt = Date()
    /// The user asked for a window (Open PassAuth, the Dock icon, Settings…): a hidden start stops closing them.
    @ObservationIgnored private var userAskedForWindow = false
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
        launchedAt = Date()
        // The arguments are known now (the login-item Apple event only once launching finished): no Dock icon
        // flashing up for the old app's `--hidden` login item.
        if LoginItemPolicy.hasHiddenArgument(CommandLine.arguments) { hideDockIconForHiddenStart() }
    }

    func didFinishLaunching() {
        guard !started, let model else { return }
        started = true
        // The open-application Apple event is current here (not yet in willFinishLaunching).
        startHidden = LoginItemPolicy.startHidden(
            launchedAsLoginItem: LoginItem.launchedAsLoginItem(),
            hiddenArgument: LoginItemPolicy.hasHiddenArgument(CommandLine.arguments), showOnce: false
        )
        if startHidden { hideDockIconForHiddenStart() }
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
            // SwiftUI opens the main window at launch and may restore saved ones a little later: close every main
            // window that appears during the first seconds (also when one shows up: `windowsChanged`,
            // `mainContentAppeared`), then settle the Dock icon.
            closeLaunchWindows()
            for delay in [0.05, 0.2, 0.5, 1.0, 1.5, LoginItemPolicy.launchWindowSeconds - 0.05] {
                DispatchQueue.main.asyncAfter(deadline: .now() + delay) {
                    MainActor.assumeIsolated { MacShell.shared.closeLaunchWindows() }
                }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + LoginItemPolicy.launchWindowSeconds + 0.1) {
                MainActor.assumeIsolated { MacShell.shared.windowsChanged(.windowGone) }
            }
        }
        windowsChanged(.launch)
    }

    private func hideDockIconForHiddenStart() {
        if !DockPolicy.keepDock(.standard), NSApp.activationPolicy() != .accessory {
            NSApp.setActivationPolicy(.accessory)
        }
    }

    /// A hidden start's first seconds, unless the user asked for a window meanwhile.
    private var closingLaunchWindows: Bool {
        LoginItemPolicy.closesLaunchWindow(hiddenStart: startHidden, sinceLaunch: Date().timeIntervalSince(launchedAt),
                                           userAskedForWindow: userAskedForWindow)
    }

    private func closeLaunchWindows() {
        guard closingLaunchWindows else { return }
        // Also one SwiftUI has created but not shown yet.
        for w in mainWindows() { w.close() }
    }

    /// The main window's content appeared (MacRootView): during a hidden start, close it again.
    func mainContentAppeared() {
        guard closingLaunchWindows else { return }
        DispatchQueue.main.async { MainActor.assumeIsolated { MacShell.shared.closeLaunchWindows() } }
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
        let events: [(Notification.Name, DockPolicy.Event)] = [
            (NSWindow.willCloseNotification, .windowGone), (NSWindow.didMiniaturizeNotification, .windowGone),
            (NSApplication.didHideNotification, .windowGone),
            (NSWindow.didDeminiaturizeNotification, .windowShown), (NSWindow.didBecomeKeyNotification, .windowShown),
            (NSApplication.didUnhideNotification, .windowShown),
        ]
        for (name, event) in events {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { _ in
                // A closing window is still listed now: look once it has gone.
                DispatchQueue.main.async { MainActor.assumeIsolated { MacShell.shared.windowsChanged(event) } }
            })
        }
        observers.append(center.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { MacShell.shared.check(.focus) }
        })
    }

    private func windowsChanged(_ event: DockPolicy.Event) {
        guard let model else { return }
        if closingLaunchWindows {
            // A hidden start: a main window that appears now is closed again, and the Dock icon waits.
            closeLaunchWindows()
        } else {
            let current: DockPolicy.Activation = NSApp.activationPolicy() == .regular ? .regular : .accessory
            if let next = DockPolicy.change(current: current, keepDock: DockPolicy.keepDock(.standard),
                                            windowsOpen: windowsOpen, appHidden: NSApp.isHidden, event: event) {
                if next == .regular {
                    NSApp.setActivationPolicy(.regular)
                    NSApp.activate()
                } else {
                    NSApp.setActivationPolicy(.accessory)
                }
            }
        }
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
    func keepDockChanged() { windowsChanged(.setting) }

    /// PassAuth in front, with its Dock icon: before a window opens from the menu bar (Settings…) and before an
    /// alert (Restart to Update), so neither opens behind other apps.
    func bringToFront() {
        userAskedForWindow = true
        if NSApp.activationPolicy() != .regular { NSApp.setActivationPolicy(.regular) }
        NSApp.unhide(nil)
        NSApp.activate()
    }

    /// An alert went away: drop the Dock icon again if no window is open.
    func alertClosed() { windowsChanged(.setting) }

    /// Open PassAuth: the main window to the front (a new one if none is open), and the app active.
    func showMainWindow(_ openWindow: OpenWindowAction) {
        bringToFront()
        if !frontMainWindow() { openWindow(id: Self.mainWindowId) }
        NSApp.activate()
    }

    /// The Dock icon clicked: an open main window to the front; false lets SwiftUI create one.
    func reopen() -> Bool {
        bringToFront()
        return !frontMainWindow()
    }

    /// Brings an open (or minimised) main window to the front; false if there is none.
    private func frontMainWindow() -> Bool {
        guard let w = mainWindows().first(where: { $0.isVisible || $0.isMiniaturized }) else { return false }
        if w.isMiniaturized { w.deminiaturize(nil) }
        w.makeKeyAndOrderFront(nil)
        return true
    }

    /// Whether Edit → Find… can reach the vault's search field.
    var canFocusSearch: Bool { unlocked && searchWindow() != nil }

    private func searchWindow() -> NSWindow? {
        guard let w = NSApp.keyWindow ?? mainWindows().first(where: \.isVisible) else { return nil }
        return w.toolbar?.items.contains { $0 is NSSearchToolbarItem } == true ? w : nil
    }

    /// Edit → Find: the search field in the front window's toolbar.
    func focusSearch() {
        guard let w = searchWindow() else { return }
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
        // The timer slept too: lock now if the minutes ran out meanwhile, else count on. Window or not: the vault
        // stays open in the menu bar.
        model.lockManager.scenePhaseChanged(.active)
        // The wake check below stands for the late tick too (no second sync a minute later).
        lastTick = Date()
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
