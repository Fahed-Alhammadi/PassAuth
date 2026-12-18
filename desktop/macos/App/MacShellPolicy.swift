import AppKit
import PassAuthKit

// The Mac shell's decisions, as the desktop app makes them (desktop/src-tauri/src/lib.rs, desktop/src/app.ts,
// desktop/src/timeout.ts). Pure, so the logic tests (PassAuthAutoFillTests) run them without the app;
// App/MacShell.swift applies them.

/// The Dock icon: shown while a window is open; with every window closed PassAuth stays in the menu bar
/// only (an accessory app), unless "Keep Dock icon" is on (off by default).
enum DockPolicy {
    enum Activation: Equatable { case regular, accessory }

    /// UserDefaults key of the "Keep Dock icon" switch; absent means off.
    static let key = "keepDock"

    static func keepDock(_ defaults: UserDefaults) -> Bool {
        defaults.bool(forKey: key)
    }

    static func activation(keepDock: Bool, windowsOpen: Bool) -> Activation {
        keepDock || windowsOpen ? .regular : .accessory
    }

    /// What made the shell look at the Dock icon.
    enum Event: Equatable {
        /// The app finished launching (SwiftUI may not have listed its window yet).
        case launch
        /// A window closed or was minimised, or the app was hidden.
        case windowGone
        /// A window appeared, came back from the Dock or became key.
        case windowShown
        /// "Keep Dock icon" changed, or an alert went away.
        case setting
    }

    /// The activation policy to switch to, nil to keep `current`. The icon is added whenever it is wanted, but
    /// dropped only when a window went away (or the switch changed): never while launching (the window is not
    /// listed yet, and the icon would flicker out) and never while the app is hidden with ⌘H (hidden windows
    /// report themselves not visible, but the app is still in the Dock).
    static func change(current: Activation, keepDock: Bool, windowsOpen: Bool, appHidden: Bool, event: Event) -> Activation? {
        guard !appHidden else { return nil }
        let wanted = activation(keepDock: keepDock, windowsOpen: windowsOpen)
        guard wanted != current else { return nil }
        if wanted == .regular { return .regular }
        return event == .windowGone || event == .setting ? .accessory : nil
    }
}

/// "Start at login" (`SMAppService.mainApp`): the app starts hidden, in the menu bar. Development builds
/// never register one: the login item is found by the app's name, so a debug build would replace the
/// installed app's (global rule §16).
enum LoginItemPolicy {
    /// `SMAppService.Status`, without ServiceManagement.
    enum Status: Equatable { case enabled, requiresApproval, notRegistered, notFound }

    struct Switch: Equatable {
        var isOn: Bool
        var enabled: Bool
        var note: String?
    }

    static let developmentNote = "Not available in development builds: they never change the installed app's login item."
    static let approvalNote = "Allow PassAuth in System Settings → General → Login Items to start it at login."

    /// A Debug build, or a development bundle ID (io.passauth.desktop.dev…), or one that can't be read.
    static func isDevelopment(bundleId: String?, debugBuild: Bool) -> Bool {
        guard !debugBuild, let id = bundleId else { return true }
        return id.hasSuffix(".dev") || id.contains(".dev.")
    }

    static func mayChange(development: Bool) -> Bool { !development }

    static func switchState(_ status: Status, development: Bool) -> Switch {
        if development { return Switch(isOn: false, enabled: false, note: developmentNote) }
        switch status {
        case .enabled: return Switch(isOn: true, enabled: true, note: nil)
        case .requiresApproval: return Switch(isOn: true, enabled: true, note: approvalNote)
        case .notRegistered, .notFound: return Switch(isOn: false, enabled: true, note: nil)
        }
    }

    /// The argument of the old desktop app's login item (`~/Library/LaunchAgents/PassAuth.plist` runs
    /// `PassAuth --hidden`): after the switch it starts this app at every login, so it means a hidden start too.
    static let hiddenArgument = "--hidden"

    static func hasHiddenArgument(_ arguments: [String]) -> Bool {
        arguments.dropFirst().contains(hiddenArgument)
    }

    /// Started by a login item (ours, or the old app's `--hidden` one): no window. `showOnce`: an update
    /// restart asked for the window.
    static func startHidden(launchedAsLoginItem: Bool, hiddenArgument: Bool, showOnce: Bool) -> Bool {
        (launchedAsLoginItem || hiddenArgument) && !showOnce
    }

    /// How long after a hidden start main windows that appear are closed again (SwiftUI opens one at launch and
    /// may restore saved ones later).
    static let launchWindowSeconds: TimeInterval = 2

    static func closesLaunchWindow(hiddenStart: Bool, sinceLaunch: TimeInterval, userAskedForWindow: Bool) -> Bool {
        hiddenStart && !userAskedForWindow && sinceLaunch < launchWindowSeconds
    }
}

/// The old (Tauri) desktop app's login item: a LaunchAgent found by the app's name that runs
/// `/Applications/PassAuth.app/Contents/MacOS/PassAuth --hidden`. The sandboxed app may not change it (and
/// never tries); Settings → This Mac tells the user how to remove it when it can see the file.
enum LegacyLoginItem {
    static func path(home: String) -> String {
        (home as NSString).appendingPathComponent("Library/LaunchAgents/PassAuth.plist")
    }

    static func note(exists: Bool) -> String? {
        guard exists else { return nil }
        return "The previous PassAuth app left a login item that also starts PassAuth. To remove it, turn off the old "
            + "\"PassAuth\" entry in System Settings → General → Login Items, or delete ~/Library/LaunchAgents/PassAuth.plist."
    }
}

/// The vault timeout's Mac triggers; the minutes themselves are `LockManager`'s (shared with iOS).
enum MacTimeoutPolicy {
    /// Screen lock, sleep, switching to another user: lock with "On system lock", and with "Immediately"
    /// (stricter: it already locks when the window closes).
    static func locksOnSystemEvent(_ t: VaultTimeout) -> Bool {
        t == .systemLock || t == .immediately
    }

    /// Every PassAuth window closed or minimised: lock with "Immediately" (the iOS app's "background").
    static func locksWhenWindowsGone(_ t: VaultTimeout) -> Bool {
        t == .immediately
    }

    /// Keyboard and mouse activity in PassAuth's windows (and its menu bar window): restarts the minutes.
    static let activityMask: NSEvent.EventTypeMask = [
        .keyDown, .leftMouseDown, .rightMouseDown, .otherMouseDown, .scrollWheel, .mouseMoved, .leftMouseDragged,
    ]
}

/// Background sync while PassAuth runs and the vault is open: the live connection pushes changes but can die
/// silently after sleep or a network change. Every `Settings.backgroundSyncMinutes` (default 2 hours), when
/// the Mac wakes, and when PassAuth comes to the front after a while: a revision check (sync if anything
/// changed) and a fresh live connection.
enum BackgroundSyncPolicy {
    enum Reason: Equatable { case tick, wake, focus }

    static let options = [0, 30, 60, 120, 360, 720]
    /// The timer ticks once a minute; a tick this late means the Mac slept.
    static let tickSeconds: TimeInterval = 60
    static let sleptSeconds: TimeInterval = 300
    /// Coming to the front checks only when the last check is older than this.
    static let focusMinSeconds: TimeInterval = 300

    static func label(_ minutes: Int) -> String {
        switch minutes {
        case 0: "Off"
        case 60: "Every hour"
        case let m where m % 60 == 0: "Every \(m / 60) hours"
        default: "Every \(minutes) minutes"
        }
    }

    static func shouldCheck(_ reason: Reason, unlocked: Bool, minutes: Int,
                            sinceLastCheck: TimeInterval, sinceLastTick: TimeInterval) -> Bool {
        guard unlocked else { return false }
        switch reason {
        case .wake: return true
        case .focus: return sinceLastCheck >= focusMinSeconds
        case .tick:
            // The Mac slept; the wake notification usually checked a moment ago already.
            if sinceLastTick > sleptSeconds { return sinceLastCheck >= tickSeconds }
            return minutes > 0 && sinceLastCheck >= TimeInterval(minutes) * 60
        }
    }
}

/// The menu bar window's search: logins (the items with something to copy), best first; with no search the
/// favourite logins.
enum MenuBarModel {
    static let limit = 8

    enum Copy: Equatable { case username, password, code }

    static func results(_ entries: [Entry], query: String) -> [Entry] {
        let logins = entries.filter { $0.item.login != nil && $0.deletedAt == nil }
            .sorted { $0.item.name.localizedCaseInsensitiveCompare($1.item.name) == .orderedAscending }
        let q = query.trimmingCharacters(in: .whitespaces)
        let found = q.isEmpty ? logins.filter(\.item.favorite) : ItemSearch.search(logins, q)
        return Array(found.prefix(limit))
    }

    static func copyActions(_ item: Item) -> [Copy] {
        guard let l = item.login else { return [] }
        var out: [Copy] = []
        if !l.username.isEmpty { out.append(.username) }
        if !l.password.isEmpty { out.append(.password) }
        if let t = l.totp, !t.trimmingCharacters(in: .whitespaces).isEmpty { out.append(.code) }
        return out
    }
}
