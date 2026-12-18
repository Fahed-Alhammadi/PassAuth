import AppKit
import ServiceManagement

/// Settings → This Mac → "Start PassAuth at login": the app's own login item (`SMAppService.mainApp`), which
/// starts it hidden, in the menu bar (`LoginItemPolicy.startHidden`). Development builds never register,
/// unregister or even read it: the login item is found by the app's name, so a debug build would take over
/// the installed app's (global rule §16; the 2026-11-29 incident).
@MainActor
@Observable
final class LoginItem {
    static let shared = LoginItem()

    static var isDevelopment: Bool {
        #if DEBUG
        let debug = true
        #else
        let debug = UpdaterController.isTestRun
        #endif
        return LoginItemPolicy.isDevelopment(bundleId: Bundle.main.bundleIdentifier, debugBuild: debug)
    }

    private(set) var status: LoginItemPolicy.Status = .notRegistered
    /// The old desktop app's login item, when this app can see it (`LegacyLoginItem`).
    private(set) var legacyNote: String?
    /// The last change that failed, in words.
    private(set) var problem: String?

    var state: LoginItemPolicy.Switch { LoginItemPolicy.switchState(status, development: Self.isDevelopment) }

    /// Read what macOS has now (the user may have changed it in System Settings → Login Items).
    func refresh() {
        legacyNote = LegacyLoginItem.note(exists: Self.legacyLoginItemExists())
        guard !Self.isDevelopment else { return }
        status = Self.map(SMAppService.mainApp.status)
    }

    func set(_ on: Bool) {
        guard LoginItemPolicy.mayChange(development: Self.isDevelopment) else { return }
        problem = nil
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            problem = on ? "PassAuth couldn't add itself to your login items." : "PassAuth couldn't remove itself from your login items."
        }
        refresh()
    }

    func openLoginItemsSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }

    private static func map(_ s: SMAppService.Status) -> LoginItemPolicy.Status {
        switch s {
        case .enabled: .enabled
        case .requiresApproval: .requiresApproval
        case .notFound: .notFound
        default: .notRegistered
        }
    }

    /// Whether `~/Library/LaunchAgents/PassAuth.plist` exists. Only looked at, never changed; the sandbox may hide
    /// it, and then nothing is shown. The real home folder, not the sandbox container's.
    private static func legacyLoginItemExists() -> Bool {
        guard let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir else { return false }
        return FileManager.default.fileExists(atPath: LegacyLoginItem.path(home: String(cString: dir)))
    }

    /// Whether this launch came from a login item (checked in `applicationDidFinishLaunching`: the
    /// open-application Apple event isn't current yet in `applicationWillFinishLaunching`).
    static func launchedAsLoginItem() -> Bool {
        guard let event = NSAppleEventManager.shared().currentAppleEvent,
              event.eventID == AEEventID(kAEOpenApplication)
        else { return false }
        return event.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue == OSType(keyAELaunchedAsLogInItem)
    }
}
