import AppKit
import Combine
import Sparkle
import SwiftUI

/// App updates with Sparkle 2 (global rule §15).
///
/// Sparkle reads the newest GitHub release's feed (`SUFeedURL`: releases/latest/download/appcast.xml, never the
/// GitHub API) and installs an update only when its EdDSA signature matches `SUPublicEDKey` (the project's update
/// key, the same Ed25519 key as the Windows/Linux updater) and it is signed by the same Developer ID.
///
/// - "Update PassAuth automatically" on (the default, `UpdatePolicy`): a check once a day, the update downloaded
///   in the background, then PassAuth offers "Restart to update". Nothing restarts by itself: an update that is
///   never confirmed is installed when the user quits PassAuth.
/// - Off: no check unless the user chooses Check for Updates…. Sparkle's settings follow the switch at every start
///   and every change, and a background check that slips through is refused (`mayPerform`).
/// - Debug builds and test runs never check by themselves; tests never start the updater. Development builds have no
///   updater at all (no Check for Updates…) unless started with a local feed (`UpdatePolicy.isAvailable`).
@MainActor
@Observable
final class UpdaterController: NSObject {
    static let shared = UpdaterController(defaults: .standard)

    /// A Debug build or a test run.
    static var isDevelopmentRun: Bool {
        #if DEBUG
        true
        #else
        isTestRun
        #endif
    }

    static var isTestRun: Bool {
        ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
    }

    /// A Debug build or a development bundle ID (io.passauth.desktop.dev…): it gets no updater unless a local
    /// feed is given, or it could install the release app over itself (global rule §16).
    static var isDevelopmentBuild: Bool {
        #if DEBUG
        LoginItemPolicy.isDevelopment(bundleId: Bundle.main.bundleIdentifier, debugBuild: true)
        #else
        LoginItemPolicy.isDevelopment(bundleId: Bundle.main.bundleIdentifier, debugBuild: false)
        #endif
    }

    /// Debug builds only: a local feed for trying an update by hand (`-PAUpdateFeedURL <url>` at launch).
    nonisolated static var debugFeedURL: String? {
        #if DEBUG
        UserDefaults.standard.string(forKey: "PAUpdateFeedURL")
        #else
        nil
        #endif
    }

    /// False while a check runs, before the updater has started, and always without the feed keys.
    private(set) var canCheckForUpdates = false
    /// When Sparkle last looked for a new version, nil if never.
    private(set) var lastUpdateCheckDate: Date?
    /// The version downloaded by the daily check and waiting for "Restart to update".
    private(set) var readyVersion: String?

    /// Whether this build can update itself (a packaged app with the feed keys).
    var isAvailable: Bool { controller != nil }

    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private var controller: SPUStandardUpdaterController?
    @ObservationIgnored private var installNow: (() -> Void)?
    @ObservationIgnored private var observers: Set<AnyCancellable> = []
    @ObservationIgnored private var appliedAutomatic: Bool?
    @ObservationIgnored private var offeredVersion: String?

    private init(defaults: UserDefaults) {
        self.defaults = defaults
        super.init()
        let info = Bundle.main.infoDictionary ?? [:]
        guard UpdatePolicy.isAvailable(
            hasFeedKeys: info["SUFeedURL"] is String && info["SUPublicEDKey"] is String, testRun: Self.isTestRun,
            development: Self.isDevelopmentBuild, debugFeedURL: Self.debugFeedURL
        ) else { return }
        controller = SPUStandardUpdaterController(startingUpdater: false, updaterDelegate: self, userDriverDelegate: nil)
    }

    private var isAutomatic: Bool {
        UpdatePolicy.isAutomatic(defaults, isDevelopment: Self.isDevelopmentRun)
    }

    /// Starts the updater once, at launch. Later calls do nothing.
    func start() {
        guard let controller, observers.isEmpty else { return }
        applySettings()
        controller.updater.publisher(for: \.canCheckForUpdates)
            .receive(on: RunLoop.main)
            .sink { [weak self] value in self?.canCheckForUpdates = value }
            .store(in: &observers)
        NotificationCenter.default.publisher(for: UserDefaults.didChangeNotification, object: defaults)
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in self?.settingsChanged() }
            .store(in: &observers)
        controller.startUpdater()
        lastUpdateCheckDate = controller.updater.lastUpdateCheckDate
    }

    /// Check for Updates…: Sparkle shows the result either way, and asks before downloading.
    func checkForUpdates() {
        guard canCheckForUpdates else { return }
        controller?.checkForUpdates(nil)
    }

    /// "Restart to update": installs the downloaded update and opens PassAuth again.
    func restartToUpdate() {
        installNow?()
    }

    /// Sets Sparkle from the switch: at start and whenever the switch changes.
    private func applySettings() {
        guard let updater = controller?.updater else { return }
        let automatic = isAutomatic
        appliedAutomatic = automatic
        updater.updateCheckInterval = UpdatePolicy.checkInterval
        updater.automaticallyChecksForUpdates = automatic
        updater.automaticallyDownloadsUpdates = automatic
    }

    private func settingsChanged() {
        guard isAutomatic != appliedAutomatic else { return }
        applySettings()
    }

    /// The daily check downloaded `version`: offer the restart once per version (the menu and Settings keep
    /// offering it). "Later" leaves it to be installed when PassAuth quits.
    private func offerRestart(version: String) {
        guard offeredVersion != version else { return }
        offeredVersion = version
        let alert = NSAlert()
        alert.messageText = "PassAuth \(version) is ready to install"
        alert.informativeText = "The update is downloaded. PassAuth closes and reopens to finish. If you choose Later, it's installed the next time you quit PassAuth."
        alert.addButton(withTitle: "Restart to Update")
        alert.addButton(withTitle: "Later")
        // In menu-bar-only mode the alert would open behind other apps: in front, with the Dock icon, while it shows.
        MacShell.shared.bringToFront()
        let restart = alert.runModal() == .alertFirstButtonReturn
        MacShell.shared.alertClosed()
        if restart { restartToUpdate() }
    }
}

extension UpdaterController: SPUUpdaterDelegate {
    nonisolated func updater(_ updater: SPUUpdater, mayPerform updateCheck: SPUUpdateCheck) throws {
        let check: UpdatePolicy.Check = switch updateCheck {
        case .updates: .user
        case .updatesInBackground: .background
        default: .probe
        }
        let allowed = MainActor.assumeIsolated {
            UpdatePolicy.mayCheck(check, automatic: isAutomatic)
        }
        guard allowed else {
            throw NSError(domain: SUSparkleErrorDomain, code: Int(SUError.noUpdateError.rawValue),
                          userInfo: [NSLocalizedDescriptionKey: "Automatic updates are off."])
        }
    }

    /// Debug builds only: a local feed for trying an update by hand (`-PAUpdateFeedURL <url>` at launch).
    /// Release builds always use `SUFeedURL`.
    nonisolated func feedURLString(for updater: SPUUpdater) -> String? {
        Self.debugFeedURL
    }

    /// The background download finished: PassAuth takes over offering the install ("Restart to update").
    nonisolated func updater(_ updater: SPUUpdater, willInstallUpdateOnQuit item: SUAppcastItem,
                             immediateInstallationBlock immediateInstallHandler: @escaping () -> Void) -> Bool {
        let version = item.displayVersionString
        let install = UncheckedSendable(value: immediateInstallHandler)
        MainActor.assumeIsolated {
            installNow = install.value
            readyVersion = version
        }
        Task { @MainActor in self.offerRestart(version: version) }
        return true
    }

    nonisolated func updater(_ updater: SPUUpdater, didFinishUpdateCycleFor updateCheck: SPUUpdateCheck,
                             error: (any Error)?) {
        MainActor.assumeIsolated {
            lastUpdateCheckDate = controller?.updater.lastUpdateCheckDate
        }
    }
}

/// Sparkle calls its delegate on the main thread and the block is only run there.
private struct UncheckedSendable<Value>: @unchecked Sendable {
    let value: Value
}

/// PassAuth › Check for Updates… (and Restart to Update while a downloaded update waits). Add with
/// `.commands { UpdateCommands() }`.
struct UpdateCommands: Commands {
    var body: some Commands {
        CommandGroup(after: .appInfo) {
            UpdateMenuItems(updater: .shared)
        }
    }
}

private struct UpdateMenuItems: View {
    let updater: UpdaterController

    var body: some View {
        if updater.isAvailable {
            Button("Check for Updates…") { updater.checkForUpdates() }
                .disabled(!updater.canCheckForUpdates)
            if let version = updater.readyVersion {
                Button("Restart to Update to \(version)") { updater.restartToUpdate() }
            }
        }
    }
}

/// The Updates part of the Settings window: the switch, Check Now, when PassAuth last checked, and the restart
/// offer while a downloaded update waits.
struct UpdateSettingsSection: View {
    @AppStorage(UpdatePolicy.key) private var automatic = true
    private let updater = UpdaterController.shared

    var body: some View {
        Section("Updates") {
            Toggle("Update PassAuth automatically", isOn: $automatic)
            Text(automatic
                 ? "PassAuth checks once a day, downloads a new version in the background, then asks you to restart."
                 : "PassAuth looks for a new version only when you choose Check for Updates.")
                .font(.footnote)
                .foregroundStyle(.secondary)
            if let version = updater.readyVersion {
                LabeledContent("PassAuth \(version) is ready") {
                    Button("Restart to Update") { updater.restartToUpdate() }
                }
            }
            LabeledContent("Last checked") {
                HStack {
                    Text(updater.lastUpdateCheckDate?.formatted(date: .abbreviated, time: .shortened) ?? "Never")
                        .foregroundStyle(.secondary)
                    Button("Check Now") { updater.checkForUpdates() }
                        .disabled(!updater.canCheckForUpdates)
                }
            }
            if !updater.isAvailable {
                Text("This build can't update itself. Download new versions from the PassAuth website.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
    }
}
