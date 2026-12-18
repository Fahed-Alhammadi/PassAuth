import Foundation

/// The "Update PassAuth automatically" setting (global rule §15) and what it allows. No Sparkle here, so the
/// logic tests (PassAuthAutoFillTests) can run it without the app.
///
/// On (the default): a check once a day, the update downloaded in the background, then "Restart to update".
/// Off: PassAuth looks for a new version only when the user chooses Check for Updates. A check the user starts
/// always runs. Development builds and test runs never check by themselves.
enum UpdatePolicy {
    /// UserDefaults key of the switch; absent means on.
    static let key = "autoUpdate"
    /// Once a day.
    static let checkInterval: TimeInterval = 86_400

    /// The kinds of check Sparkle asks about.
    enum Check: Equatable {
        /// Check for Updates… (menu or Settings).
        case user
        /// The daily check.
        case background
        /// Sparkle's quiet look for information only.
        case probe
    }

    static func isOn(_ defaults: UserDefaults) -> Bool {
        defaults.object(forKey: key) as? Bool ?? true
    }

    /// Whether checks and downloads may run by themselves.
    static func isAutomatic(_ defaults: UserDefaults, isDevelopment: Bool) -> Bool {
        !isDevelopment && isOn(defaults)
    }

    /// Whether this build gets an updater at all (the menu item, Settings' Check Now). A development build
    /// (Debug, or a `.dev` bundle ID) would install the release app over itself (global rule §16): none, unless a
    /// local feed was given at launch (`-PAUpdateFeedURL <url>`) to try an update by hand.
    static func isAvailable(hasFeedKeys: Bool, testRun: Bool, development: Bool, debugFeedURL: String?) -> Bool {
        guard hasFeedKeys, !testRun else { return false }
        guard development else { return true }
        return !(debugFeedURL ?? "").trimmingCharacters(in: .whitespaces).isEmpty
    }

    /// Whether Sparkle may run a check of this kind now.
    static func mayCheck(_ check: Check, automatic: Bool) -> Bool {
        check == .user || automatic
    }
}
