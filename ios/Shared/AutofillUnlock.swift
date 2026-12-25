import Foundation

/// How AutoFill can be unlocked on this device, in words. iOS gives an AutoFill extension too
/// little memory for the usual key protection (Argon2id with 128 MiB), so there it opens with
/// Face ID or Touch ID only, and somebody who has neither turned on must hear what to do.
public enum AutofillUnlock {
    /// The key protection an account has when its settings aren't known (the core's default).
    public static let defaultMemoryKiB: Int64 = 128 * 1024

    /// From this much memory on, the master password can't unlock AutoFill on an iPhone or iPad.
    public static func needsBiometrics(kdfMemoryKiB: Int64?) -> Bool {
        (kdfMemoryKiB ?? defaultMemoryKiB) >= defaultMemoryKiB
    }

    /// What is in the way of unlocking with Face ID or Touch ID, and how to change it; nil when it works.
    /// `denied`: it is set up, but turned off for PassAuth in the Settings app.
    static func fix(on: Bool, current: BiometryKind, denied: BiometryKind?) -> String? {
        if let denied { return BiometryKind.deniedNote(denied) }
        if !current.available { return "Set up Face ID or Touch ID in the Settings app first" + (on ? "." : ", then turn on unlocking with it in PassAuth (Settings → Account security).") }
        return on ? nil : "Turn on “Unlock with \(current.name)” in the PassAuth app (Settings → Account security) to unlock here."
    }

    /// The unlock sheet's note when the master password can't be used there.
    public static func sheetNote(on: Bool, current: BiometryKind, denied: BiometryKind?) -> String {
        "Your account's key protection needs more memory than iOS gives AutoFill. "
            + (fix(on: on, current: current, denied: denied) ?? "Unlock with \(current.name), or open the PassAuth app.")
    }

    /// Settings → AutoFill: what is missing before AutoFill can be unlocked; nil when nothing is.
    /// With the vault timeout "never" AutoFill opens with the kept keys, so there is nothing to unlock.
    public static func settingsNote(kdfMemoryKiB: Int64?, timeout: VaultTimeout, on: Bool, current: BiometryKind, denied: BiometryKind?) -> String? {
        guard timeout != .never, needsBiometrics(kdfMemoryKiB: kdfMemoryKiB) else { return nil }
        if let denied { return BiometryKind.deniedNote(denied) + " AutoFill can't be unlocked without it." }
        if !current.available { return "AutoFill opens with Face ID or Touch ID. Set up Face ID or Touch ID in the Settings app first" + (on ? "." : ", then turn it on in Account security.") }
        return on ? nil : "To unlock AutoFill, turn on \(current.name) in Account security."
    }
}

/// Whether a vault fits in what iOS leaves an AutoFill extension (about 120 MB in all; an extension
/// that goes over it is ended without a word). Measured on vaults of 20 to 67 MB: opening the copy
/// takes up to 4.6 times its size, a sync after that up to 6 times more.
public enum AutofillRoom {
    static let toOpen: UInt64 = 5
    static let toSync: UInt64 = 6
    /// To check what a background refresh kept, next to the copy already open.
    static let toAdopt: UInt64 = 10
    static let margin: UInt64 = 8 << 20

    /// `copy`: the size of the account's stored copy; `available`: nil where there is no limit.
    static func fits(_ times: UInt64, copy: UInt64, available: UInt64?) -> Bool {
        guard let available else { return true }
        return available >= margin && (available - margin) / times >= copy
    }

    public static let tooLargeTitle = "Your vault is too large for AutoFill"
    public static let tooLargeText = "It needs more memory than iOS gives AutoFill. Open PassAuth and copy what you need from there."
}
