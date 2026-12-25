import Foundation

public let maxAccounts = 5

/// Vault timeout, like the extension's (minutes of inactivity, or a special trigger).
public enum VaultTimeout: String, Codable, CaseIterable, Sendable {
    case immediately, min1 = "1", min5 = "5", min15 = "15", min30 = "30", hour1 = "60", hour4 = "240", restart, never

    public var label: String {
        switch self {
        case .immediately: "Immediately"
        case .min1: "1 minute"
        case .min5: "5 minutes"
        case .min15: "15 minutes"
        case .min30: "30 minutes"
        case .hour1: "1 hour"
        case .hour4: "4 hours"
        case .restart: "On app restart"
        case .never: "Never"
        }
    }

    /// Minutes of inactivity; nil for the special triggers (0 = immediately).
    public var minutes: Int? {
        switch self {
        case .immediately: 0
        case .restart, .never: nil
        default: Int(rawValue)
        }
    }
}

public enum TimeoutAction: String, Codable, CaseIterable, Sendable {
    case lock, logout
}

public enum ThemeMode: String, Codable, CaseIterable, Sendable {
    case system, light, dark
}

/// App settings (shared by all accounts), mirroring the extension's and Android's `Settings`.
public struct Settings: Codable, Equatable, Sendable {
    public var vaultTimeout: VaultTimeout = .min15
    public var timeoutAction: TimeoutAction = .lock
    public var autoCopyTotp = true
    /// Seconds; 0 = never.
    public var clearClipboard = 30
    public var showIcons = true
    /// Resolves a website's "default" match; never `.default` itself.
    public var defaultMatch: UrlMatch = .domain
    /// macOS AutoFill: when `defaultMatch` was last changed (unix ms; 0 = never), against the
    /// desktop app's shared setting (`DesktopSettings`): the newer change wins.
    public var defaultMatchChangedAt: Int64 = 0
    public var theme: ThemeMode = .system
    /// Offer to save new logins and update changed passwords (AutoFill).
    public var askToSave = true
    /// AutoFill: also give the system's suggestion list the logins it can't hold to one site (Host, Exact,
    /// Starts with, same user name under one base domain; `IdentityMapper`). Off: those go through "PassAuth…".
    /// Default on since 0.15.10 (rows labelled "user · item name"); `suggestAllLoginsChosen` = the user set it
    /// themselves, so installs that never touched it (stored false, the old default) move to the new default.
    public var suggestAllLogins = true
    public var suggestAllLoginsChosen = false
    /// AutoFill: "PassAuth…" fills at once when exactly one password login matches the page (no list shown).
    public var fillSingleMatch = true
    /// What AutoFill does on this platform. iOS works as it did in 0.15.2 (the owner's choice after
    /// testing 0.15.2–0.15.6): every login goes to the system's suggestions, rows show the user name
    /// only, and "PassAuth…" always opens the list; the stored switches apply on macOS only.
    public var suggestsEveryLogin: Bool {
        #if os(iOS)
        true
        #else
        suggestAllLogins
        #endif
    }
    public var namesSuggestionRows: Bool {
        #if os(iOS)
        false
        #else
        true
        #endif
    }
    /// iOS and macOS: base domains with logins on several hosts get no system suggestions ("Passwords" /
    /// "PassAuth…" → PassAuth's list picks by the page; `IdentityMapper` `skipSharedDomains`). iOS since 0.15.13,
    /// macOS since desktop 0.15.12, after the owner tried it on iOS.
    public var skipsSharedDomains: Bool { true }
    public var fillsSingleMatch: Bool {
        #if os(iOS)
        false
        #else
        fillSingleMatch
        #endif
    }
    /// Never offer to save on these sites (base domains, as the extension and Android).
    public var neverSave: [String] = []
    /// The generator's options (Generator tab, and AutoFill's password generation).
    public var generator = GeneratorSettings()
    /// The permissions screen: shown once, and what iOS doesn't report itself.
    public var permissions = PermissionMemory()
    /// Background App Refresh of the offline copy, in minutes between runs (iOS decides the
    /// actual timing); 0 = off. Options: 0, 30, 60, 120, 360, 720.
    public var backgroundSyncMinutes = 120
    /// The vault timeout was lowered to the server's longest one (policy
    /// `max_vault_timeout_minutes`); Settings says so until the user picks a timeout.
    public var vaultTimeoutLowered = false

    public init() {}

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = Settings()
        vaultTimeout = c.lenient(.vaultTimeout, d.vaultTimeout)
        timeoutAction = c.lenient(.timeoutAction, d.timeoutAction)
        autoCopyTotp = c.lenient(.autoCopyTotp, d.autoCopyTotp)
        clearClipboard = c.lenient(.clearClipboard, d.clearClipboard)
        showIcons = c.lenient(.showIcons, d.showIcons)
        defaultMatch = c.lenient(.defaultMatch, d.defaultMatch)
        if defaultMatch == .default { defaultMatch = .domain }
        defaultMatchChangedAt = c.lenient(.defaultMatchChangedAt, d.defaultMatchChangedAt)
        theme = c.lenient(.theme, d.theme)
        askToSave = c.lenient(.askToSave, d.askToSave)
        suggestAllLoginsChosen = c.lenient(.suggestAllLoginsChosen, d.suggestAllLoginsChosen)
        suggestAllLogins = suggestAllLoginsChosen ? c.lenient(.suggestAllLogins, d.suggestAllLogins) : d.suggestAllLogins
        fillSingleMatch = c.lenient(.fillSingleMatch, d.fillSingleMatch)
        neverSave = c.lenient(.neverSave, d.neverSave)
        generator = c.lenient(.generator, d.generator)
        permissions = c.lenient(.permissions, d.permissions)
        backgroundSyncMinutes = c.lenient(.backgroundSyncMinutes, d.backgroundSyncMinutes)
        vaultTimeoutLowered = c.lenient(.vaultTimeoutLowered, d.vaultTimeoutLowered)
    }
}

/// Password / passphrase generator options, shared by the app and the AutoFill extension.
/// Defaults as the core's `PasswordOptions` / `PassphraseOptions`.
public struct GeneratorSettings: Codable, Equatable, Sendable {
    public var passphrase = false
    public var length = 20
    public var uppercase = true
    public var lowercase = true
    public var digits = true
    public var symbols = true
    public var avoidAmbiguous = false
    public var words = 5
    public var separator = "-"
    public var capitalize = true
    public var includeNumber = true

    public init() {}

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = GeneratorSettings()
        passphrase = c.lenient(.passphrase, d.passphrase)
        length = min(max(c.lenient(.length, d.length), 8), 128)
        uppercase = c.lenient(.uppercase, d.uppercase)
        lowercase = c.lenient(.lowercase, d.lowercase)
        digits = c.lenient(.digits, d.digits)
        symbols = c.lenient(.symbols, d.symbols)
        avoidAmbiguous = c.lenient(.avoidAmbiguous, d.avoidAmbiguous)
        words = min(max(c.lenient(.words, d.words), 3), 20)
        separator = String(c.lenient(.separator, d.separator).prefix(3))
        capitalize = c.lenient(.capitalize, d.capitalize)
        includeNumber = c.lenient(.includeNumber, d.includeNumber)
    }
}

/// Access and refresh token of a signed-in account (kept in the Keychain).
public struct Tokens: Codable, Equatable, Sendable {
    public var access: String
    public var refresh: String

    public init(access: String, refresh: String) {
        self.access = access
        self.refresh = refresh
    }
}

/// One account on this device. Secrets (tokens, unlocked keys) live in the Keychain
/// ([Secrets]); this part is stored in an encrypted file in the App Group container.
public struct AccountData: Codable, Equatable, Sendable {
    public var server = ""
    public var email = ""
    /// Profile name, for the account initials.
    public var name = ""
    public var lastSync: Double = 0
    /// The account bundle (encrypted keys) from the server, as JSON.
    public var bundle: String?
    /// The account id the core authenticated: set by an unlock with the master password (or
    /// another device's approval), whose bundle opened under the Account Key (round 5, iOS H).
    /// Kept session bytes are restored only under it, and a bundle with another `account_id` is
    /// never stored. nil for records from before (until their next unlock).
    public var accountId: String?
    /// Face ID / Touch ID unlock is set up (session bytes in a biometry-bound Keychain item).
    public var biometric = false
    /// The server's `/api/config` `features` when last asked (`featuresAt`, unix seconds); nil
    /// until then. Optional, so files written before they existed decode.
    public var features: [String]?
    public var featuresAt: Double?
    /// The server's API version (`/api/config` `api`, kept with `features`); nil until asked
    /// and from older servers without one.
    public var api: Int?
    /// The server's account policies (`/api/config` `policies`, kept with `features`); nil until
    /// asked or from servers without the `policies` feature.
    public var policies: Policies?
    /// The version (`/sync` `user.avatar_seq`) of the profile picture cached on this device
    /// (`AvatarCache`, the app only); nil when none was ever fetched, 0 = the account has none.
    public var avatarSeq: Int64?
    /// How many offline changes wait on this device (the list itself is sealed with the account
    /// key): the warnings before Sign out and Change server read it while the account is locked.
    public var offlineChanges: Int?

    public init(server: String = "", email: String = "") {
        self.server = server
        self.email = email
    }

    var isListed: Bool { !server.isEmpty && !email.isEmpty }
}

/// Non-secret state: accounts, settings, device id.
public struct StoredFile: Codable, Equatable, Sendable {
    public var deviceId = ""
    public var activeId = ""
    public var accounts: [String: AccountData] = [:]
    public var settings = Settings()
    /// Account order (oldest first), for stable lists.
    public var order: [String] = []
    /// Fingerprint of the records last written to the system credential identity store
    /// (`CredentialIdentitySync`), "" after it was emptied, nil when unknown: a process that
    /// starts fresh (macOS runs the extension per request) skips rewriting an unchanged store.
    /// Optional, so files written before it exists decode (`decodeIfPresent`).
    public var identityFingerprint: String?
    /// While an account is being added (its empty record is the active one): the account that was
    /// active before, which AutoFill goes on using. Optional, as above.
    public var previousId: String?

    /// The active record is one that "Add account" started and nobody signed in to yet.
    func isAdding(tokens: [String: Tokens]) -> Bool {
        tokens[activeId] == nil && accounts[activeId].map { !$0.isListed } ?? false
    }

    /// The signed-in account to go on with while another one is being added: the one used before,
    /// else the first in the list; nil when there is none.
    func accountBeforeAdding(tokens: [String: Tokens]) -> String? {
        ([previousId].compactMap { $0 } + order).first { accounts[$0]?.isListed == true && tokens[$0] != nil }
    }
}

/// Secrets kept in the Keychain (this device only, never backed up).
/// A new Secret Key on its way: kept from before the server is asked to use it until the user says
/// it is saved, so a lost answer (or the app ending) never leaves an account whose key nobody has.
public struct PendingSecretKey: Codable, Equatable, Sendable {
    public var key: String
    /// `wrapped_account_key` of the bundle made with it: the server has the key once it has this.
    public var wrapped: String
}

public struct Secrets: Codable, Equatable, Sendable {
    public var tokens: [String: Tokens] = [:]
    /// Two-step "remember this device" tokens, keyed `server|email`.
    public var rememberTokens: [String: String] = [:]
    /// Secret Keys that opened an account, keyed `server|email` (lower-case email). Versions up to
    /// 0.18.1 kept one per email, whatever the server: such an entry (no `://` in its key) stays,
    /// only as a candidate, until it has opened an account (`keepSecretKey`), so none is ever lost.
    public var secretKeys: [String: String] = [:]
    /// Unlocked keys (base64 session bytes), only while the vault timeout is "never".
    public var persistedKeys: [String: String] = [:]
    /// New Secret Keys not confirmed as saved, keyed `server|email` (nil: none, and older files).
    public var pendingSecretKeys: [String: PendingSecretKey]?

    static func accountKey(server: String, email: String) -> String {
        "\(server)|\(email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())"
    }

    private static func mail(_ email: String) -> String { email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }

    /// The Secret Key kept for an account: its own, else one an earlier version kept for the email.
    func secretKey(server: String, email: String) -> String? {
        secretKeys[Self.accountKey(server: server, email: email)] ?? secretKeys[Self.mail(email)]
    }

    /// The Secret Keys to try for an account when none is typed, the likeliest first: its own, a
    /// new one still pending, one an earlier version kept for the email.
    func secretKeyCandidates(server: String, email: String) -> [String] {
        let id = Self.accountKey(server: server, email: email)
        var out: [String] = []
        for k in [secretKeys[id], pendingSecretKeys?[id]?.key, secretKeys[Self.mail(email)]] {
            if let k, !k.isEmpty, !out.contains(k) { out.append(k) }
        }
        return out
    }

    /// An entry an earlier version kept (by email alone) for this address.
    func hasOlderSecretKey(_ email: String) -> Bool { secretKeys[Self.mail(email)] != nil }

    /// `key` opened this account: it is the one kept for it. An earlier version's entry with the
    /// same key, under this address or one the account had before, has found its account and goes.
    /// One with another key may be another server's and stays, and so does one that another record
    /// of `others` has nothing else than (the same account on a server that moved, say).
    mutating func keepSecretKey(_ key: String, server: String, email: String, others: [AccountData]) {
        secretKeys[Self.accountKey(server: server, email: email)] = key
        dropOlder(key, others: others)
    }

    private mutating func dropOlder(_ key: String, others: [AccountData]) {
        for (mail, _) in secretKeys.filter({ !$0.key.contains("://") && $0.value == key }) where !neededByOthers(mail, others) {
            secretKeys[mail] = nil
        }
    }

    /// One of `others` with this address has no Secret Key of its own yet: the older entry may be its.
    private func neededByOthers(_ mail: String, _ others: [AccountData]) -> Bool {
        others.contains { $0.isListed && Self.mail($0.email) == mail && secretKeys[Self.accountKey(server: $0.server, email: $0.email)] == nil }
    }

    /// The account no longer uses a Secret Key, or is gone: its own entry goes, and an earlier
    /// version's with the same key. Without an entry of its own, the older one for its address goes,
    /// unless one of `others` may need it. An older entry with another key isn't this account's (its
    /// own was proven by opening it), so it stays, also for an account signed out of meanwhile.
    mutating func forgetSecretKey(server: String, email: String, others: [AccountData]) {
        if let own = secretKeys.removeValue(forKey: Self.accountKey(server: server, email: email)) {
            dropOlder(own, others: others)
        } else if !neededByOthers(Self.mail(email), others) {
            secretKeys[Self.mail(email)] = nil
        }
    }

    /// The user had this device forget the account's Secret Key. An account of `others` with the same
    /// email that has only the older entry gets it as its own first, so none is left for this one.
    mutating func forgetSecretKeyByChoice(server: String, email: String, others: [AccountData]) {
        let own = secretKeys[Self.accountKey(server: server, email: email)]
        if let older = secretKeys[Self.mail(email)], own == nil || own == older {
            for o in others where o.isListed && Self.mail(o.email) == Self.mail(email) {
                let key = Self.accountKey(server: o.server, email: o.email)
                if key != Self.accountKey(server: server, email: email), secretKeys[key] == nil { secretKeys[key] = older }
            }
        }
        forgetSecretKey(server: server, email: email, others: others)
    }

    /// What is kept under the address `from` of an account on `server` goes to its address `to`,
    /// replacing what is there: the entries under the old name are the ones this account uses.
    /// Without an old entry the new one stays. The old entries go unless one of `others` (the other
    /// account records on this device) still uses them. An earlier version's entry (by email alone)
    /// is copied and stays, since it may be another server's; it goes once its key has opened an
    /// account (`keepSecretKey`) or is forgotten. `keepKey` / `keepToken`: one that is under
    /// the new name already came with the sign-in that brought the new address, so it stays.
    mutating func move(server: String, from: String, to: String, others: [AccountData], keepKey: Bool = false, keepToken: Bool = false) {
        let old = Self.accountKey(server: server, email: from), new = Self.accountKey(server: server, email: to)
        guard old != new else { return }
        let shared = others.contains { $0.isListed && Self.accountKey(server: $0.server, email: $0.email) == old }
        if let key = secretKeys[old] ?? secretKeys[Self.mail(from)] {
            if !keepKey || secretKeys[new] == nil { secretKeys[new] = key }
        }
        if !shared { secretKeys[old] = nil }
        if let token = rememberTokens[old] {
            if !keepToken || rememberTokens[new] == nil { rememberTokens[new] = token }
            if !shared { rememberTokens[old] = nil }
        }
        if var pending = pendingSecretKeys, let p = pending[old] {
            pending[new] = p
            if !shared { pending[old] = nil }
            pendingSecretKeys = pending
        }
    }

    mutating func setPending(_ p: PendingSecretKey?, server: String, email: String) {
        var all = pendingSecretKeys ?? [:]
        all[Self.accountKey(server: server, email: email)] = p
        pendingSecretKeys = all.isEmpty ? nil : all
    }
}

/// Everything the app keeps, as one value (split between file and Keychain on disk).
public struct Stored: Equatable, Sendable {
    public var file = StoredFile()
    public var secrets = Secrets()
    /// Read by the AutoFill extension (set by `SecureStore`, never stored).
    var forExtension = false

    public init() {}

    /// The active account. The AutoFill extension keeps to the account that was active before while
    /// the app is adding one; the app's own choice (`file.activeId`) is never changed for that.
    public var activeId: String {
        guard forExtension, file.isAdding(tokens: secrets.tokens), let id = file.accountBeforeAdding(tokens: secrets.tokens) else { return file.activeId }
        return id
    }
    public var active: AccountData? { file.accounts[activeId] }
    public var settings: Settings { file.settings }

    public func tokens(_ id: String) -> Tokens? { secrets.tokens[id] }

    /// Every account record but `id`.
    func others(_ id: String) -> [AccountData] { file.accounts.filter { $0.key != id }.map(\.value) }

    /// The server knows account `id` by another address than this device (its email was changed):
    /// the record takes it, and what is kept under the old one (Secret Key, "remember this device"
    /// token, pending Secret Key) goes along, in the one store update this is part of. Nothing
    /// changes while another account on this device already uses the new address on the same server:
    /// the old one keeps signing in. One on another server is in the way only while a Secret Key an
    /// earlier version kept by email alone is involved (for the new address, or the only one this
    /// account has): whose it is shows at the next unlock with the master password, and the address
    /// moves at the sync after that. Doing it twice changes nothing.
    mutating func adoptEmail(_ id: String, _ email: String) {
        let next = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let a = file.accounts[id], a.isListed, !next.isEmpty, a.email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() != next.lowercased() else { return }
        let others = others(id)
        let using = others.filter { $0.isListed && $0.email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == next.lowercased() }
        let older = secrets.hasOlderSecretKey(next)
            || (secrets.secretKeys[Secrets.accountKey(server: a.server, email: a.email)] == nil && secrets.hasOlderSecretKey(a.email))
        guard !using.contains(where: { older || $0.server == a.server }) else { return }
        secrets.move(server: a.server, from: a.email, to: next, others: others)
        file.accounts[id]?.email = next
    }

    /// Account `id` was deleted on its server: what is kept under the address it has now goes
    /// (Secret Key, "remember this device" token, pending Secret Key).
    mutating func forgetSecretsOfDeleted(_ id: String) {
        guard let a = file.accounts[id] else { return }
        let email = a.email.lowercased()
        secrets.forgetSecretKey(server: a.server, email: email, others: others(id))
        secrets.rememberTokens[Secrets.accountKey(server: a.server, email: email)] = nil
        secrets.setPending(nil, server: a.server, email: email)
    }

    /// The longest vault timeout the servers of the signed-in accounts allow (the strictest
    /// policy; the timeout locks every account), in minutes; 0 = no limit.
    public var timeoutLimit: Int {
        PolicyRules.strictestLimit(file.accounts.compactMap { id, a in tokens(id) == nil ? nil : a.policies?.maxVaultTimeoutMinutes })
    }
}
