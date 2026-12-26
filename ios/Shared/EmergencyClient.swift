import Foundation
import PassAuthCore

/// Emergency access requests and keys: the web vault's `emergency-client.ts`, with the same steps
/// and the same refusals (`Emergency` has the rules). Confirming a contact makes an emergency key
/// for the access, after the user compared the contact's fingerprint with them: sealed to the
/// contact, wrapped by this account's key, and wrapping the key of each personal vault. Only keys
/// this app found to be this account's alone are ever wrapped, whatever the server lists.
///
/// The roster (sealed with the account key) lists the accesses this account's apps may add wraps
/// for: confirming adds the access first, removing takes it out first, and every write (and every
/// fill) drops accesses the server no longer lists. The fill never acts on a roster older than the
/// newest this device opened, nor on one that doesn't open. Each device keeps its last trusted
/// roster (sealed, in the Keychain) to compare with.
///
/// Written against small interfaces (`EmergencyEnvironment`) so its flows run in unit tests against
/// a fake server and a fake account (`EmergencyClientTests`, the web's `emergency-client.test.ts`).

/// An emergency key handle (the core's `EmergencyKey`; a fake in tests).
public protocol EmergencyKeyHandle: AnyObject {
    func sealFor(contactPublicKey: String, grantorId: String, grantId: String) throws -> String
}

/// What the server says about a vault an emergency contact may get, fetched before anything is
/// decided.
public struct KeyEvidence: Equatable, Sendable {
    /// What this sync had verified when it was fetched.
    public var roster: String?
    public var epoch: Int64
    /// The members' user ids (nil: an answer that can't be read), with the key epoch and the
    /// version of the member list (0: none) the same answer names.
    public var members: [String]?
    public var membersEpoch: Int64?
    public var membersRoster: Int64
    /// Every member list from version 1.
    public var chain: [String]?

    public init(roster: String? = nil, epoch: Int64, members: [String]? = nil, membersEpoch: Int64? = nil, membersRoster: Int64, chain: [String]? = nil) {
        self.roster = roster
        self.epoch = epoch
        self.members = members
        self.membersEpoch = membersEpoch
        self.membersRoster = membersRoster
        self.chain = chain
    }
}

/// Whether a vault's key may go to an emergency contact. Only `mine` is a yes.
public enum KeyVerdict: Sendable {
    /// Only this account holds, or ever held, the key.
    case mine
    /// Someone else may know this key: the vault needs a new one.
    case given
    /// The server lists more people, or the vault isn't this account's own.
    case others
    /// The vault changed since the evidence was fetched.
    case moved
    /// It couldn't be checked.
    case unknown
}

/// A vault's key wrapped for a contact, with the epoch of that key, or why it wasn't.
public enum EmergencyWrap: Equatable, Sendable {
    case wrapped(String, epoch: Int64)
    case refused(KeyVerdict)
}

/// The account's keys as emergency access uses them (the core's `Account`; a fake in tests).
public protocol EmergencyAccountKeys: AnyObject {
    func newEmergencyKey(grantId: String) throws -> (key: EmergencyKeyHandle, wrapped: String)
    func openEmergencyKey(grantId: String, wrapped: String) throws -> EmergencyKeyHandle
    func sealRoster(_ json: String) throws -> String
    func openRoster(_ sealed: String) throws -> String
}

/// The highest roster version this device opened and the last trusted (sealed) roster, per user.
public protocol RosterMemory: AnyObject {
    func load(_ userId: String) -> (version: Int64, sealed: String?)
    func save(_ userId: String, version: Int64, sealed: String?)
}

/// What the client needs of the app.
public struct EmergencyEnvironment {
    /// A signed-in API call (`path` below `/api`).
    public var api: (_ path: String, _ body: JSON?, _ method: String?, _ headers: [String: String]) async throws -> JSON
    /// The unlocked account's keys; nil while locked.
    public var keys: () -> EmergencyAccountKeys?
    /// This account's user id on the server.
    public var me: () -> String
    /// The vaults as the app's latest sync shows them.
    public var vaults: () -> [Emergency.OwnVault]
    /// The server's `/api/config` `features` (nil: couldn't be read).
    public var features: () async -> [String]?
    /// A reauth token for the master password and, when this device doesn't keep it, the typed
    /// Secret Key (throws for a wrong one).
    public var reauth: (_ password: String, _ secretKey: String?) async throws -> String
    /// Replace the keys of these vaults (after a contact who held keys was removed): only those
    /// the replacement's own members answer shows this account has alone (the set that decides is
    /// the set the replacement uses).
    public var rotate: (_ vaultIds: [String]) async throws -> KeyReplacement
    /// Ask the server about a vault (nil: it can't be judged). Throws when it can't be asked.
    public var evidence: (_ vaultId: String) async throws -> KeyEvidence?
    /// Judge a vault's key with that and wrap it with the emergency key, in one step.
    public var wrap: (_ vaultId: String, KeyEvidence?, EmergencyKeyHandle) -> EmergencyWrap
    public var sync: () async throws -> Void
    public var memory: RosterMemory
    /// The vault notice about the roster (nil hides it).
    public var notice: (String?) -> Void
    /// The active account's id: an operation pins it when it starts, and its later steps are
    /// refused once another account is active (`EmergencyPin`).
    public var account: () -> String
    /// How many requests for access wait for this account's answer, after every reading of the list.
    public var waiting: (Int) -> Void

    public init(api: @escaping (String, JSON?, String?, [String: String]) async throws -> JSON, keys: @escaping () -> EmergencyAccountKeys?,
                me: @escaping () -> String, vaults: @escaping () -> [Emergency.OwnVault],
                features: @escaping () async -> [String]?, reauth: @escaping (String, String?) async throws -> String,
                rotate: @escaping ([String]) async throws -> KeyReplacement, sync: @escaping () async throws -> Void,
                memory: RosterMemory, notice: @escaping (String?) -> Void, account: @escaping () -> String = { "" },
                evidence: @escaping (String) async throws -> KeyEvidence? = { _ in nil },
                wrap: @escaping (String, KeyEvidence?, EmergencyKeyHandle) -> EmergencyWrap = { _, _, _ in .refused(.unknown) },
                waiting: @escaping (Int) -> Void = { _ in }) {
        self.waiting = waiting
        self.evidence = evidence
        self.wrap = wrap
        self.api = api
        self.keys = keys
        self.me = me
        self.vaults = vaults
        self.features = features
        self.reauth = reauth
        self.rotate = rotate
        self.sync = sync
        self.memory = memory
        self.notice = notice
        self.account = account
    }
}

/// The account an emergency operation started on (a task-local value, so operations running at
/// the same time each keep their own).
enum EmergencyPin {
    @TaskLocal static var account: String?
}

/// The roster as the Emergency access page needs it.
public struct RosterState: Equatable, Sendable {
    public enum Problem: Sendable { case older, unreadable }
    public var problem: Problem?
    /// The trusted roster; nil while there is a problem.
    public var roster: Roster?
    /// Accesses holding keys that the roster doesn't list (and didn't remove): "Confirm again".
    public var confirmAgain: Set<String> = []
    /// Accesses the roster removed: never confirmed again, only added as new contacts.
    public var removed: Set<String> = []
}

/// The server's roster for review before "Use the server's list".
public struct ServerRoster: Equatable, Sendable {
    /// The roster as it opened under the account's key; nil when the server has none.
    public var roster: Roster?
    public var entries: [ReviewedEntry]
}

/// What removing a contact did about vault keys.
public struct Removal: Equatable, Sendable {
    /// Vaults given a new key.
    public var rotated: Int
    /// The names of the vaults that still have the old one ("" for a vault without a name here).
    public var left: [String]

    public init(rotated: Int, left: [String] = []) {
        self.rotated = rotated
        self.left = left
    }
}

/// A grantor's vaults, decrypted for viewing: memory only.
public struct GrantorVault: Sendable {
    public struct Entry: Identifiable, Sendable {
        public let id: String
        public let vaultId: String
        public let item: Item
        public let deletedAt: Int64?
    }

    public let grant: Grant
    public let vaults: [(id: String, name: String)]
    public let items: [Entry]
    /// Items (and vaults' items) that couldn't be decrypted.
    public let failed: Int
    /// Vault manifests: the vaults whose items aren't the ones their manifest records (the vault
    /// warning is shown; the view is read-only either way).
    public var unverified: Set<String> = []
    /// The vaults that have no manifest: nothing could be checked (said in the view, no warning).
    public var unchecked: Set<String> = []
}

public enum EmergencyText {
    public static let locked = "The vault is locked. Unlock it and try again."
    public static let unexpected = "The server sent an unexpected response. Try again."
    public static let serverTooOld = "Your PassAuth server needs an update before emergency contacts can be confirmed or their vaults viewed. Ask the server's admin."
    public static let appTooOld = "This emergency access uses keys this version of PassAuth can't open. Update PassAuth, then try again."
    public static let vaultsChanged = "Your vaults changed while this was being saved. Try again."
    public static let notOurs = "This access's key wasn't made by your account. Remove the contact, then name them again."
    public static let rolledBack = "Your server sent an older list of emergency contacts, so PassAuth didn't change their access. Ask your server's admin."
    public static let unreadable = "Your server sent a list of emergency contacts that PassAuth can't open, so PassAuth didn't change their access. Ask your server's admin."
    public static let notListed = "This emergency contact is no longer on your server's list. Pull to refresh."
    public static let rosterChanged = "Your server's list of emergency contacts changed meanwhile. Check it again before you continue."
    public static let accountChanged = "Another account became active meanwhile, so this was stopped. Switch back and try again."
    public static let notShared = "PassAuth couldn't check that every vault your server lists as personal is yours alone (one may be shared, or couldn't be opened here), so nothing was confirmed. Pull to refresh and try again."

    static func keyChanged(_ who: String) -> String { "\(who)'s key changed. Check their fingerprint again before you confirm them." }
}

@MainActor
public final class EmergencyClient {
    let env: EmergencyEnvironment
    private var filling: Task<Void, Error>?
    private var fillAgain = false

    public init(_ env: EmergencyEnvironment) {
        self.env = env
    }

    private static func path(_ id: String, _ rest: String = "") -> String { "/emergency-access/\(VaultRepository.pathPart(id))\(rest)" }

    private func call(_ path: String, body: JSON? = nil, method: String? = nil, headers: [String: String] = [:]) async throws -> JSON {
        try checkPin()
        return try await env.api(path, body, method, headers)
    }

    private func reauth(_ password: String, _ secretKey: String?) async throws -> String {
        try checkPin()
        return try await env.reauth(password, secretKey)
    }

    private func sync() async throws {
        try checkPin()
        try await env.sync()
    }

    /// Throws when the operation running started on another account than the active one.
    private func checkPin() throws {
        if let pinned = EmergencyPin.account, pinned != env.account() { throw UserError(EmergencyText.accountChanged) }
    }

    /// Run `body` with the active account pinned (kept when an outer operation pinned one).
    private func pinned<T>(_ body: () async throws -> T) async throws -> T {
        if EmergencyPin.account != nil { return try await body() }
        return try await EmergencyPin.$account.withValue(env.account()) { try await body() }
    }

    private func grantOf(_ j: JSON) throws -> Grant {
        guard let g = Emergency.readGrant(j) else { throw UserError(EmergencyText.unexpected) }
        return g
    }

    private func keys() throws -> EmergencyAccountKeys {
        try checkPin()
        guard let k = env.keys() else { throw UserError(EmergencyText.locked) }
        return k
    }

    public func listGrants() async throws -> GrantLists {
        let account = env.account()
        let lists = Emergency.readGrants(try await call("/emergency-access"))
        if env.account() == account { env.waiting(Emergency.requestsWaiting(lists.asGrantor)) }
        return lists
    }

    /// Throws unless the server gives contacts emergency keys (v2).
    private func requireEmergencyKeys() async throws {
        guard let f = await env.features() else { throw UserError("Can't reach your PassAuth server. Check the server address and your connection.") }
        if !f.contains(emergencyVaultKeysFeature) { throw UserError(EmergencyText.serverTooOld) }
    }

    /// Name a trusted contact (an account on this server with a verified email address).
    public func inviteContact(email: String, waitDays: Int) async throws -> Grant {
        do {
            return try grantOf(try await call("/emergency-access", body: ["grantee_email": .string(email.trimmingCharacters(in: .whitespacesAndNewlines)), "wait_days": .int(Int64(waitDays))]))
        } catch let e as ApiError where e.status == 404 {
            throw UserError("There's no account with that email address on this server, or it isn't verified yet. Your contact needs an account here first.")
        } catch let e as ApiError where e.status == 409 {
            throw UserError("This person is your emergency contact already.")
        }
    }

    // MARK: The roster

    private func seenVersion() -> Int64 { max(0, env.memory.load(env.me()).version) }

    /// Remember a roster this device trusts (the remembered version never goes down).
    private func rememberRoster(_ version: Int64, _ sealed: String?) {
        if version < seenVersion() { return }
        env.memory.save(env.me(), version: version, sealed: sealed)
    }

    /// This device's last trusted roster, opened with the account's key; nil when none.
    private func trustedRoster() -> Roster? {
        guard let k = env.keys(), let sealed = env.memory.load(env.me()).sealed, let json = try? k.openRoster(sealed) else { return nil }
        return Emergency.readRoster(json)
    }

    private struct Opened {
        var roster: Roster
        var seq: Int64
        var problem: RosterState.Problem?
    }

    /// The account's roster from a listing, opened with its key: empty before any is stored. A
    /// device that remembers nothing trusts the first roster it opens; a trusted one is remembered.
    private func openRoster(_ lists: GrantLists) throws -> Opened {
        let k = try keys()
        let seq = lists.rosterSeq ?? 0
        var roster: Roster? = Emergency.emptyRoster
        if let sealed = lists.roster {
            roster = (try? k.openRoster(sealed)).flatMap(Emergency.readRoster)
        }
        guard let roster else { return Opened(roster: Emergency.emptyRoster, seq: seq, problem: .unreadable) }
        if Emergency.rosterIsOlder(roster, seen: seenVersion()) { return Opened(roster: roster, seq: seq, problem: .older) }
        rememberRoster(roster.version, lists.roster)
        return Opened(roster: roster, seq: seq, problem: nil)
    }

    /// Seal `next` and store it with the compare-and-swap number `seq`, then remember it.
    private func writeRoster(_ next: Roster, seq: Int64) async throws {
        let sealed = try keys().sealRoster(Emergency.rosterJson(next))
        _ = try await call("/emergency-access/roster", body: ["roster": .string(sealed), "seq": .int(seq)], method: "PUT")
        rememberRoster(next.version, sealed)
    }

    private static func listedIds(_ lists: GrantLists) -> Set<String> { Set(lists.asGrantor.map(\.id)) }

    private static func problemText(_ p: RosterState.Problem) -> String { p == .older ? EmergencyText.rolledBack : EmergencyText.unreadable }

    /// Store the roster with one access added or taken out (nil: only the cleanup), and without the
    /// accesses the server no longer lists; once more on 409 `roster_changed`.
    private func changeRoster(_ change: Emergency.RosterChange?) async throws {
        var attempt = 0
        while true {
            let lists = try await listGrants()
            let opened = try openRoster(lists)
            if let p = opened.problem {
                env.notice(Self.problemText(p))
                if case .add? = change { throw UserError(Self.problemText(p)) }
                return
            }
            if case .add(let e)? = change, Emergency.isRemoved(opened.roster, e.id, grantorKeyHash: e.grantorKeyHash) {
                throw UserError(Emergency.removedText("This contact"))
            }
            guard let next = try Emergency.nextRoster(opened.roster, seen: seenVersion(), change, listed: Self.listedIds(lists)) else { return }
            do {
                try await writeRoster(next, seq: opened.seq + 1)
                return
            } catch let e as ApiError where attempt == 0 && e.hasCode("roster_changed") {
                attempt += 1
            }
        }
    }

    public func rosterState() async throws -> RosterState {
        guard env.keys() != nil else { return RosterState() }
        let lists = try await listGrants()
        let opened = try openRoster(lists)
        if let p = opened.problem { return RosterState(problem: p) }
        var state = RosterState(problem: nil, roster: opened.roster)
        for g in lists.asGrantor {
            let hash = g.grantorKey.map(Emergency.sha256b64)
            if Emergency.isRemoved(opened.roster, g.id, grantorKeyHash: hash) { state.removed.insert(g.id) }
            else if Emergency.needsConfirmAgain(g, opened.roster, grantorKeyHash: hash) { state.confirmAgain.insert(g.id) }
        }
        return state
    }

    /// The server's roster, opened with the account's key, for the user to review. Throws when it
    /// doesn't open: such a roster is never taken.
    public func loadServerRoster() async throws -> ServerRoster {
        let lists = try await listGrants()
        let k = try keys()
        guard let sealed = lists.roster else { return ServerRoster(roster: nil, entries: []) }
        guard let roster = (try? k.openRoster(sealed)).flatMap(Emergency.readRoster) else { throw UserError(EmergencyText.unreadable) }
        return ServerRoster(roster: roster, entries: Emergency.reviewRoster(roster, trusted: trustedRoster(), listed: Self.listedIds(lists)))
    }

    /// "Use the server's list", with the master password: exactly what was reviewed, written forward.
    public func useServerRoster(_ reviewed: ServerRoster, password: String, secretKey: String? = nil) async throws {
        try await pinned { try await useServerRosterPinned(reviewed, password: password, secretKey: secretKey) }
    }

    private func useServerRosterPinned(_ reviewed: ServerRoster, password: String, secretKey: String?) async throws {
        _ = try await reauth(password, secretKey)
        let lists = try await listGrants()
        let k = try keys()
        var current: Roster = Emergency.emptyRoster
        if let sealed = lists.roster {
            guard let r = (try? k.openRoster(sealed)).flatMap(Emergency.readRoster) else { throw UserError(EmergencyText.unreadable) }
            current = r
        }
        let same = reviewed.roster.map { lists.roster != nil && Emergency.rosterJson($0) == Emergency.rosterJson(current) } ?? (lists.roster == nil)
        if !same { throw UserError(EmergencyText.rosterChanged) }
        let next = try Emergency.restoredRosterForward(reviewed.entries, server: current, trusted: trustedRoster(), seen: seenVersion(), listedNow: Self.listedIds(lists))
        do {
            try await writeRoster(next, seq: (lists.rosterSeq ?? 0) + 1)
        } catch let e as ApiError where e.hasCode("roster_changed") {
            throw UserError(EmergencyText.rosterChanged)
        }
        env.notice(nil)
        try? await fill()
    }

    /// "Start a new list", with the master password, when the server's roster doesn't open.
    public func startNewRoster(password: String, secretKey: String? = nil) async throws {
        try await pinned { try await startNewRosterPinned(password: password, secretKey: secretKey) }
    }

    private func startNewRosterPinned(password: String, secretKey: String?) async throws {
        _ = try await reauth(password, secretKey)
        let lists = try await listGrants()
        if try openRoster(lists).problem != .unreadable { throw UserError("Your server's list of emergency contacts opens again. Pull to refresh.") }
        do {
            try await writeRoster(try Emergency.freshRoster(seen: seenVersion(), trusted: trustedRoster()), seq: (lists.rosterSeq ?? 0) + 1)
        } catch let e as ApiError where e.hasCode("roster_changed") {
            throw UserError("Your list of emergency contacts changed on another device just now. Try again.")
        }
        env.notice(nil)
    }

    // MARK: The keys

    private func ownVault(_ id: String) -> Emergency.OwnVault? { env.vaults().first { $0.id == id } }

    /// Everything the server has to say about the vaults it names, before any key is touched.
    /// `skipFailed`: a vault it couldn't be asked about is left out instead of stopping the rest.
    private func gather(_ wanted: [String], skipFailed: Bool = false) async throws -> [String: KeyEvidence?] {
        var out: [String: KeyEvidence?] = [:]
        for id in wanted where out[id] == nil {
            try checkPin()
            do {
                out.updateValue(Emergency.isOwn(ownVault(id)) ? try await env.evidence(id) : nil, forKey: id)
            } catch {
                if !skipFailed || error is CancellationError { throw error }
            }
        }
        return out
    }

    /// The keys of those vaults that are this account's alone, wrapped with `key`, and what became
    /// of the others (never wrapped). Not async: nothing changes between judging and wrapping.
    private func wrapVaults(_ key: EmergencyKeyHandle, _ ids: [String], _ evidence: [String: KeyEvidence?]) throws -> (wraps: [JSON], refused: [LeftOut]) {
        try checkPin()
        var wraps: [JSON] = []
        var refused: [LeftOut] = []
        var seen = Set<String>()
        for id in ids where seen.insert(id).inserted {
            let own = ownVault(id)
            switch Emergency.isOwn(own) ? env.wrap(id, evidence[id] ?? nil, key) : .refused(.others) {
            case .wrapped(let wrapped, let epoch): wraps.append(["vault_id": .string(id), "wrapped_key": .string(wrapped), "key_epoch": .int(epoch)])
            case .refused(let why): refused.append(LeftOut(id: id, name: own?.name ?? "", why: why))
            }
        }
        return (wraps, refused)
    }

    /// A vault whose key wasn't wrapped.
    private struct LeftOut {
        let id: String
        let name: String
        let why: KeyVerdict
    }

    /// The members' user ids of `GET /vaults/{id}/members`; nil when any row is malformed.
    nonisolated static func readMembers(_ j: JSON) -> [String]? {
        guard case .array(let list)? = j["members"] else { return nil }
        var out: [String] = []
        for m in list {
            guard case .object = m, let id = m["user_id"]?.string, !id.isEmpty, m["email"]?.string != nil, m["name"]?.string != nil,
                  let role = m["role"]?.string, !role.isEmpty, let pk = m["public_key"]?.string, !pk.isEmpty else { return nil }
            out.append(id)
        }
        return out
    }

    private static func vaultsMoved(_ e: Error) -> Bool {
        guard let a = e as? ApiError else { return false }
        return a.hasCode("emergency_vaults_changed") || a.hasCode("vault_key_changed")
    }

    private func currentAccess(_ id: String) async throws -> Grant {
        guard let g = try await listGrants().asGrantor.first(where: { $0.id == id }) else { throw UserError(EmergencyText.notListed) }
        return g
    }

    /// The grantor's step after the contact accepted (`g` as the user checked it, fingerprint
    /// included); see the web vault's `confirmContact`.
    @discardableResult
    public func confirmContact(_ g: Grant) async throws -> Grant {
        try await pinned { try await confirmPinned(g) }
    }

    private func confirmPinned(_ g: Grant) async throws -> Grant {
        try await requireEmergencyKeys()
        let who = Emergency.personName(g.grantee)
        if g.grantee.publicKey.isEmpty { throw UserError("\(who)'s account has no key to confirm. Ask them to sign in once, then try again.") }
        let lists = try await listGrants()
        guard let fresh = lists.asGrantor.first(where: { $0.id == g.id }) else { throw UserError(EmergencyText.notListed) }
        if fresh.grantee.publicKey != g.grantee.publicKey { throw UserError(EmergencyText.keyChanged(who)) }
        let opened = try openRoster(lists)
        if opened.problem == nil, Emergency.isRemoved(opened.roster, g.id, grantorKeyHash: fresh.grantorKey.map(Emergency.sha256b64)) {
            throw UserError(Emergency.removedText(who))
        }
        if Emergency.hasKeys(fresh) {
            try await confirmAgain(g)
            return try await currentAccess(g.id)
        }
        if fresh.status != .accepted { throw UserError(EmergencyText.vaultsChanged) }
        let made = try keys().newEmergencyKey(grantId: g.id)
        let sealed = try made.key.sealFor(contactPublicKey: g.grantee.publicKey, grantorId: g.grantor.id, grantId: g.id)
        try await changeRoster(.add(Emergency.rosterEntry(g, checkedContactKey: g.grantee.publicKey, grantorKeyHash: Emergency.sha256b64(made.wrapped))))
        var current = fresh
        var attempt = 0
        while true {
            let evidence = try await gather(current.missingVaults)
            let (wraps, refused) = try wrapVaults(made.key, current.missingVaults, evidence)
            // A vault that changed meanwhile: synced and tried once more, like the server's own answer.
            let moved = refused.contains { $0.why == .moved }
            if !refused.isEmpty && !(moved && attempt == 0) {
                if moved { throw UserError(EmergencyText.vaultsChanged) }
                throw UserError(refused.allSatisfy { $0.why == .given } ? Emergency.needsNewKeyText(refused.map(\.name)) : EmergencyText.notShared)
            }
            let body: JSON = ["sealed_key": .string(sealed), "grantor_key": .string(made.wrapped), "vault_keys": .array(wraps)]
            do {
                if moved { throw UserError(EmergencyText.vaultsChanged) }
                return try grantOf(try await call(Self.path(g.id, "/confirm"), body: body))
            } catch {
                if attempt == 0 && (moved || Self.vaultsMoved(error)) {
                    attempt += 1
                    try await sync()
                    let again = try await currentAccess(g.id)
                    if again.grantee.publicKey != g.grantee.publicKey { throw UserError(EmergencyText.keyChanged(who)) }
                    if again.status == .accepted {
                        current = again
                        continue
                    }
                }
                // The access holds a key now (this try's answer was lost, or another app confirmed first).
                if let now = try? await currentAccess(g.id), Emergency.hasKeys(now), now.grantee.publicKey == g.grantee.publicKey {
                    try await confirmAgain(g)
                    return now
                }
                throw error
            }
        }
    }

    /// "Confirm again": put an access that holds keys back into the roster, once the user checked
    /// the contact's fingerprint (`checked`). No new key is made.
    public func confirmAgain(_ checked: Grant) async throws {
        try await pinned { try await confirmAgainPinned(checked) }
    }

    private func confirmAgainPinned(_ checked: Grant) async throws {
        try await requireEmergencyKeys()
        let who = Emergency.personName(checked.grantee)
        let now = try await currentAccess(checked.id)
        if checked.grantee.publicKey.isEmpty || now.grantee.publicKey != checked.grantee.publicKey { throw UserError(EmergencyText.keyChanged(who)) }
        guard Emergency.hasKeys(now), let grantorKey = now.grantorKey else { throw UserError(EmergencyText.vaultsChanged) }
        let hash = Emergency.sha256b64(grantorKey)
        let opened = try openRoster(try await listGrants())
        if opened.problem == nil, Emergency.isRemoved(opened.roster, now.id, grantorKeyHash: hash) { throw UserError(Emergency.removedText(who)) }
        do {
            _ = try keys().openEmergencyKey(grantId: now.id, wrapped: grantorKey)
        } catch {
            throw UserError(EmergencyText.notOurs)
        }
        try await changeRoster(.add(Emergency.rosterEntry(checked, checkedContactKey: checked.grantee.publicKey, grantorKeyHash: hash)))
        try? await fill()
    }

    /// Add the wraps the server says are missing for the accesses the roster lists. One run at a
    /// time, and one more when asked again meanwhile. A vault that isn't this account's alone for
    /// sure is left out, and the notice names it; the others go on.
    public func fill() async throws {
        if let running = filling {
            fillAgain = true
            return try await running.value
        }
        let task = Task { @MainActor in
            // The last look at `fillAgain` and clearing `filling` happen in one step: a call
            // arriving after it starts a run of its own instead of joining one that has ended.
            defer { filling = nil }
            while true {
                fillAgain = false
                // Each run on the account active when it starts.
                try await EmergencyPin.$account.withValue(env.account()) { try await fillOnce() }
                if !fillAgain { return }
            }
        }
        filling = task
        try await task.value
    }

    private func fillOnce() async throws {
        guard let f = await env.features(), f.contains(emergencyAccessFeature), f.contains(emergencyVaultKeysFeature) else { return }
        guard env.keys() != nil else { return }
        let lists = try await listGrants()
        let opened = try openRoster(lists)
        if let p = opened.problem {
            env.notice(Self.problemText(p))
            return
        }
        var leftOut: [String: LeftOut] = [:]
        defer {
            func named(_ why: KeyVerdict) -> [String] { leftOut.values.filter { $0.why == why && !$0.name.isEmpty }.map(\.name).sorted() }
            // Not after a lock or an account switch: the notice has vault names.
            if env.keys() != nil, (try? checkPin()) != nil { env.notice(Emergency.leftOutText(given: named(.given), unknown: named(.unknown))) }
        }
        try await fillRoster(lists, opened.roster, &leftOut)
    }

    /// The fill for a roster this device trusts; `leftOut` takes the vaults that weren't wrapped.
    private func fillRoster(_ lists: GrantLists, _ trusted: Roster, _ leftOut: inout [String: LeftOut]) async throws {
        var roster = trusted
        let listed = Self.listedIds(lists)
        let pruned = Emergency.pruneRoster(roster, listed: listed)
        if pruned.count < roster.accesses.count {
            roster.accesses = pruned
            try? await changeRoster(nil)
        }
        var hashes: [String: String] = [:]
        for g in lists.asGrantor { if let k = g.grantorKey { hashes[k] = Emergency.sha256b64(k) } }
        let todo = Emergency.fillableAccesses(lists.asGrantor, roster, hashes: hashes)
        if todo.isEmpty { return }
        let evidence = try await gather(todo.flatMap(\.missingVaults), skipFailed: true)
        for g in todo {
            let vaults = g.missingVaults.filter { evidence[$0] != nil }
            guard !vaults.isEmpty, let gk = g.grantorKey, let k = env.keys() else { continue }
            guard let key = try? k.openEmergencyKey(grantId: g.id, wrapped: gk) else { continue }
            let (wraps, refused) = try wrapVaults(key, vaults, evidence)
            for r in refused { leftOut[r.id] = r }
            if wraps.isEmpty { continue }
            do {
                _ = try await call(Self.path(g.id, "/vault-keys"), body: ["vault_keys": .array(wraps)], method: "PUT")
            } catch {
                if !Self.vaultsMoved(error) { throw error }
            }
        }
    }

    // MARK: Requests

    /// Change the waiting period; a shorter one needs the master password.
    @discardableResult
    public func changeWait(_ id: String, days: Int, password: String?, secretKey: String? = nil) async throws -> Grant {
        var headers: [String: String] = [:]
        if let password { headers["x-reauth-token"] = try await reauth(password, secretKey) }
        return try grantOf(try await call(Self.path(id), body: ["wait_days": .int(Int64(days))], method: "PUT", headers: headers))
    }

    @discardableResult
    public func accept(_ id: String) async throws -> Grant { try grantOf(try await call(Self.path(id, "/accept"), method: "POST")) }

    /// Ask for access. `ownerEmailed`: whether the server sends the owner an email about it (nil:
    /// an older server, which doesn't say).
    @discardableResult
    public func requestAccess(_ id: String) async throws -> (grant: Grant, ownerEmailed: Bool?) {
        let answer = try await call(Self.path(id, "/request"), method: "POST")
        return (try grantOf(answer), answer["owner_emailed"]?.bool)
    }

    /// Approve a request now; needs the master password.
    @discardableResult
    public func approve(_ id: String, password: String, secretKey: String? = nil) async throws -> Grant {
        let token = try await reauth(password, secretKey)
        return try grantOf(try await call(Self.path(id, "/approve"), method: "POST", headers: ["x-reauth-token": token]))
    }

    @discardableResult
    public func reject(_ id: String) async throws -> Grant { try grantOf(try await call(Self.path(id, "/reject"), method: "POST")) }

    /// The grantor removes contact `g`: out of the roster first, then the access; when the contact
    /// held the key, each vault the server names that this account owns and has alone is given a new
    /// key now. Whether it could be given to a contact doesn't matter here: a new key for this
    /// account alone is always safe. Every vault that got none is reported (one with anyone else in
    /// it, one whose member list still names people, one that is too large or failed); the server
    /// keeps asking for it.
    public func removeContact(_ g: Grant) async throws -> Removal {
        try await pinned { try await removePinned(g) }
    }

    private func removePinned(_ g: Grant) async throws -> Removal {
        try await changeRoster(.remove(g.id, hash: g.grantorKey.map(Emergency.sha256b64)))
        let answer: JSON
        do {
            answer = try await call(Self.path(g.id), method: "DELETE")
        } catch let e as ApiError where e.status == 404 {
            return Removal(rotated: 0)
        }
        var out = Removal(rotated: 0)
        let own = Dictionary(env.vaults().map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        var seen = Set<String>()
        for id in Emergency.vaultsToRotate(answer) where seen.insert(id).inserted {
            var done = false
            if Emergency.isOwn(own[id]), (try? checkPin()) != nil {
                // One vault that can't be replaced doesn't keep the others from it.
                done = (try? await env.rotate([id]))?.rotated.contains(id) ?? false
            }
            if done { out.rotated += 1 } else { out.left.append(own[id]?.name ?? "") }
        }
        return out
    }

    /// The contact steps down or declines (never replaces anyone's keys). Already gone is done.
    public func leave(_ id: String) async throws {
        do {
            _ = try await call(Self.path(id), method: "DELETE")
        } catch let e as ApiError where e.status == 404 {}
    }

    /// The contact's view of an approved access: the grantor's personal vaults, decrypted into
    /// memory (`open` decrypts with the account's keys).
    public func grantorVaultData(_ id: String) async throws -> (grant: Grant, data: Emergency.GrantorVaultData) {
        try await requireEmergencyKeys()
        let answer = try await call(Self.path(id, "/vault"))
        guard let data = Emergency.readGrantorVault(answer), let grant = Emergency.readGrant(answer["grant"]), grant.id == id else {
            throw UserError(EmergencyText.unexpected)
        }
        if data.keyVersion != Emergency.keyVersion { throw UserError(data.keyVersion == nil ? EmergencyText.serverTooOld : EmergencyText.appTooOld) }
        return (grant, data)
    }
}

// MARK: The app's side

/// The core's emergency key (`VaultRepository.judgeAndWrap` wraps vault keys with it).
final class CoreEmergencyKey: EmergencyKeyHandle {
    let key: EmergencyKey

    init(_ key: EmergencyKey) {
        self.key = key
    }

    func sealFor(contactPublicKey: String, grantorId: String, grantId: String) throws -> String {
        try key.sealFor(contactPublicKey: contactPublicKey, grantorId: grantorId, grantId: grantId)
    }
}

/// The core's account as emergency access uses it.
final class CoreEmergencyAccount: EmergencyAccountKeys {
    let account: Account

    init(_ account: Account) {
        self.account = account
    }

    func newEmergencyKey(grantId: String) throws -> (key: EmergencyKeyHandle, wrapped: String) {
        let made = try account.newEmergencyKey(grantId: grantId)
        return (CoreEmergencyKey(made.key), made.wrapped)
    }

    func openEmergencyKey(grantId: String, wrapped: String) throws -> EmergencyKeyHandle {
        CoreEmergencyKey(try account.openEmergencyKey(grantId: grantId, wrapped: wrapped))
    }

    func sealRoster(_ json: String) throws -> String { try account.sealEmergencyRoster(json: json) }
    func openRoster(_ sealed: String) throws -> String { try account.openEmergencyRoster(sealed: sealed) }
}

/// The roster memory in this device's Keychain (`emergency-roster.<user id>`): the highest version
/// opened and the last trusted sealed roster. It outlives signing out, as the web vault's
/// `localStorage` copy does.
public final class KeychainRosterMemory: RosterMemory {
    public init() {}

    private static func account(_ userId: String) -> String { "emergency-roster.\(userId)" }

    public func load(_ userId: String) -> (version: Int64, sealed: String?) {
        guard !userId.isEmpty, let d = Keychain.read(Self.account(userId)), let j = try? JSON.parse(d) else { return (0, nil) }
        let v = j["version"]?.int ?? 0
        return (v > 0 ? v : 0, j["sealed"]?.string)
    }

    public func save(_ userId: String, version: Int64, sealed: String?) {
        guard !userId.isEmpty else { return }
        let j: JSON = ["version": .int(version), "sealed": sealed.map(JSON.string) ?? .null]
        Keychain.write(Self.account(userId), j.data)
    }
}

extension VaultRepository {
    /// The active account's emergency access client (made once; it always acts for the account
    /// that is active when it is called).
    public var emergency: EmergencyClient {
        if let c = emergencyClient { return c }
        let memory = KeychainRosterMemory()
        // Weak: the client outlives no repository (a fill may still run when one goes away).
        let locked = UserError(EmergencyText.locked)
        let env = EmergencyEnvironment(
            api: { [weak self] path, body, method, headers in
                guard let self else { throw locked }
                return try await self.api.call(self.activeId, path, body: body, method: method, headers: headers)
            },
            keys: { [weak self] in
                guard let self, self.vault != nil, let s = self.sessions[self.activeId] else { return nil }
                return CoreEmergencyAccount(s.account)
            },
            me: { [weak self] in self?.currentUserId ?? "" },
            vaults: { [weak self] in
                (self?.vault?.vaults ?? []).map { Emergency.OwnVault(id: $0.id, name: $0.name, role: $0.role, keyKind: $0.keyKind) }
            },
            features: { [weak self] in
                guard let self else { return nil }
                return await self.fetchConfig(self.activeId)?.features
            },
            reauth: { [weak self] password, secretKey in
                guard let self else { throw locked }
                return try await self.reauthToken(self.activeId, password: password, secretKey: secretKey)
            },
            rotate: { [weak self] ids in try await self?.rotateVaultKeys(ids, personalOnly: true) ?? KeyReplacement() },
            sync: { [weak self] in try await self?.sync() },
            memory: memory,
            notice: { [weak self] text in self?.emergencyNotice = text },
            account: { [weak self] in self?.activeId ?? "" },
            evidence: { [weak self] vid in try await self?.keyEvidence(vid) },
            wrap: { [weak self] vid, evidence, key in self?.judgeAndWrap(vid, evidence, key) ?? .refused(.unknown) },
            waiting: { [weak self] n in self?.noteEmergencyRequests(n) }
        )
        let c = EmergencyClient(env)
        emergencyClient = c
        return c
    }

    /// The list was just read: its number of waiting requests is newer than the last sync's.
    func noteEmergencyRequests(_ n: Int) {
        guard vault != nil else { return }
        if emergencyListed != n { emergencyListed = n }
        guard let known = served?.emergencyWaiting, known != n else { return }
        served?.emergencyWaiting = n
        // What the next local change starts from.
        if copy?.account == activeId { copy?.snapshot.emergencyWaiting = n }
    }

    /// Whether the active account's server offers emergency access, and with emergency keys;
    /// `email`: whether it sends email (nil: it doesn't say).
    public func emergencyConfig() async -> (enabled: Bool, keys: Bool, email: Bool?)? {
        guard let c = await fetchConfig(activeId) else { return nil }
        return (c.features.contains(emergencyAccessFeature), c.features.contains(emergencyVaultKeysFeature), c.emailEnabled)
    }

    /// Fetch and decrypt the personal vaults a grantor shared through an approved access: the
    /// sealed emergency key is opened for this, each vault key for its items; nothing is stored.
    public func openGrantorVault(_ id: String) async throws -> GrantorVault {
        let (grant, data) = try await emergency.grantorVaultData(id)
        guard let account = sessions[activeId]?.account else { throw UserError(EmergencyText.locked) }
        let opened: GrantorVault = try await core {
            let key: EmergencyKey
            do {
                key = try account.openSealedEmergencyKey(grantorId: grant.grantor.id, grantId: id, sealed: data.sealedKey)
            } catch {
                throw UserError("Your account's keys can't open the access \(Emergency.personName(grant.grantor)) gave you. Ask them to remove you as their emergency contact and name you again.")
            }
            var vaults: [(id: String, name: String)] = []
            var items: [GrantorVault.Entry] = []
            var failed = 0
            var unverified = Set<String>()
            var unchecked = Set<String>()
            for v in data.vaults {
                let rows = data.items.filter { $0.vaultId == v.id }
                guard let vk = try? key.openVaultKey(vaultId: v.id, wrapped: v.wrappedKey) else {
                    failed += rows.count
                    continue
                }
                // The vault's manifest against exactly the rows of this answer (nothing is
                // remembered for someone else's vault, nothing written).
                // The rows the core gets are built from the parsed fields only (id, where it is,
                // data), never the server's objects. A row that came without its key or data
                // (it couldn't be shown, so it would be a hidden item), or without a vault, is
                // a mismatch too.
                if v.manifestSeq > 0 {
                    let header = SyncVault(id: v.id, keyEpoch: v.keyEpoch, manifest: v.manifest, manifestSeq: v.manifestSeq, manifestPrev: v.manifestPrev)
                    let all = rows.map { SyncItem(id: $0.id, vaultId: v.id, itemKey: $0.key, data: $0.data, deletedAt: $0.deletedAt) }
                    if data.incomplete.contains(v.id) || data.incomplete.contains("")
                        || VaultManifest.verify(header, key: vk, remembered: nil, rows: all).status != .ok { unverified.insert(v.id) }
                } else {
                    unchecked.insert(v.id)
                }
                var name = "Vault"
                if let meta = try? vk.decryptMeta(vaultId: v.id, meta: v.meta), let n = (try? JSON.parse(meta))?["name"]?.string,
                   !n.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    name = n
                }
                vaults.append((v.id, name))
                for r in rows {
                    guard let json = try? vk.decryptItem(encrypted: EncryptedItem(id: r.id, vaultId: v.id, key: r.key, data: r.data)),
                          let item = try? ItemCodec.decode(json) else {
                        failed += 1
                        // An item that doesn't open is hidden: its vault isn't "checked" either.
                        if v.manifestSeq > 0 { unverified.insert(v.id) }
                        continue
                    }
                    items.append(GrantorVault.Entry(id: r.id, vaultId: v.id, item: item, deletedAt: r.deletedAt))
                }
            }
            items.sort { $0.item.name.localizedCaseInsensitiveCompare($1.item.name) == .orderedAscending }
            return GrantorVault(grant: grant, vaults: vaults, items: items, failed: failed, unverified: unverified, unchecked: unchecked)
        }
        return opened
    }

    /// An emergency access's address for one of the grantor's files.
    public nonisolated static func emergencyAttachmentPath(grant: String, attachment: String) -> String {
        "/emergency-access/\(pathPart(grant))/attachments/\(pathPart(attachment))"
    }
}

extension VaultRepository {
    /// The active account's own key fingerprint (what a grantor checks before confirming it).
    public var ownFingerprint: String? {
        guard vault != nil else { return nil }
        return sessions[activeId]?.account.fingerprint()
    }
}
