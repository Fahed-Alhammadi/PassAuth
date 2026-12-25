import AuthenticationServices
import os
import CryptoKit
import Foundation

/// One entry for iOS's credential identity store (QuickType bar and passkey sheet). Never
/// holds a secret: only the service, the user name and the item id (record identifier).
public struct IdentityRecord: Equatable, Hashable, Sendable {
    public enum Kind: Sendable { case password, passkey, oneTimeCode }
    public enum Service: Sendable { case domain, url }

    public var kind: Kind
    /// Domain or URL (password / one-time code), or the RP ID (passkey).
    public var service: String
    public var serviceType: Service
    /// User name (password, passkey) or label (one-time code).
    public var user: String
    /// The item id.
    public var recordId: String
    public var credentialId = Data()
    public var userHandle = Data()
    public var rank = 0
}

/// Maps the active account's logins to identity store entries.
///
/// A website becomes an identity by its effective match (the item's, or the default-match
/// setting for "Default"): "base domain" → a `.domain` identity of the base domain (iOS also
/// offers it on subdomains, like the matcher); "host" → a `.URL` identity of the origin;
/// "exact" / "starts with" → a `.URL` identity of the address (`service`). Only `.domain` ones are
/// registered: the system offers every identity on the whole base domain and shows one row per user
/// name there (seen on macOS: a host-only Cloudy login offered first on radarr.… and portainer.…), so
/// Host/Exact/Starts with websites and logins sharing a user name under one base domain
/// (`crowdedDomains`) are left out; "PassAuth…" then lists the right login for the page. iOS matches these itself and
/// doesn't tell PassAuth the page when a suggestion is picked, so websites PassAuth can't
/// express this way are left out: regular expressions, "never", app websites and non-web
/// schemes. A login for the PassAuth server's own address is written like any other, so Safari
/// suggests it on the web vault's sign-in page.
public enum IdentityMapper {
    /// `suggestAll` (the "Suggest every login above the keyboard" setting): Host/Exact/Starts with websites are
    /// registered by their address and same-name logins by their full host, instead of left out.
    /// `itemNames`: with `suggestAll`, rows read "user · item name" (macOS; iOS shows the user name only).
    /// `skipSharedDomains` (iOS and macOS): a base domain whose logins are on two or more hosts
    /// (radarr.example.com + cloudy.example.com) gets no password or one-time-code identities at all: the system
    /// would offer any of them on every host there and PassAuth can't see the page when one is picked. The
    /// keyboard then shows "Passwords", whose PassAuth list matches the page itself. Passkeys are kept (exact RP ID).
    public static func records(_ entries: [Entry], defaultMatch: UrlMatch, suggestAll: Bool = false, itemNames: Bool = true,
                               skipSharedDomains: Bool = false) -> [IdentityRecord] {
        var out: [IdentityRecord] = []
        var seen = Set<IdentityRecord>()
        func add(_ r: IdentityRecord) { if seen.insert(r).inserted { out.append(r) } }
        let crowded = crowdedDomains(entries, defaultMatch: defaultMatch)
        let shared = skipSharedDomains ? sharedDomains(entries, defaultMatch: defaultMatch) : []
        for e in entries {
            guard let l = e.item.login else { continue }
            let rank = e.item.favorite ? 1 : 0
            let user = l.username.isEmpty ? e.item.name : l.username
            // "Suggest every login": the system shows one row per user name across a base domain, so the
            // item name goes into the row ("admin · Portainer") to keep the logins apart. Display only: a
            // pick fills the login by its record id.
            let name = e.item.name.trimmingCharacters(in: .whitespaces)
            let label = suggestAll && itemNames && !name.isEmpty && name.lowercased() != user.lowercased() ? "\(user) · \(name)" : user
            let services: [(String, IdentityRecord.Service)] = l.urls.compactMap { u in
                guard let (svc, type) = service(u, defaultMatch: defaultMatch) else { return nil }
                if !shared.isEmpty, let p = UrlMatcher.parse(u.url), shared.contains(UrlMatcher.baseDomain(p.hostname)) { return nil }
                // The system offers an identity on every subdomain of its base domain and lists one row per user
                // name there, whatever its type: Host/Exact/Starts with websites, and logins that share a user
                // name under one base domain, aren't registered. The system then shows "PassAuth…", whose list
                // picks by the page (AutofillMatcher).
                if type == .url { return suggestAll ? (svc, type) : nil }
                if crowded.contains(DomainUser(domain: svc, user: user.lowercased())) {
                    guard suggestAll, let p = UrlMatcher.parse(u.url) else { return nil }
                    return (p.origin, .url)
                }
                return (svc, type)
            }
            // Only a key that gives codes: the system fills a suggestion without asking PassAuth's interface.
            let hasTotp = Clipboard.totp(l.totp) != nil
            for (svc, type) in services {
                if !l.password.isEmpty || !l.username.isEmpty {
                    add(IdentityRecord(kind: .password, service: svc, serviceType: type, user: label, recordId: e.id, rank: rank))
                }
                if hasTotp {
                    add(IdentityRecord(kind: .oneTimeCode, service: svc, serviceType: type, user: e.item.name.isEmpty ? user : e.item.name, recordId: e.id, rank: rank))
                }
            }
            for p in l.passkeys where p.algorithm == -7 && p.discoverable {
                guard let cid = PasskeyLogic.b64urlDecode(p.credentialId), !p.rpId.isEmpty else { continue }
                let handle = PasskeyLogic.b64urlDecode(p.userHandle) ?? Data()
                add(IdentityRecord(kind: .passkey, service: p.rpId.lowercased(), serviceType: .domain, user: p.userName.isEmpty ? p.userDisplayName : p.userName,
                                   recordId: e.id, credentialId: cid, userHandle: handle, rank: rank))
            }
        }
        return out
    }

    private struct DomainUser: Hashable {
        var domain: String
        var user: String
    }

    /// Base domains where two or more logins share a user name (case aside). The system lists
    /// identities by domain and user, so these would show as one suggestion that may fill the
    /// other login's password: they're written by their full host instead.
    private static func crowdedDomains(_ entries: [Entry], defaultMatch: UrlMatch) -> Set<DomainUser> {
        var owners: [DomainUser: Set<String>] = [:]
        for e in entries {
            guard let l = e.item.login, !l.password.isEmpty || !l.username.isEmpty else { continue }
            let user = (l.username.isEmpty ? e.item.name : l.username).lowercased()
            for u in l.urls {
                guard let (svc, type) = service(u, defaultMatch: defaultMatch), type == .domain else { continue }
                owners[DomainUser(domain: svc, user: user), default: []].insert(e.id)
            }
        }
        return Set(owners.filter { $0.value.count > 1 }.keys)
    }

    /// Base domains whose logins (with a user name, password or verification code, on a website the store could
    /// hold) are on two or more different hosts. A host includes a non-default port (192.168.1.10:7878 and :8989
    /// are two services); "www." and the bare domain count as one host.
    public static func sharedDomains(_ entries: [Entry], defaultMatch: UrlMatch) -> Set<String> {
        var hosts: [String: Set<String>] = [:]
        for e in entries {
            guard let l = e.item.login else { continue }
            // Only a key that gives codes: the system fills a suggestion without asking PassAuth's interface.
            let hasTotp = Clipboard.totp(l.totp) != nil
            guard !l.password.isEmpty || !l.username.isEmpty || hasTotp else { continue }
            for u in l.urls {
                guard service(u, defaultMatch: defaultMatch) != nil, let p = UrlMatcher.parse(u.url) else { continue }
                let host = p.host.lowercased()
                hosts[UrlMatcher.baseDomain(p.hostname), default: []].insert(host.hasPrefix("www.") ? String(host.dropFirst(4)) : host)
            }
        }
        return Set(hosts.filter { $0.value.count > 1 }.keys)
    }

    static func service(_ u: LoginUrl, defaultMatch: UrlMatch) -> (String, IdentityRecord.Service)? {
        let match = u.match == .default ? defaultMatch : u.match
        guard !AutofillMatcher.isAppUrl(u), let p = UrlMatcher.parse(u.url), p.scheme == "http" || p.scheme == "https", !p.hostname.isEmpty else { return nil }
        switch match {
        case .domain, .default:
            return (UrlMatcher.baseDomain(p.hostname), .domain)
        case .host:
            return (p.origin, .url)
        case .exact, .startsWith:
            return (p.href, .url)
        case .regex, .never:
            return nil
        }
    }

    /// The identity objects for the store (one-time codes only on iOS 18 and later).
    public static func identities(_ records: [IdentityRecord]) -> [any ASCredentialIdentity] {
        records.compactMap { r -> (any ASCredentialIdentity)? in
            switch r.kind {
            case .password:
                let id = ASPasswordCredentialIdentity(serviceIdentifier: serviceIdentifier(r), user: r.user, recordIdentifier: r.recordId)
                id.rank = r.rank
                return id
            case .passkey:
                let id = ASPasskeyCredentialIdentity(relyingPartyIdentifier: r.service, userName: r.user, credentialID: r.credentialId, userHandle: r.userHandle, recordIdentifier: r.recordId)
                id.rank = r.rank
                return id
            case .oneTimeCode:
                if #available(iOS 18.0, macOS 15.0, *) {
                    return ASOneTimeCodeCredentialIdentity(serviceIdentifier: serviceIdentifier(r), label: r.user, recordIdentifier: r.recordId)
                }
                return nil
            }
        }
    }

    static func serviceIdentifier(_ r: IdentityRecord) -> ASCredentialServiceIdentifier {
        ASCredentialServiceIdentifier(identifier: r.service, type: r.serviceType == .domain ? .domain : .URL)
    }
}

/// Keeps iOS's credential identity store in step with the active account (app and extension):
/// replaced after every sync and settings change, emptied on sign out and when the active
/// account is locked after a switch. Written only while PassAuth is enabled for AutoFill.
@MainActor
public final class CredentialIdentitySync {
    /// Fingerprint of what the store holds as far as this process knows ("" = emptied, nil =
    /// unknown): starts from the persisted value ([seed]) and moves on with each write started.
    private var last: String?
    private var seeded = false
    /// The fingerprint of the newest write that hasn't ended yet (nil: none under way).
    private var writing: String?
    /// Whether PassAuth was on for AutoFill when last asked (nil: not asked yet).
    private var wasEnabled: Bool?
    /// Test hooks: called with the records (nil: emptied) instead of writing to the system store,
    /// and the answer to "is PassAuth on for AutoFill". With `sink` alone the write is immediate.
    public var sink: (([IdentityRecord]?) -> Void)?
    var enabledCheck: (@MainActor () async -> Bool)?
    /// The fingerprint persisted now, read fresh: the app and its AutoFill extension both write
    /// the one system store, so what this process wrote last may be gone by now.
    public var persisted: (@MainActor () -> String?)?
    /// Called after the system store took a write, with the fingerprint of what it now holds
    /// ("" after `clear`), or nil when that is unknown ([invalidate], PassAuth is off for
    /// AutoFill): the owner persists it for the next process (`StoredFile.identityFingerprint`),
    /// so an unchanged store isn't rewritten on every launch.
    public var onWritten: ((String?) -> Void)?

    public init() {}

    /// Start from the fingerprint persisted by an earlier process; only the first call counts,
    /// and never after [invalidate] in this process.
    public func seed(_ fingerprint: String?) {
        guard !seeded else { return }
        seeded = true
        if last == nil { last = fingerprint }
    }

    /// Whether PassAuth is turned on in Settings → General → AutoFill & Passwords.
    public static func isEnabled() async -> Bool {
        await withCheckedContinuation { c in
            ASCredentialIdentityStore.shared.getState { c.resume(returning: $0.isEnabled) }
        }
    }

    /// As `isEnabled()`, nil when the store doesn't answer in time (the iOS 27.0 simulator's
    /// store helper can't be reached).
    public static func isEnabled(timeout: Duration) async -> Bool? {
        let once = Once()
        return await withCheckedContinuation { (c: CheckedContinuation<Bool?, Never>) in
            ASCredentialIdentityStore.shared.getState { s in once.run { c.resume(returning: s.isEnabled) } }
            Task { try? await Task.sleep(for: timeout); once.run { c.resume(returning: nil) } }
        }
    }

    /// The store already holds this, by this process's last write (or one still under way) and by
    /// what is persisted now. Another process that wrote meanwhile makes them differ.
    private func holds(_ key: String) -> Bool {
        guard last == key else { return false }
        if writing == key { return true }
        guard let persisted else { return true }
        return persisted() == key
    }

    public func replace(_ records: [IdentityRecord]) {
        let key = Self.fingerprint(records)
        guard !holds(key) else { return }
        write(key, records)
    }

    /// Empty the store. `force`: also when it should be empty already (sign-out and account
    /// removal: nothing of that account may stay above the keyboard).
    public func clear(force: Bool = false) {
        guard force || !holds("") else { return }
        write("", nil)
    }

    /// One write after the other: an older list must not land after a later clear.
    private func write(_ key: String, _ records: [IdentityRecord]?) {
        last = key
        if let sink, enabledCheck == nil { sink(records); onWritten?(key); return }
        writing = key
        writes += 1
        let mine = writes
        let earlier = pending
        pending = Task {
            await earlier?.value
            defer { if writes == mine { writing = nil } }
            do {
                if let records {
                    let on = if let enabledCheck { await enabledCheck() } else { await Self.isEnabled() }
                    wasEnabled = on
                    guard on else {
                        Self.log.notice("identity store: PassAuth not enabled for AutoFill, \(records.count) records not written")
                        // Nothing was written: the next list, also the same one, is tried again.
                        if last == key { last = nil }
                        onWritten?(nil)
                        return
                    }
                    if let sink { sink(records) } else {
                        try await ASCredentialIdentityStore.shared.replaceCredentialIdentities(IdentityMapper.identities(records))
                    }
                    Self.log.notice("identity store: wrote \(records.count) records")
                } else if let sink {
                    sink(nil)
                } else {
                    try await ASCredentialIdentityStore.shared.removeAllCredentialIdentities()
                }
                onWritten?(key)
            } catch {
                Self.log.error("identity store: write failed: \(error.localizedDescription, privacy: .public)")
                // What the store holds is unknown: the next write, also of the same logins, is tried
                // again, in the next process too.
                if last == key { last = nil }
                onWritten?(nil)
            }
        }
    }

    /// The app is on screen again: true when PassAuth was off for AutoFill when last asked and is
    /// on now (turned on in the Settings app), so the logins have to be written again.
    func turnedOn() async -> Bool {
        let before = wasEnabled
        let on = if let enabledCheck { await enabledCheck() } else { await Self.isEnabled() }
        wasEnabled = on
        return on && before == false
    }

    /// Counts and outcomes only (no sites, names or users): `log show --predicate 'subsystem == "io.passauth.autofill"'`.
    static let log = Logger(subsystem: "io.passauth.autofill", category: "identities")

    /// The last write started (AutoFill extension: waited for before completing a request,
    /// as iOS may end the extension right after), and how many were started.
    private var pending: Task<Void, Never>?
    private var writes = 0

    /// Wait for the last identity store write (at most `timeout`: the store's XPC calls may
    /// never answer, e.g. on the iOS 27.0 simulator).
    public func flush(timeout: Duration = .seconds(3)) async {
        guard let task = pending else { return }
        await waitAtMost(timeout) { await task.value }
    }

    /// Forget what was written (e.g. AutoFill was just turned on), here and in the persisted
    /// fingerprint: the next replace writes again, in this process and the next.
    public func invalidate() {
        last = nil
        seeded = true
        onWritten?(nil)
    }

    static func fingerprint(_ records: [IdentityRecord]) -> String {
        var h = SHA256()
        for r in records {
            h.update(data: Data("\(r.kind)|\(r.serviceType)|\(r.service)|\(r.user)|\(r.recordId)|\(r.rank)|".utf8))
            h.update(data: r.credentialId)
            h.update(data: r.userHandle)
        }
        return h.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
