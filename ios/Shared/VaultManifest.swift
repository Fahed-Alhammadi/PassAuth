import CryptoKit
import Foundation
import PassAuthCore

// Vault manifests (docs/ARCHITECTURE.md "Vault manifests"; servers whose `/api/config`
// `features` has "vault_manifest"). Each vault carries a small sealed record of its items (a
// version, how many are live and in the trash, and a sum over every item's id, state and
// encrypted data), written by the members' apps with every change. After every sync the app
// computes the same over the items it now holds and compares, so a server can't serve an older
// item, hide a new one or a deletion, or bring a deleted item back without it showing. The core
// does the arithmetic (`VaultKey.manifestVerify` / `manifestStart` / `manifestNext`); the pure
// rules around it are here (unit-tested in `VaultManifestTests`), the requests in
// `VaultRepository`.

/// The `/api/config` feature of servers that keep vault manifests.
public let vaultManifestFeature = "vault_manifest"

/// What the last check of a vault against its manifest found.
public enum ManifestStatus: String, Sendable, Equatable {
    /// The vault has no manifest (and this device never saw one for it).
    case none
    case ok
    /// The server sent an older manifest than this device saw (or none after one was seen).
    case rollback
    /// The items the server sent aren't the ones the manifest records.
    case mismatch
    /// The copy holds rows it can't check yet (trashed rows cached before manifests, without
    /// their data's hash): the next sync fetches everything once.
    case incomplete
    /// The core's answer for a manifest more than one step ahead of the remembered one: the
    /// vault's manifest log is fetched and the check made again with it. Never shown or stored.
    case needLog = "need_log"
    /// Not checked against an answer of the server yet: the copy on the device (or this device's
    /// memory) couldn't settle it. No warning; a write syncs first.
    case unchecked

    /// The vault warning is shown and nothing is written into the vault from this device.
    public var unresolved: Bool { self == .rollback || self == .mismatch }
    /// The vault warning is shown.
    public var warns: Bool { unresolved }
    /// The next sync with the server decides; until then writes into the vault wait.
    public var pending: Bool { self == .incomplete || self == .unchecked || self == .needLog }
}

/// What this device remembers of a vault's manifest: the version and link of the last one it
/// checked `ok`, wrote itself or accepted ("Use the server's copy"), and how often it replaced
/// that memory by an acceptance (`accepts`). An entry without a version and link (`valid` false)
/// remembers nothing but keeps its `accepts`, so an older copy of the memory can't bring back
/// what an acceptance gave up. `noRecord` (only on such an entry): the memory was forgotten
/// because the user accepted a vault the server showed without a manifest after this device had
/// seen one; the vault says "This vault isn't being checked…" until a manifest exists again.
public struct ManifestMark: Codable, Equatable, Sendable {
    public var version: UInt64
    public var link: String
    public var accepts: UInt64
    public var noRecord = false

    public init(version: UInt64, link: String, accepts: UInt64 = 0) {
        self.version = version
        self.link = link
        self.accepts = accepts
    }

    /// Nothing remembered, after `accepts` acceptances.
    public static func forgotten(accepts: UInt64, noRecord: Bool = false) -> ManifestMark {
        var m = ManifestMark(version: 0, link: "", accepts: accepts)
        m.noRecord = noRecord
        return m
    }

    /// A version of 1 or more and a link of 43 base64url characters that isn't the all-zero
    /// link; anything else (a bare number from the first format too) is "nothing remembered".
    public var valid: Bool {
        version >= 1 && version <= VaultManifest.maxNumber && VaultManifest.isLink(link) && link != VaultManifest.zeroLink
    }

    /// The version as the merge orders it (nothing remembered counts as 0).
    var rank: UInt64 { valid ? version : 0 }

    /// The entry of a stored memory, or nil when it is nothing at all (no manifest remembered
    /// and no acceptance counted).
    static func read(_ j: JSON) -> ManifestMark? {
        guard case .object(let o) = j else { return nil }
        var accepts: UInt64 = 0
        if case .int(let a)? = o["accepts"], a > 0 { accepts = UInt64(a) }
        if case .int(let v)? = o["version"], v >= 1, case .string(let link)? = o["link"] {
            let m = ManifestMark(version: UInt64(v), link: link, accepts: accepts)
            if m.valid { return m }
        }
        return accepts > 0 ? .forgotten(accepts: accepts, noRecord: o["no_record"] == .bool(true)) : nil
    }

    enum CodingKeys: String, CodingKey { case version, link, accepts, noRecord = "no_record" }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decodeIfPresent(UInt64.self, forKey: .version) ?? 0
        link = try c.decodeIfPresent(String.self, forKey: .link) ?? ""
        accepts = try c.decodeIfPresent(UInt64.self, forKey: .accepts) ?? 0
        noRecord = (try c.decodeIfPresent(Bool.self, forKey: .noRecord) ?? false) && !valid
    }

    /// `{version, link, accepts}`; version and link only for a manifest that is remembered.
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        if valid {
            try c.encode(version, forKey: .version)
            try c.encode(link, forKey: .link)
        }
        if accepts > 0 { try c.encode(accepts, forKey: .accepts) }
        if noRecord && !valid { try c.encode(true, forKey: .noRecord) }
    }
}

/// The wording, the same in every PassAuth app.
public enum ManifestText {
    public static let warning = "Your server's copy of this vault doesn't match its record of changes. Items may be missing, restored or out of date."
    public static let action = "Use the server's copy"
    public static let confirmTitle = "Use the server's copy?"
    public static let confirmBody = "PassAuth will accept this vault as the server has it now, including anything that is missing, restored or out of date. Do this only if you know why it changed, for example after the server was restored from a backup."
    public static let reader = "Someone who can edit this vault can review it."
    /// Where nothing can be written over the server's copy from (the macOS AutoFill extension),
    /// for a member who can edit the vault.
    public static let reviewElsewhere = "Open the web vault or the desktop app to review this vault."
    /// After "Use the server's copy" went through.
    public static let accepted = "This vault now follows the server's copy."
    /// "Use the server's copy" where the server shows no manifest for a vault that had one:
    /// accepting forgets what this device remembered, so the confirmation says what that means.
    public static let confirmNoRecord = "Your server no longer shows a record of changes for this vault. If you continue, PassAuth stops checking this vault for missing, restored or out-of-date items until a new record is started."
    /// Shown with the confirmation when it is asked again because the server's answer changed
    /// between the confirmation and the fresh fetch.
    public static let askAgain = "The server's copy of this vault changed just now, so it wasn't accepted. Read the message again before you continue."
    /// The quiet note on such a vault afterwards, until it has a manifest again.
    public static let notChecked = "This vault isn't being checked for missing or restored items."
    /// The vault holds a row this device can't decrypt (a notice; nothing is held back for it).
    public static let unopenable = "An item in this vault can't be opened."
    public static let unopenableItem = "Item that can't be opened"
    public static let deleteForGood = "Delete for good"
    public static let deleteConfirm = "This item can't be opened on this device. It may still open on another device or in a newer version of PassAuth. Deleting it removes it for everyone."
    /// A row that decrypts but holds an item type or format this app doesn't know.
    public static let newerItem = "Item from a newer version of PassAuth"
    public static let newerItemNote = "Update PassAuth to see this item."
    /// "Delete for good" on such a row (the vault's owners and admins only).
    public static let newerDeleteConfirm = "This item was saved by a newer version of PassAuth. Update PassAuth to see it. Deleting it removes it for everyone."
    /// A key replacement refused because the vault holds such rows (this app can't re-encrypt them).
    public static let newerRekey = "This vault has items from a newer version of PassAuth. Update PassAuth, or have an owner delete them, then try again."
    /// This device's record of the vaults (the memory file) can't be read.
    public static let memoryUnreadable = "PassAuth can't read this device's record of your vaults."
    public static let memoryReset = "Reset on this device"
    public static let memoryResetConfirm = "PassAuth will trust what your server shows now and start a new record on this device."
    /// A write refused on this device while the vault's warning stands.
    public static let held = "This vault can't be changed until its warning is resolved."
    /// The vault isn't checked against the server's answer yet and the sync for it didn't settle it.
    public static let unchecked = "PassAuth couldn't check this vault with your server yet. Try again in a moment."
    /// The read-only view of someone else's vault (emergency access) when it has no manifest.
    public static let viewUnchecked = "This vault has no record of changes yet, so PassAuth couldn't check that nothing is missing or out of date."
    /// Three attempts each met another device's write.
    public static let busy = "This vault changed on another device. Try again."
    public static let notReady = "This can't be done until every member's apps are up to date."
}

/// What "Use the server's copy" did (`VaultRepository.useServerCopy`).
public enum ServerCopyOutcome: Equatable, Sendable {
    /// The vault follows the server's copy now (or needed nothing).
    case done
    /// Nothing was accepted: the server's fresh answer isn't what the confirmation described.
    /// Ask again, with `ManifestText.confirmNoRecord` when `noRecord`, else the ordinary text.
    case askAgain(noRecord: Bool)
}

/// A vault's next manifest, as a write carries it.
public struct ManifestEntry: Equatable, Sendable {
    public var vaultId: String
    public var seq: UInt64
    /// The link of the manifest it replaces (the builder names it; 32 zero bytes for a first one).
    public var prev: String
    public var sealed: String
    /// Its own link: what this device remembers once the server stored it.
    public var link: String

    public init(vaultId: String, seq: UInt64, prev: String, sealed: String, link: String) {
        self.vaultId = vaultId
        self.seq = seq
        self.prev = prev
        self.sealed = sealed
        self.link = link
    }

    /// What the core's builders (`manifestNext`, `manifestStart`) made, for vault `vaultId`.
    public init(vaultId: String, _ w: ManifestWrite) {
        self.init(vaultId: vaultId, seq: w.seq, prev: w.prev, sealed: w.sealed, link: w.link)
    }

    /// What to remember once the server stored it.
    public var mark: ManifestMark { ManifestMark(version: seq, link: link) }

    /// The entry of a body's `manifests` list.
    public var json: JSON {
        ["vault_id": .string(vaultId), "seq": .int(Int64(clamping: seq)), "prev": .string(prev), "sealed": .string(sealed)]
    }

    /// For the requests without a body: `manifest_seq=<n>&manifest_prev=<prev>&manifest=<sealed>`
    /// (both texts are base64url; anything else is escaped so it can't add parameters).
    public var query: String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-_")
        func esc(_ t: String) -> String { t.addingPercentEncoding(withAllowedCharacters: allowed) ?? "" }
        return "manifest_seq=\(seq)&manifest_prev=\(esc(prev))&manifest=\(esc(sealed))"
    }
}

public enum VaultManifest {
    /// How often a write is sent when the vault changed on another device meanwhile.
    public static let attempts = 3

    /// base64url SHA-256 of an item's `data` text, as the server sends it for rows without data.
    ///
    /// Made here and not by the core (`manifestDataHash`, the same value: tested), which would copy
    /// the text first: every row of a large vault is hashed at each check.
    public static func dataHash(_ data: String) -> String {
        var text = data
        let digest = text.withUTF8 { SHA256.hash(data: UnsafeRawBufferPointer($0)) }
        return Data(digest).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// An item row as the core takes it: the id, where it is (`deleted_at`) and its data's hash
    /// (never the data itself: a check would hold a large vault several more times in memory).
    public static func row(_ r: SyncItem) -> JSON {
        var o: [String: JSON] = ["id": .string(r.id), "deleted_at": r.deletedAt.map(JSON.int) ?? .null]
        if let served = r.servedSha256 {
            // A newer row this device kept: the manifest records what the server sent for it.
            o["data_sha256"] = .string(served)
        } else if let data = r.data {
            o["data_sha256"] = .string(dataHash(data))
        } else if let hash = r.dataSha256 {
            o["data_sha256"] = .string(hash)
        }
        return .object(o)
    }

    public static func rowsJson(_ rows: [SyncItem]) -> String { JSON.array(rows.map(row)).text }

    /// Every row can be checked (it has its data or the data's hash).
    public static func complete(_ rows: [SyncItem]) -> Bool { rows.allSatisfy { $0.data != nil || $0.dataSha256 != nil || $0.servedSha256 != nil } }

    /// The largest whole number a server answer may carry where the apps count (2^53 − 1).
    public static let maxNumber: UInt64 = (1 << 53) - 1

    /// The link a first manifest names as its predecessor (32 zero bytes): never a remembered one.
    public static let zeroLink = String(repeating: "A", count: 43)

    /// How many requests the manifest log of one vault may take in one check (2000 entries each).
    public static let logRequests = 25

    /// A link as it travels: 43 base64url characters (32 bytes).
    public static func isLink(_ t: String) -> Bool {
        t.utf8.count == 43 && t.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5a) || ($0 >= 0x61 && $0 <= 0x7a) || $0 == 0x2d || $0 == 0x5f }
    }

    /// The link of the manifest a vault row carries (`manifestLink`); nil when the row has none
    /// or lacks one of its three fields. Opens nothing.
    public static func link(of v: SyncVault) -> String? {
        guard v.manifestVersion > 0, let prev = v.manifestPrev, let sealed = v.manifest else { return nil }
        return try? manifestLink(manifestSeq: UInt64(v.manifestVersion), prev: prev, sealed: sealed)
    }

    /// A vault row and its items (all of them, live and trashed, as the copy holds them after a
    /// sync answer was applied) against the row's manifest. `remembered`: the last manifest this
    /// device checked or wrote for the vault (version and link, both or nothing). `log`: the
    /// vault's manifest log (the entries as the server sent them) after a `needLog`. `mark`: what
    /// to remember from now on (only for `ok`). Anything the core can't read (malformed rows, an
    /// id twice, a `deleted_at` that is no time) is a mismatch.
    ///
    /// A vault without a manifest that this device never saw one for isn't sent to the core; it
    /// doesn't depend on the server listing the feature, so a server that stops listing it (or
    /// drops a manifest) is noticed as a rollback.
    public static func verify(_ v: SyncVault, key: VaultKey, remembered: ManifestMark?, log: String? = nil,
                              rows: [SyncItem]) -> (status: ManifestStatus, mark: ManifestMark?) {
        let seq = UInt64(v.manifestVersion)
        let remembered = remembered.flatMap { $0.valid ? $0 : nil }
        if seq == 0 && remembered == nil { return (.none, nil) }
        do {
            let c = try key.manifestVerify(vaultId: v.id, keyEpoch: UInt64(max(0, v.keyEpoch ?? 0)), manifestSeq: seq, prev: v.manifestPrev,
                                           sealed: v.manifest, rememberedVersion: remembered?.version, rememberedLink: remembered?.link,
                                           logJson: log, itemsJson: rowsJson(rows))
            guard let status = ManifestStatus(rawValue: c.status), status != .unchecked else { return (.mismatch, nil) }
            // A log was given: the core never asks for one again; if it did, the log doesn't connect.
            if status == .needLog && log != nil { return (.mismatch, nil) }
            guard status == .ok else { return (status, nil) }
            guard let link = c.link else { return (.mismatch, nil) }
            let mark = ManifestMark(version: c.version, link: link)
            return mark.valid ? (.ok, mark) : (.mismatch, nil)
        } catch {
            return (.mismatch, nil)
        }
    }

    /// "Use the server's copy": the vault row and its items as served, checked with nothing
    /// remembered (the core's `manifestAccept`, its own entry so an acceptance is never built
    /// from a verdict that took the old memory into account). `ok`: the served manifest
    /// describes the served items, `mark` is that manifest (this device may take it as its
    /// memory without writing anything). `none`: the server shows no manifest (the memory may
    /// be forgotten). Anything else, and anything the core can't read: `mismatch` (nothing may
    /// be remembered; only a new baseline written by a member who can edit helps).
    public static func accept(_ v: SyncVault, key: VaultKey, rows: [SyncItem]) -> (status: ManifestStatus, mark: ManifestMark?) {
        do {
            let c = try key.manifestAccept(vaultId: v.id, keyEpoch: UInt64(max(0, v.keyEpoch ?? 0)), manifestSeq: UInt64(max(0, v.manifestVersion)),
                                           prev: v.manifestPrev, sealed: v.manifest, itemsJson: rowsJson(rows))
            switch c.status {
            case "none": return (.none, nil)
            case "incomplete": return (.incomplete, nil)
            case "ok":
                guard let link = c.link else { return (.mismatch, nil) }
                let mark = ManifestMark(version: c.version, link: link)
                return mark.valid ? (.ok, mark) : (.mismatch, nil)
            default: return (.mismatch, nil)
            }
        } catch {
            return (.mismatch, nil)
        }
    }

    /// The device memory after a check: raised for `ok`, never lowered, never another link at
    /// the same version, untouched otherwise. The entry's `accepts` stays as it is.
    public static func remember(_ memory: inout [String: ManifestMark], vault: String, status: ManifestStatus, mark: ManifestMark?) {
        guard status == .ok, let mark, mark.valid, mark.version > (memory[vault]?.rank ?? 0) else { return }
        memory[vault] = ManifestMark(version: mark.version, link: mark.link, accepts: memory[vault]?.accepts ?? 0)
    }

    /// Two device memories as one, per vault: the entry with more acceptances wins (a process
    /// that still holds what an acceptance gave up must not bring it back); with as many, the
    /// higher version (nothing remembered counts as 0); at the same version the one already
    /// stored (`stored`) stays (the app and its AutoFill extension both write it; a link is
    /// never replaced at its version).
    public static func merged(_ stored: [String: ManifestMark], _ other: [String: ManifestMark]) -> [String: ManifestMark] {
        stored.merging(other.filter { $0.value.valid || $0.value.accepts > 0 }) { a, b in
            if b.accepts != a.accepts { return b.accepts > a.accepts ? b : a }
            return b.rank > a.rank ? b : a
        }
    }

    /// The memory of one vault after an acceptance ("Use the server's copy"): `mark` (the
    /// accepted head or the baseline this device wrote; nil: the server shows no manifest, so
    /// nothing is remembered), whatever was stored, also when the version goes down, with one
    /// more acceptance counted than `stored` had.
    public static func replaced(_ stored: ManifestMark?, with mark: ManifestMark?) -> ManifestMark {
        let accepts = (stored?.accepts ?? 0) &+ 1
        // No manifest to remember: the vault isn't checked until one exists again, and says so.
        guard let mark, mark.valid else { return .forgotten(accepts: accepts, noRecord: true) }
        return ManifestMark(version: mark.version, link: mark.link, accepts: accepts)
    }

    /// A stored memory as read: `{vault: {version, link, accepts}}`; entries in any other shape
    /// (the first format's bare numbers, half an entry, a link that isn't one or is all zero) are
    /// nothing remembered (their `accepts` is kept when they have one). nil when the text isn't a
    /// JSON object at all.
    public static func readMemory(_ data: Data) -> [String: ManifestMark]? {
        guard case .object(let o)? = try? JSON.parse(data) else { return nil }
        return o.compactMapValues(ManifestMark.read)
    }

    /// The entries of one answer of `GET /vaults/{id}/manifest-log` (as the server sent them:
    /// the core skips what isn't an entry) and whether more follow; `last`: the highest version
    /// among them. nil when it isn't such an answer.
    public static func logPage(_ j: JSON) -> (entries: [JSON], more: Bool, last: Int64?)? {
        guard case .array(let entries)? = j["entries"] else { return nil }
        let more = j["more"] == .bool(true)
        return (entries, more, entries.compactMap { $0["seq"]?.number }.max())
    }

    /// Whether this app starts the vault's first manifest after a sync: the server keeps
    /// manifests and says every member's apps know them, the vault has none and this device
    /// never saw one, the account may write, every row can be put in, none of them is a
    /// newer copy this device kept after the server sent an older version (`rolledBack`: the
    /// vault has items the server sent older versions of), and every one decrypts (`unopenable`:
    /// the vault has rows that don't; an item from a newer version of PassAuth, which decrypts
    /// but this app can't read, doesn't stand in the way).
    public static func mayStart(_ v: SyncVault, role: Role, status: ManifestStatus, remembered: ManifestMark?, rows: [SyncItem], features: [String],
                                rolledBack: Bool = false, unopenable: Bool = false) -> Bool {
        features.contains(vaultManifestFeature) && v.manifestVersion == 0 && v.manifestOk == true && v.seq != nil && v.keyEpoch != nil
            && role != .read && status == .none && remembered?.valid != true && complete(rows)
            && !rolledBack && !unopenable && !rows.contains { $0.servedSha256 != nil }
    }

    /// The version of a new baseline ("Use the server's copy"): the served row's + 1, whatever
    /// this device remembers (the server takes nothing else); nil when there is no such number.
    public static func baselineSeq(row: Int64) -> UInt64? {
        guard row >= 0, UInt64(row) < maxNumber else { return nil }
        return UInt64(row) + 1
    }

    /// The fewest days an item waits in the trash on this device before this app deletes it for
    /// good, whatever retention the server names.
    public static let trashFloorDays: Int64 = 7

    /// How far the server's clock and this device's may differ for old trash to be deleted.
    public static let clockTolerance: Int64 = 86400
    /// The most rows one old-trash request deletes.
    public static let purgeChunk = 250

    /// The trashed rows this device deletes for good now. All of these must hold: the server's
    /// retention has run out for the row (`deleted_at` strictly before `serverTime - trashDays`
    /// days, by the server's clock; none when it keeps the trash forever or didn't say); this
    /// device has itself seen the row in the trash for at least max(`trashDays`, 7) days by its
    /// own clock (`firstSeen`: when it first did); and the two clocks agree within a day. So a
    /// server can't have the trash emptied by naming a far-off time, a short retention or early
    /// `deleted_at`s: nothing goes before this device watched it wait, a week at the least.
    public static func dueTrash(_ rows: [SyncItem], serverTime: Int64?, trashDays: Int64?, firstSeen: [String: Int64], now: Int64) -> [SyncItem] {
        guard let serverTime, let trashDays, trashDays >= 1, serverTime > 0, now > 0 else { return [] }
        let (span, overflow) = trashDays.multipliedReportingOverflow(by: 86400)
        guard !overflow, span > 0 else { return [] }
        let (gap, gapOverflow) = serverTime.subtractingReportingOverflow(now)
        guard !gapOverflow, gap >= -clockTolerance, gap <= clockTolerance else { return [] }
        let cutoff = serverTime - span
        let (seenBefore, seenOverflow) = now.subtractingReportingOverflow(max(span, trashFloorDays * 86400))
        guard !seenOverflow else { return [] }
        return rows.filter { r in
            guard let at = r.deletedAt, at > 0, at < cutoff, let seen = firstSeen[r.id], seen > 0 else { return false }
            return seen <= seenBefore
        }
    }

    /// The first-seen-in-the-trash memory after a copy was stored: every trashed row keeps the
    /// time this device first saw it there (`now` for one it sees for the first time); rows that
    /// are live again or gone are forgotten.
    public static func trashSeen(_ memory: [String: Int64], rows: [SyncItem], now: Int64) -> [String: Int64] {
        var out: [String: Int64] = [:]
        for r in rows where r.deletedAt != nil {
            out[r.id] = memory[r.id].flatMap { $0 > 0 && $0 <= now ? $0 : nil } ?? now
        }
        return out
    }

    /// 409 `manifest_conflict` (another write got there first) or 400 `manifest_required` (the
    /// vault got its manifest since this device's copy): sync, check, compute again, resend.
    /// Decided by the code, never the status.
    public static func retry(_ e: ApiError) -> Bool {
        e.code == "manifest_conflict" || e.code == "manifest_required"
    }

    /// The manifest a key replacement carries: version `row`'s + 1, made with the new key for the
    /// next epoch over every re-encrypted item where it was, naming the row's manifest (sealed
    /// under the old key: only its link is taken, nothing old is opened). nil: the vault has no
    /// manifest. Throws when the row's manifest can't be named.
    public static func rotation(_ row: SyncVault, newKey: VaultKey, nextEpoch: UInt64?, rows: [SyncItem], items: [JSON]) throws -> ManifestEntry? {
        guard row.manifestVersion > 0 else { return nil }
        guard let nextEpoch, let prev = link(of: row), UInt64(row.manifestVersion) < maxNumber else { throw UserError(ManifestText.held) }
        let w = try newKey.manifestStart(vaultId: row.id, keyEpoch: nextEpoch, version: UInt64(row.manifestVersion) + 1, prev: prev,
                                         itemsJson: rotationRows(rows, items))
        return ManifestEntry(vaultId: row.id, w)
    }

    /// The rows of a key replacement's manifest: every re-encrypted item where it was (live or
    /// in the trash) with its new data.
    public static func rotationRows(_ rows: [SyncItem], _ items: [JSON]) -> String {
        JSON.array(zip(rows, items).map { r, item in
            ["id": .string(r.id), "deleted_at": r.deletedAt.map(JSON.int) ?? .null, "data_sha256": .string(dataHash(item.str("data")))]
        }).text
    }
}

/// Part S: this app only uses servers with signed sharing (every server from 0.12.0 lists the
/// feature `signed_sharing`), so a server can't switch its checks off on a new device by not
/// listing it.
public enum ServerSupport {
    public static let updateServer = "Update your PassAuth server to keep using this app."

    /// The server's settings were never read on this device and can't be read now: nothing is
    /// asked of it (a server could otherwise dodge the check by breaking `/api/config`).
    public static let unreachable = "PassAuth couldn't reach your server. Check the connection and try again."

    /// `features`: the server's `/api/config` `features` as fetched and kept (nil: never fetched,
    /// which isn't a refusal by itself: `VaultRepository.requireSupportedServer` then asks, and
    /// without an answer nothing is used). A server with API 2 or later that doesn't list
    /// `signed_sharing`, and one from before API 2 (no `api`, no features), is refused.
    public static func refused(features: [String]?) -> Bool {
        guard let features else { return false }
        return !features.contains(signedSharingFeature)
    }
}
