import Foundation

/// Activity log (servers with the `activity_log` feature): what happened in an account or a vault,
/// in plain words, as the web vault's `lib/activity.ts` says it. Events carry ids, counts, roles
/// and method or setting names only, never vault content: names of vaults and items are looked up
/// on this device (`ActivityContext`), and what can't be decrypted is called "a vault you can't
/// open" or "an item". Pages come newest first; `next` asks for older ones (`?before=`).
public struct ActivityUser: Equatable, Sendable {
    public let id: String
    /// Nil once the account is deleted.
    public let email: String?
    public let name: String?
}

public struct ActivityEvent: Equatable, Sendable, Identifiable {
    public let id: String
    /// Unix seconds.
    public let at: Int64
    /// E.g. "item.updated"; types this app doesn't know yet are shown by their category.
    public let type: String
    /// Nil for the server's own actions, the admin page and attempts by someone not signed in.
    public let actor: ActivityUser?
    /// The app that made the request (`X-PassAuth-Client`), when it said.
    public let client: String?
    public let ip: String?
    public let vaultId: String?
    public let itemId: String?
    /// The account the action was done to (id, email).
    public let targetUser: (id: String, email: String?)?
    /// Counts, roles, method or setting names.
    public let data: [String: JSON]

    public static func == (a: ActivityEvent, b: ActivityEvent) -> Bool {
        a.id == b.id && a.at == b.at && a.type == b.type && a.actor == b.actor && a.client == b.client && a.ip == b.ip
            && a.vaultId == b.vaultId && a.itemId == b.itemId && a.targetUser?.id == b.targetUser?.id
            && a.targetUser?.email == b.targetUser?.email && a.data == b.data
    }
}

public struct ActivityPage: Sendable {
    public var events: [ActivityEvent]
    /// Send as `before` for the next (older) page; nil on the last page.
    public var next: String?
}

/// What a sentence needs from this device.
public struct ActivityContext {
    /// The reader's account id: their own actions read "You …".
    public var me: String?
    /// A vault's name when this device can decrypt it.
    public var vaultName: (String) -> String?
    /// An item's name when this device can decrypt it.
    public var itemName: (String) -> String?
    /// The vault whose activity is shown: it is "this vault".
    public var vault: String?

    public init(me: String?, vault: String? = nil, vaultName: @escaping (String) -> String?, itemName: @escaping (String) -> String?) {
        self.me = me
        self.vault = vault
        self.vaultName = vaultName
        self.itemName = itemName
    }
}

public struct ActivityText: Equatable, Sendable {
    /// One sentence without a final full stop, e.g. `You edited "GitHub" in "Personal"`.
    public var text: String
    /// More about it, in full sentences.
    public var detail: String?
    /// Worth a second look (failed sign-ins, a session signed out to protect it…).
    public var warn = false
}

public enum ActivityLog {
    static func str(_ v: JSON?) -> String? {
        guard let s = v?.string, !s.isEmpty else { return nil }
        return s
    }

    static func readUser(_ v: JSON?) -> ActivityUser? {
        guard let v, let id = str(v["id"]) else { return nil }
        return ActivityUser(id: id, email: str(v["email"]), name: str(v["name"]))
    }

    static func readEvent(_ v: JSON) -> ActivityEvent? {
        guard let id = str(v["id"]), let type = str(v["type"]), let at = v["at"]?.number else { return nil }
        let target = v["target_user"].flatMap { t in str(t["id"]).map { (id: $0, email: str(t["email"])) } }
        var data: [String: JSON] = [:]
        if case .object(let o)? = v["data"] { data = o }
        return ActivityEvent(id: id, at: at, type: type, actor: readUser(v["actor"]), client: str(v["client"]), ip: str(v["ip"]),
                             vaultId: str(v["vault_id"]), itemId: str(v["item_id"]), targetUser: target, data: data)
    }

    /// A page of `GET /account/events` or `/vaults/{id}/events`; malformed events are left out.
    public static func readPage(_ body: JSON) -> ActivityPage {
        ActivityPage(events: (body["events"]?.array ?? []).compactMap(readEvent), next: str(body["next"]))
    }

    /// The query for a page: none for the first, `?before=` for older ones.
    public static func query(before: String?) -> String {
        guard let before else { return "" }
        let enc = before.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-_.~"))) ?? before
        return "?before=\(enc)"
    }

    /// A move between two vaults is recorded once in each vault (`to` in the one it left, `from` in
    /// the one it reached). Where both are listed next to each other, show them as one.
    public static func collapseMoves(_ events: [ActivityEvent]) -> [ActivityEvent] {
        var out: [ActivityEvent] = []
        for e in events {
            if let prev = out.last, e.type == "item.moved", prev.type == "item.moved", let item = e.itemId, item == prev.itemId,
               e.at == prev.at, e.actor?.id == prev.actor?.id {
                let left = prev.data["to"]?.string != nil ? prev : e.data["to"]?.string != nil ? e : nil
                let reached = prev.data["from"]?.string != nil ? prev : e.data["from"]?.string != nil ? e : nil
                if let left, let reached, left.id != reached.id, left.data["to"]?.string == reached.vaultId,
                   reached.data["from"]?.string == left.vaultId {
                    out[out.count - 1] = left
                    continue
                }
            }
            out.append(e)
        }
        return out
    }

    static let roleWords = ["read": "can view", "write": "can edit", "admin": "can manage and share", "owner": "owner"]
    static func roleText(_ v: JSON?) -> String? {
        guard let r = str(v) else { return nil }
        return roleWords[r] ?? r
    }

    static let methodNoun = ["totp": "an authenticator app", "email": "email codes", "passkey": "a security key"]
    static let signInStep = [
        "totp": "Second step: authenticator code.",
        "email": "Second step: email code.",
        "passkey": "Second step: security key.",
        "recovery": "Second step: recovery code.",
        "remembered_device": "No second step: remembered device.",
        "device_approval": "Second step: approved on another device.",
    ]
    static let failure = [
        "password": "Wrong master password",
        "reauth": "Wrong master password when confirming a change",
        "two_step": "Wrong two-step code",
        "account_disabled": "The account is disabled",
        "email_not_verified": "The email address isn't confirmed yet",
    ]
    static let sendFields = [
        "name": "name", "data": "text", "owner_key": "key", "password": "password", "max_views": "view limit",
        "expires_at": "expiry date", "delete_at": "deletion date", "disabled": "on or off", "hide_email": "showing your email",
    ]
    static let category = [
        "account": "Account activity", "auth": "Sign-in activity", "session": "Session activity", "vault": "Vault activity",
        "member": "Vault member activity", "item": "Item activity", "trash": "Trash activity", "admin": "Admin page activity",
        "send": "Send activity", "attachment": "Attachment activity", "emergency": "Emergency access activity",
    ]

    static func count(_ v: JSON?) -> Int64? {
        switch v {
        case .int(let n)? where n >= 0: n
        case .double(let d)? where d.isFinite && d >= 0: Int64(d.rounded(.down))
        default: nil
        }
    }

    static func plural(_ n: Int64, _ one: String, _ many: String? = nil) -> String {
        let f = NumberFormatter()
        f.numberStyle = .decimal
        f.locale = Locale(identifier: "en")
        return "\(f.string(from: NSNumber(value: n)) ?? String(n)) \(n == 1 ? one : (many ?? one + "s"))"
    }

    /// "800 bytes", "1.5 MB" (1 MB = 1024 KB, as the server counts).
    static func formatSize(_ bytes: Int64) -> String {
        if bytes < 1024 { return plural(bytes, "byte") }
        let units = ["KB", "MB", "GB", "TB"]
        var v = Double(bytes) / 1024
        var u = 0
        while v >= 1024 && u < units.count - 1 {
            v /= 1024
            u += 1
        }
        let shown = v >= 100 ? String(Int(v.rounded())) : { let r = (v * 10).rounded() / 10; return r == r.rounded() ? String(Int(r)) : String(r) }()
        return "\(shown) \(units[u])"
    }

    static func sentence(_ s: String) -> String {
        let t = s.trimmingCharacters(in: .whitespaces)
        guard let first = t.first else { return "" }
        let up = first.uppercased() + t.dropFirst()
        return [".", "!", "?"].contains(where: { up.hasSuffix($0) }) ? up : up + "."
    }

    static func joinDetail(_ parts: [String?]) -> String? {
        let s = parts.compactMap { $0 }.filter { !$0.isEmpty }.map(sentence).joined(separator: " ")
        return s.isEmpty ? nil : s
    }

    static func duration(_ seconds: Int64) -> String {
        if seconds >= 3600 && seconds % 3600 == 0 { return plural(seconds / 3600, "hour") }
        return plural(max(1, Int64((Double(seconds) / 60).rounded())), "minute")
    }

    /// Who did it, at the start of a sentence.
    static func subject(_ e: ActivityEvent, _ ctx: ActivityContext) -> String {
        if let a = e.actor {
            if let me = ctx.me, a.id == me { return "You" }
            let name = a.name?.trimmingCharacters(in: .whitespaces)
            return (name?.isEmpty == false ? name : nil) ?? a.email ?? "A deleted account"
        }
        if e.type.hasPrefix("admin.") { return "The server's admin" }
        if e.type.hasPrefix("auth.") || e.type.hasPrefix("session.") { return "Someone" }
        return "The server"
    }

    /// The account an action was done to, in running text: "you", their email, or "a deleted account".
    static func target(_ e: ActivityEvent, _ ctx: ActivityContext) -> String {
        guard let t = e.targetUser else { return "someone" }
        if let me = ctx.me, t.id == me { return "you" }
        return t.email ?? "a deleted account"
    }

    static func possessive(_ who: String) -> String { who == "you" ? "your" : "\(who)'s" }

    /// The account a sign-in concerns: "your account", its email, or "an account".
    static func accountRef(_ e: ActivityEvent, _ ctx: ActivityContext) -> String {
        let t = e.targetUser ?? e.actor.map { (id: $0.id, email: $0.email) }
        guard let t else { return "an account" }
        if let me = ctx.me, t.id == me { return "your account" }
        return t.email ?? "an account that was deleted"
    }

    // swiftlint:disable:next cyclomatic_complexity function_body_length
    public static func describe(_ e: ActivityEvent, _ ctx: ActivityContext) -> ActivityText {
        let S = subject(e, ctx)
        let you = S == "You"
        let d = e.data
        func V(_ id: String? = nil, unknown: String = "a vault you can't open", useEvent: Bool = true) -> String {
            guard let id = id ?? (useEvent ? e.vaultId : nil) else { return "a vault" }
            if ctx.vault == id { return "this vault" }
            return ctx.vaultName(id).map { "\"\($0)\"" } ?? unknown
        }
        func VV(_ id: String? = nil, unknown: String = "a vault you can't open") -> String {
            let v = V(id, unknown: unknown)
            return v.hasPrefix("\"") ? "the vault \(v)" : v
        }
        func item() -> String { e.itemId.flatMap(ctx.itemName).map { "\"\($0)\"" } ?? "an item" }
        func inVault() -> String { (e.vaultId != nil && ctx.vault == e.vaultId) ? "" : " in \(V())" }
        let T = target(e, ctx)
        let role = roleText(d["role"])
        let access = role.map { "Access: \($0)." }
        func t(_ text: String, _ detail: String? = nil, warn: Bool = false) -> ActivityText { ActivityText(text: text, detail: detail, warn: warn) }

        switch e.type {
        case "account.created":
            if you { return t("You created your account") }
            return t(e.actor?.email != nil || e.actor?.name != nil ? "\(S) created an account" : "An account was created")
        case "account.deleted":
            if you { return t("You deleted your account") }
            return t(e.actor?.email != nil || e.actor?.name != nil ? "\(S) deleted their account" : "An account was deleted by its owner")
        case "account.password_changed":
            let n = count(d["sessions_signed_out"])
            let sk: String? = d["secret_key"] == .bool(true) ? "Uses a Secret Key" : d["secret_key"] == .bool(false) ? "No Secret Key" : nil
            return t("\(S) changed \(you ? "your" : "their") master password or Secret Key",
                     joinDetail([sk, (n ?? 0) > 0 ? "\(plural(n!, "other session")) signed out" : nil]))
        case "account.two_step_enabled":
            let noun = str(d["method"]).flatMap { methodNoun[$0] }
            return t("\(S) turned on two-step login\(noun.map { " with \($0)" } ?? "")",
                     d["recovery_codes"] == .bool(true) ? "New recovery codes were made." : nil)
        case "account.two_step_disabled":
            let noun = str(d["method"]).flatMap { methodNoun[$0] }
            return t("\(S) turned off two-step login\(noun.map { " with \($0)" } ?? "")")
        case "account.recovery_codes_created":
            return t("\(S) made new recovery codes for two-step login")
        case "account.security_key_added":
            return t("\(S) added a security key for two-step login", d["recovery_codes"] == .bool(true) ? "New recovery codes were made." : nil)
        case "account.security_key_removed":
            return t("\(S) removed a security key from two-step login")

        case "auth.signed_in":
            return t("\(S) signed in", joinDetail([
                d["new_device"] == .bool(true) ? "New device" : nil,
                str(d["method"]) == "device" ? "Approved on a signed-in device" : nil,
                str(d["two_step"]).flatMap { signInStep[$0] },
            ]))
        case "auth.request_created":
            return t("A device asked to sign in to \(accountRef(e, ctx))", "It can sign in only if a device that's signed in approves it.")
        case "auth.request_approved":
            return t("\(S) approved a sign-in from another device")
        case "auth.request_denied":
            return t("\(S) denied a sign-in from another device")
        case "auth.signin_failed":
            let reason = str(d["reason"]).flatMap { failure[$0] }
            let n = count(d["count"]) ?? 1
            let times = n > 1 ? ", \(plural(n, "time"))" : ""
            return t(str(d["reason"]) == "reauth" ? "Failed password check for \(accountRef(e, ctx))" : "Failed sign-in to \(accountRef(e, ctx))",
                     reason.map { "\($0)\(times)." } ?? (n > 1 ? "\(plural(n, "attempt"))." : nil), warn: true)
        case "auth.two_step_locked":
            let seconds = count(d["seconds"])
            return t("Two-step login to \(accountRef(e, ctx)) was paused after too many wrong codes",
                     (seconds ?? 0) > 0 ? "For \(duration(seconds!))." : nil, warn: true)

        case "session.signed_out":
            return t("\(S) signed out")
        case "session.revoked":
            if str(d["reason"]) == "refresh_token_reused" {
                return t("A session of \(accountRef(e, ctx)) was signed out to protect it",
                         "Its sign-in token was used twice, which can mean someone copied it. If you don't recognize this, change your master password.",
                         warn: true)
            }
            return t(you ? "You signed out another session" : "\(S) signed out one of their sessions")
        case "session.revoked_others":
            let n = count(d["count"]) ?? 0
            return t(n > 0 ? "\(S) signed out \(plural(n, "other session"))" : "\(S) signed out all other sessions")
        case "session.device_forgotten":
            let n = count(d["count"]) ?? 0
            return t("\(S) signed out and forgot a device",
                     joinDetail([n > 0 ? "\(plural(n, "session")) ended" : nil, "Its next sign-in asks for two-step login again"]))

        case "send.created":
            return t("\(S) created a Send")
        case "send.updated":
            let fields = (d["changed"]?.array ?? []).compactMap(\.string).map { sendFields[$0] ?? $0.replacingOccurrences(of: "_", with: " ") }
            return t("\(S) changed a Send", fields.isEmpty ? nil : "Changed: \(fields.joined(separator: ", ")).")
        case "send.deleted":
            if str(d["reason"]) == "deletion_date" { return t("A Send of \(yours(accountRef(e, ctx))) was deleted on its deletion date") }
            return t("\(S) deleted a Send")
        case "send.accessed":
            let n = count(d["count"]) ?? 1
            return t("A Send of \(yours(accountRef(e, ctx))) was opened", n > 1 ? "\(plural(n, "time")) in that hour." : nil)

        case "attachment.added", "attachment.deleted":
            let size = count(d["size"]) ?? 0
            return t("\(S) \(e.type == "attachment.added" ? "attached a file to" : "deleted a file of") \(item())\(inVault())",
                     size > 0 ? "\(formatSize(size)) encrypted." : nil)

        case "emergency.invited":
            let wait = count(d["wait_days"]) ?? 0
            return t(T == "you" ? "\(S) named you as their emergency contact" : "\(S) named \(T) as \(you ? "your" : "their") emergency contact",
                     wait > 0 ? "Waiting period: \(plural(wait, "day"))." : nil)
        case "emergency.accepted":
            return t(you ? "You accepted being \(possessive(T)) emergency contact" : "\(S) accepted being \(possessive(T)) emergency contact")
        case "emergency.confirmed":
            let vaults = count(d["vaults"])
            return t("\(S) confirmed \(T) as \(you ? "your" : "their") emergency contact",
                     vaults != nil && T != "you" ? "With a key to \(plural(vaults!, "personal vault"))." : nil)
        case "emergency.vaults_added":
            let vaults = count(d["vaults"])
            return t("\(S) gave an emergency contact the key to \(vaults.map { plural($0, "more personal vault") } ?? "more personal vaults")")
        case "emergency.reconfirm":
            return t("Emergency access now uses a key to personal vaults only", "A contact confirmed before has to be confirmed again.")
        case "emergency.updated":
            let wait = count(d["wait_days"]) ?? 0
            return t("\(S) changed the waiting period for \(T)\(wait > 0 ? " to \(plural(wait, "day"))" : "")")
        case "emergency.requested":
            let wait = count(d["wait_days"]) ?? 0
            return t("\(S) asked for emergency access to \(T == "you" ? "your" : possessive(T)) vaults",
                     wait > 0 ? "Granted after \(plural(wait, "day")) unless it is rejected." : nil, warn: T == "you")
        case "emergency.approved":
            if d["automatic"] == .bool(true) || e.actor == nil {
                return t("Emergency access was granted after the waiting period", T == "you" ? nil : "For \(T).", warn: true)
            }
            return t("\(S) approved \(possessive(T)) emergency access", warn: T != "you")
        case "emergency.rejected":
            return t(str(d["status"]) == "approved" ? "\(S) ended \(possessive(T)) emergency access" : "\(S) rejected \(possessive(T)) emergency access request")
        case "emergency.removed":
            let rotate = count(d["rotate_vaults"]) ?? 0
            return t(str(d["by"]) == "grantee" ? "\(S) stopped being \(possessive(T)) emergency contact"
                     : "\(S) removed \(T) as \(you ? "your" : "their") emergency contact",
                     rotate > 0 ? "The keys of \(plural(rotate, "personal vault")) are to be changed." : nil)
        case "emergency.viewed":
            let items = count(d["items"])
            return t("\(S) viewed \(T == "you" ? "your" : possessive(T)) vaults through emergency access",
                     items.map { "\(plural($0, "item"))." }, warn: T == "you")

        case "vault.created": return t("\(S) created \(VV())")
        case "vault.renamed": return t("\(S) renamed \(VV())")
        case "vault.deleted": return t("\(S) deleted \(VV(unknown: "a vault"))")
        case "vault.key_rotated": return t("\(S) replaced the key of \(VV())", "Every item in it was encrypted again.")
        case "vault.manifest_started":
            return t("Change tracking turned on for \(VV())",
                     "PassAuth apps now notice when the server's copy of this vault doesn't match what its members saved.")
        case "vault.manifest_reset":
            return t("\(S) reset the record of \(VV()) to the server's copy", "The vault was accepted as the server had it then.", warn: true)

        case "member.invited": return t("\(S) invited \(T) to \(VV())", access)
        case "member.key_updated": return t("\(S) shared \(VV()) with \(T) again", access)
        case "member.role_changed":
            let from = roleText(d["from"])
            return t("\(S) changed \(possessive(T)) \(str(d["status"]) == "invited" ? "invitation" : "access") to \(VV())",
                     from != nil && role != nil ? "From \(from!) to \(role!)." : access)
        case "member.accepted": return t("\(S) accepted the invitation to \(VV())")
        case "member.declined": return t("\(S) declined the invitation to \(VV())")
        case "member.left": return t("\(S) left \(VV())")
        case "member.removed":
            return t(str(d["status"]) == "invited" ? "\(S) cancelled \(possessive(T)) invitation to \(VV())" : "\(S) removed \(T) from \(VV())",
                     d["rotated"] == .bool(true) ? "The vault key was replaced at the same time." : nil)

        case "item.created": return t("\(S) added \(item()) to \(V())")
        case "item.updated": return t("\(S) edited \(item())\(inVault())")
        case "item.moved":
            if let to = str(d["to"]) { return t("\(S) moved \(item()) from \(V()) to \(V(to))") }
            if let from = str(d["from"]) { return t("\(S) moved \(item()) from \(V(from)) to \(V())") }
            return t("\(S) moved \(item())")
        case "item.trashed": return t("\(S) moved \(item()) to the trash\(inVault())")
        case "item.restored": return t("\(S) restored \(item()) from the trash\(inVault())")
        case "item.deleted": return t("\(S) deleted \(item()) for good\(inVault())")
        case "item.imported":
            let n = count(d["count"])
            return t("\(S) imported \(n.map { plural($0, "item") } ?? "items") into \(V())")
        case "trash.emptied":
            let n = count(d["count"])
            let days = count(d["days"]) ?? 0
            return t("\(n.map { plural($0, "item") } ?? "Items") in the trash of \(V()) \(n == 1 ? "was" : "were") deleted for good",
                     days > 0 ? "\(n == 1 ? "It" : "They") had been in the trash for more than \(plural(days, "day"))." : nil)

        case "admin.user_disabled":
            return t("\(S) disabled \(accountRef(e, ctx))", warn: ctx.me != nil && e.targetUser?.id == ctx.me)
        case "admin.user_enabled": return t("\(S) turned sign-in back on for \(accountRef(e, ctx))")
        case "admin.sessions_revoked":
            let n = count(d["count"]) ?? 0
            return t("\(S) signed out every session of \(accountRef(e, ctx))", n > 0 ? "\(plural(n, "session")) ended." : nil)
        case "admin.two_step_reset":
            return t("\(S) turned off two-step login for \(accountRef(e, ctx))", "Every two-step method was removed.",
                     warn: ctx.me != nil && e.targetUser?.id == ctx.me)
        case "admin.user_deleted": return t("\(S) deleted \(accountRef(e, ctx))")
        default:
            let cat = category[String(e.type.split(separator: ".").first ?? "")] ?? "Other activity"
            return t(e.actor != nil ? "\(cat) by \(you ? "you" : S)" : cat, "Recorded as \(e.type).")
        }
    }

    static func yours(_ ref: String) -> String { ref == "your account" ? "yours" : ref }
}

extension VaultRepository {
    /// The unlocked account's user id (what activity events and history versions name as "you").
    public var activeUserId: String? { sessions[activeId]?.meId }

    /// Whether the server keeps an activity log (`/api/config` feature `activity_log`).
    public func hasActivityLog() async -> Bool { await serverFeatures()?.contains("activity_log") ?? false }

    /// One page of the account's activity (`vaultId` nil) or of one vault's, older than `before`.
    public func activityPage(vaultId: String?, before: String?) async throws -> ActivityPage {
        let base = vaultId.map { "/vaults/\(Self.pathPart($0))/events" } ?? "/account/events"
        return ActivityLog.readPage(try await api.call(activeId, base + ActivityLog.query(before: before)))
    }
}
