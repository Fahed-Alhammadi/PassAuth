import Foundation
import PassAuthCore

// Vault management for the Mac app (the web vault's `createVault`, `renameVault`, `deleteVault`,
// `leaveVault`, `lookupUser`, `loadMembers`, `shareVault` and `removeMember` in `lib/vault.ts`):
// shared vaults with signed sharing (ARCHITECTURE "Signed sharing"). Every signature, seal and
// check is the core's (`roster_review`, `seal_and_sign_share`, `sign_roster`, key pins); this
// file only orders the requests the way the web vault does. A change is built only from the
// state this device verified in the same sync (the vault's trusted roster and key epoch) and the
// members answer that decides it; anything that moved in between is synced and tried once more.

/// A member or invitee of a vault, as the members list shows them.
public struct VaultMemberInfo: Identifiable, Equatable, Sendable {
    public var id: String { userId }
    public let userId: String
    /// As the server lists it (cleaned); the pinned email is shown first where there is one.
    public let email: String
    public let name: String
    public let role: Role
    /// Invited and not accepted yet.
    public let invited: Bool
    public let isSelf: Bool
    /// The identity fingerprint (nil when the server's identity doesn't verify).
    public let fingerprint: String?
    /// How the identity compares with the account's known keys: `new`, `match`, `changed`,
    /// `upgraded`, `email_conflict` (nil for this account).
    public let pin: String?
    public let verified: Bool
}

/// Someone found by email to share with.
public struct FoundPerson: Equatable, Sendable {
    public let userId: String
    public let email: String
    public let name: String
    /// The identity as the core reads it.
    let identity: String
    public let fingerprint: String
    /// `new`, `match`, `changed`, `upgraded`, `email_conflict`.
    public let pin: String
    public let verified: Bool
    /// Their keys changed since they were pinned (or another account has this email): sharing
    /// stops until they are compared and trusted again.
    public var blocked: Bool { pin == "changed" || pin == "email_conflict" }
}

/// What a share or a removal needs next.
public enum MemberChange: Equatable, Sendable {
    /// Done. `invited`: an invitation the person still has to accept.
    case done(invited: Bool)
    /// The vault's first signed member list: the user confirms these members (the review's
    /// digest goes back as `reviewed`).
    case review(MemberReview)
    /// People the signed member list names whom the server no longer lists: the user confirms
    /// they are gone (their ids go back as `confirmed`).
    case confirm([MemberReview.MissingPerson])
}

public enum VaultSharingText {
    public static let unexpected = "The server sent an unexpected response. Try again."
    public static let manageOnly = "Only the vault's owner or an admin can do this."
    public static let unverified = "PassAuth couldn't verify this vault's signed member list, so it didn't change it. Ask its owner, or your server's admin."
    public static let moved = "This vault's members or key changed while PassAuth checked them. Try again."
    public static let lastVault = "You can't delete your last vault."
    public static let notFound = "There's no account with this email on your server."
    public static let rotationLeft = "Shared, but the vault's key wasn't replaced yet. Replace it from this vault's settings."

    public static func roleLabel(_ r: Role) -> String {
        switch r {
        case .owner: "Owner"
        case .admin: "Can manage and share"
        case .write: "Can edit"
        case .read: "Can view"
        }
    }
}

extension VaultRepository {
    // MARK: Vaults

    /// A new vault owned by this account: its key wrapped with the account key (bound to epoch 0
    /// when every app of the account reads that), its name encrypted with it.
    public func createVault(name: String) async throws -> String {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { throw UserError("Enter a name for the vault.") }
        return try await lock.run {
            _ = try requireVault()
            let id = activeId
            guard let session = sessions[id] else { throw UserError("Your vault is locked.") }
            let account = session.account
            let bound = session.accountWrapsV2
            let made: (vid: String, wrapped: String, meta: String) = try await core {
                let vid = try newId()
                let nv = bound ? try account.newVaultKeyBound(vaultId: vid, keyEpoch: 0) : try account.newVaultKey(vaultId: vid)
                return (vid, nv.wrapped, try nv.key.encryptMeta(vaultId: vid, metaJson: (["name": .string(name)] as JSON).text))
            }
            _ = try await api.call(id, "/vaults", body: ["id": .string(made.vid), "meta": .string(made.meta), "wrapped_key": .string(made.wrapped)])
            try await syncLocked()
            vaultKeysChanged()
            return made.vid
        }
    }

    /// Rename a vault (owner or admin): the name encrypted with the vault's current key, at its epoch.
    public func renameVault(_ vaultId: String, name: String) async throws {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { throw UserError("Enter a name for the vault.") }
        try await lock.run {
            var retried = false
            while true {
                let v = try requireVault()
                guard let info = v.vaults.first(where: { $0.id == vaultId }), let key = vaultKeys[vaultId] else { throw UserError("Vault not found.") }
                guard info.role == .owner || info.role == .admin else { throw UserError(VaultSharingText.manageOnly) }
                let meta = try await core { try key.encryptMeta(vaultId: vaultId, metaJson: (["name": .string(name)] as JSON).text) }
                var body: [String: JSON] = ["meta": .string(meta)]
                if let e = info.keyEpoch { body["key_epoch"] = .int(e) }
                do {
                    _ = try await api.call(activeId, "/vaults/\(Self.pathPart(vaultId))", body: .object(body), method: "PUT")
                    break
                } catch let e as ApiError where e.status == 409 && e.hasCode("vault_key_changed") && !retried {
                    retried = true
                    try await syncLocked()
                }
            }
            try await syncLocked()
        }
    }

    /// Delete a vault (owner) or leave one shared with the account. Afterwards the account's key
    /// pins get a tombstone for it (`pins_leave`), so the same vault served again is refused.
    public func deleteVault(_ vaultId: String) async throws { try await leaveOrDelete(vaultId, delete: true) }
    public func leaveVault(_ vaultId: String) async throws { try await leaveOrDelete(vaultId, delete: false) }

    private func leaveOrDelete(_ vaultId: String, delete: Bool) async throws {
        try await lock.run {
            let v = try requireVault()
            let id = activeId
            guard let session = sessions[id], let info = v.vaults.first(where: { $0.id == vaultId }) else { throw UserError("Vault not found.") }
            if delete && info.role != .owner { throw UserError("Only the vault's owner can delete it.") }
            if !delete && info.role == .owner { throw UserError("You own this vault, so you can't leave it. Delete it instead.") }
            let path = delete ? "/vaults/\(Self.pathPart(vaultId))" : "/vaults/\(Self.pathPart(vaultId))/members/\(Self.pathPart(session.meId))"
            do {
                _ = try await api.call(id, path, method: "DELETE")
            } catch let e as ApiError where e.status == 409 && e.hasCode("last_vault") {
                throw UserError(VaultSharingText.lastVault)
            }
            // The roster version this device trusts for it (the verified row, else the one remembered).
            let memory = loadMemory(id, session)
            let row = copy?.snapshot.vaults.first { $0.id == vaultId }
            let version = (row?.memberRoster ?? memory.rosters[vaultId]).flatMap(SignedSharing.rosterVersion) ?? 0
            let now = Int64(Date().timeIntervalSince1970)
            try? await updatePins(id, session) { pins in try pinsLeave(pinsJson: pins, vaultId: vaultId, rosterVersion: version, now: now) }
            try await syncLocked()
            vaultKeysChanged()
        }
    }

    // MARK: Members

    /// A vault's members and invitees with their fingerprints and how they compare with the
    /// account's known keys.
    public func vaultMembers(_ vaultId: String) async throws -> [VaultMemberInfo] {
        let id = activeId
        guard let session = sessions[id] else { throw UserError("Your vault is locked.") }
        let answer = try await api.call(id, "/vaults/\(Self.pathPart(vaultId))/members")
        guard case .array(let list)? = answer["members"] else { throw UserError(VaultSharingText.unexpected) }
        let (pins, _) = devicePins(id, session)
        var out: [VaultMemberInfo] = []
        for m in list {
            guard let identity = SharingIdentity.json(m), let role = m["role"]?.string.flatMap(Role.init(rawValue:)) else {
                throw UserError(VaultSharingText.unexpected)
            }
            let uid = m.str("user_id")
            let me = uid == session.meId
            let email = SharingIdentity.pinEmail(m.str("email"))
            let fingerprint = (try? verifyIdentity(identityJson: identity)).flatMap { try? JSON.parse($0) }?["fingerprint"]?.string
            let pin = me ? nil : try? pinCheck(pinsJson: pins, identityJson: identity, email: email.isEmpty ? nil : email)
            out.append(VaultMemberInfo(userId: uid, email: KeyPinsReader.email(pins, uid) ?? SharingText.shownEmail(email),
                                       name: ShownText.clean(m.str("name"), limit: 128), role: role, invited: m["status"]?.string == "invited",
                                       isSelf: me, fingerprint: fingerprint, pin: pin, verified: KeyPinsReader.verified(pins, uid)))
        }
        let order: [Role] = [.owner, .admin, .write, .read]
        return out.sorted { a, b in
            if a.isSelf != b.isSelf { return a.isSelf }
            let ai = order.firstIndex(of: a.role) ?? 9, bi = order.firstIndex(of: b.role) ?? 9
            return ai != bi ? ai < bi : a.email < b.email
        }
    }

    /// Someone on this server to share with, by email, with their fingerprint (to compare with
    /// them) and how it compares with the account's known keys.
    public func lookupPerson(email raw: String) async throws -> FoundPerson {
        let email = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard email.contains("@") else { throw UserError("Enter the person's email address.") }
        let id = activeId
        guard let session = sessions[id] else { throw UserError("Your vault is locked.") }
        let q = email.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-_.~"))) ?? email
        let answer: JSON
        do {
            answer = try await api.call(id, "/users/lookup?email=\(q)")
        } catch let e as ApiError where e.status == 404 {
            throw UserError(VaultSharingText.notFound)
        }
        // Signing fields all present or all absent (some without the others would read as a
        // legacy identity: a downgrade).
        let parts = ["signing_key", "identity_signature", "x25519_signature"].map { answer[$0]?.string?.isEmpty == false }
        guard parts.allSatisfy({ $0 }) || parts.allSatisfy({ !$0 }),
              let identity = SharingIdentity.json(answer),
              let info = try? JSON.parse(try verifyIdentity(identityJson: identity)), let fingerprint = info["fingerprint"]?.string else {
            throw UserError(VaultSharingText.unexpected)
        }
        if (answer["user_id"]?.string ?? answer.str("id")) == session.meId { throw UserError("That's your own account.") }
        let (pins, _) = devicePins(id, session)
        let pinEmail = SharingIdentity.pinEmail(email)
        let uid = answer["user_id"]?.string ?? answer.str("id")
        let pin = try pinCheck(pinsJson: pins, identityJson: identity, email: pinEmail)
        return FoundPerson(userId: uid, email: pinEmail, name: ShownText.clean(answer.str("name"), limit: 128), identity: identity,
                           fingerprint: fingerprint, pin: pin, verified: KeyPinsReader.verified(pins, uid))
    }

    /// Share a vault with `person` (or change an existing member's or invitee's access): their key
    /// sealed and signed at the vault's verified key epoch, and the next member list signed over
    /// exactly the members reviewed (the core refuses another list). `.review`/`.confirm`: call
    /// again with what the user confirmed. When the server asks for a new key afterwards (a
    /// personal vault that emergency contacts may hold the key of), it is replaced too.
    public func shareVault(_ vaultId: String, with person: FoundPerson, role: Role, reviewed: String? = nil,
                           confirmed: Set<String> = []) async throws -> MemberChange {
        guard role != .owner else { throw UserError("A vault has one owner.") }
        guard !person.blocked else { throw UserError(SharingText.memberKeyChanged(person.email)) }
        return try await lock.run {
            var retried = false
            while true {
                do {
                    try await syncLocked()
                    let outcome = try await shareOnce(vaultId, person, role, reviewed: reviewed, confirmed: confirmed)
                    if case .rotate(let invited) = outcome {
                        // `rotation_pending`: replace the key now, for everyone in it (the new invitee too).
                        let rotated: RotationOutcome
                        do {
                            rotated = try await rotateLocked(vaultId, confirmed: [], reviewed: nil, personalOnly: false)
                        } catch {
                            throw UserError("\(VaultSharingText.rotationLeft) \(error.localizedDescription)")
                        }
                        guard rotated == .rotated else { throw UserError(VaultSharingText.rotationLeft) }
                        return .done(invited: invited)
                    }
                    if case .change(let c) = outcome { return c }
                    return .done(invited: false)
                } catch let e as MembersChanged {
                    guard !retried else { throw UserError(e.text) }
                    retried = true
                }
            }
        }
    }

    private enum ShareStep { case change(MemberChange), rotate(invited: Bool) }

    private func shareOnce(_ vid: String, _ person: FoundPerson, _ role: Role, reviewed: String?, confirmed: Set<String>) async throws -> ShareStep {
        let id = activeId
        let unverified = UserError(VaultSharingText.unverified)
        let moved = MembersChanged(text: VaultSharingText.moved)
        guard let session = sessions[id], let v = try? requireVault(), let info = v.vaults.first(where: { $0.id == vid }),
              let key = vaultKeys[vid], let c = copy, c.account == id else { throw UserError("Vault not found.") }
        guard info.role == .owner || info.role == .admin else { throw UserError(VaultSharingText.manageOnly) }
        guard signedSharingOn(id, c.snapshot) else { throw UserError(ServerSupport.updateServer) }
        if info.manifest.unresolved { throw UserError(ManifestText.held) }
        // The state this sync verified: the vault's row, its key epoch and trusted roster.
        guard let row = c.snapshot.vaults.first(where: { $0.id == vid }), let epoch = info.keyEpoch, row.keyEpoch == epoch else { throw unverified }
        let trusted = row.memberRoster
        if let t = trusted {
            guard SignedSharing.rosterEpoch(t) == epoch, (try? key.matchesRoster(vaultId: vid, rosterJson: t)) == true else { throw unverified }
        }
        let trustedVersion = Int64(trusted.flatMap(SignedSharing.rosterVersion) ?? 0)
        // The members answer must describe that state.
        func members() async throws -> (answer: JSON, rows: [MemberRow]) {
            let answer = try await api.call(id, "/vaults/\(Self.pathPart(vid))/members")
            guard let rows = Self.memberRows(answer) else { throw UserError(VaultSharingText.unexpected) }
            guard answer["key_epoch"]?.number == epoch, answer["member_roster"]?.string == trusted,
                  (answer["member_roster_seq"]?.number ?? 0) == trustedVersion else { throw moved }
            return (answer, rows)
        }
        /// The list the next roster names: everyone listed, `person` with the new role.
        func listed(_ rows: [MemberRow]) throws -> String {
            var inputs = rows.filter { $0.userId != person.userId }.compactMap { SharingIdentity.memberJson($0.identity, role: $0.role, email: $0.email) }
            guard inputs.count == rows.filter({ $0.userId != person.userId }).count,
                  let mine = SharingIdentity.memberJson(person.identity, role: role.rawValue, email: person.email) else { throw unverified }
            inputs.append(mine)
            return JSON.array(inputs).text
        }
        let first = try await members()
        guard activeId == id, sessions[id] === session else { throw UserError("Your vault is locked.") }
        let (pins, memory) = devicePins(id, session)
        if memory.unreadable { throw UserError(SharingText.memoryUnreadable) }
        guard let signing = session.signing else { throw UserError(session.signingPaused ? SharingText.paused : SharingText.needsIdentity) }
        let myPub = try signing.publicIdentityJson()
        let review: MemberReview
        do {
            guard let r = MemberReview.read(try rosterReview(vaultId: vid, previous: trusted, signerJson: myPub, membersJson: try listed(first.rows), pinsJson: pins))
            else { throw unverified }
            review = r
        } catch let e as CoreError {
            if case .RosterUnauthorized = e { throw UserError("Only the vault's owner can make this change.") }
            throw unverified
        }
        if review.blocked {
            if let changed = review.blockers.first(where: { $0.pin == "changed" || $0.pin == "email_conflict" }) {
                throw UserError(SharingText.memberKeyChanged(changed.shownEmail))
            }
            throw UserError(SharingText.membersDiffer((review.blockers.isEmpty ? review.members : review.blockers).map(\.shownEmail)))
        }
        if review.first {
            // The vault's first signed list: only what the user saw and confirmed is signed; the
            // emails shown must still be kept with the digest (people seen for the first time
            // are pinned with them), as for a key replacement.
            guard reviewed == review.digest, reviewedEmails[vid]?[review.digest] != nil else {
                var shown = reviewedEmails[vid] ?? [:]
                if shown.count >= 8 { shown = [:] }
                var emails = Dictionary(first.rows.map { ($0.userId, $0.email) }, uniquingKeysWith: { a, _ in a })
                emails[person.userId] = person.email
                shown[review.digest] = emails
                reviewedEmails[vid] = shown
                return .change(.review(review))
            }
        } else {
            // Against the trusted list only the person shared with may differ.
            let odd = review.members.filter { $0.change != "same" && $0.userId != person.userId }
            if !odd.isEmpty { throw UserError(SharingText.membersDiffer(odd.map(\.shownEmail))) }
            if !Set(review.missing.map(\.userId)).isSubset(of: confirmed) { return .change(.confirm(review.missing)) }
        }
        guard review.version == UInt64(trustedVersion + 1) else { throw moved }
        // Pin who the user saw: the person shared with (fingerprint shown in the share sheet),
        // and on a first review everyone it showed, with the emails it showed.
        let shownEmails = review.first ? reviewedEmails[vid]?[review.digest] : nil
        let toPin = review.members.filter { !$0.isSelf && ($0.pin == "new" || $0.pin == "upgraded") && ($0.userId == person.userId || review.first) }
        if !toPin.isEmpty {
            let now = Int64(Date().timeIntervalSince1970)
            try await updatePins(id, session) { pins in
                var p = pins
                for m in toPin {
                    let identity = m.userId == person.userId ? person.identity : first.rows.first { $0.userId == m.userId }?.identity
                    guard let identity else { continue }
                    let kept = KeyPinsReader.pin(p, m.userId)
                    // An upgraded identity keeps its pinned email and "verified".
                    let email = m.pin == "upgraded" ? (kept?.email ?? person.email)
                        : (m.userId == person.userId ? person.email : shownEmails?[m.userId])
                    guard let email, !email.isEmpty else { continue }
                    p = try pinSet(pinsJson: p, identityJson: identity, email: email, verified: m.pin == "upgraded" ? (kept?.verified ?? false) : false,
                                   now: now)
                }
                return p
            }
        }
        let epochU = UInt64(epoch)
        let share = try await core { try signing.sealAndSignShare(vaultKey: key, vaultId: vid, recipientJson: person.identity, role: role.rawValue, keyEpoch: epochU) }
        // Fetched again right before signing: the roster must list exactly what was reviewed.
        let again = try await members()
        guard vaultKeys[vid] === key else { throw moved }
        let membersJson = try listed(again.rows)
        let digest = review.digest
        let roster: String
        do {
            roster = try await core { try signing.signRoster(vaultKey: key, vaultId: vid, previous: trusted, keyEpoch: epochU, membersJson: membersJson, reviewed: digest) }
        } catch CoreError.ReviewMismatch {
            throw moved
        }
        let answer: JSON
        do {
            answer = try await api.call(id, "/vaults/\(Self.pathPart(vid))/members", body: [
                "user_id": .string(person.userId), "role": .string(role.rawValue), "sealed_key": .string(share.sealedKey),
                "signature": .string(share.signature), "roster": .string(roster), "key_epoch": .int(epoch),
            ])
        } catch let e as ApiError where e.status == 409 && (e.hasCode("members_changed") || e.hasCode("member_roster_changed") || e.hasCode("vault_key_changed")) {
            throw moved
        }
        // The roster this device signed is the one it trusts now.
        var remembered = loadMemory(id, session)
        remembered.rosters[vid] = roster
        if !remembered.signed.contains(vid) { remembered.signed.append(vid) }
        saveMemory(id, session, remembered)
        reviewedEmails[vid] = nil
        try await syncLocked()
        let invited = answer["status"]?.string == "invited"
        return answer["rotation_pending"] == .bool(true) ? .rotate(invited: invited) : .change(.done(invited: invited))
    }

    /// Remove a member or cancel an invitation and replace the vault key in one request, so
    /// nobody is ever removed without the key change: the new key is sealed and signed for
    /// everyone else and every item re-encrypted (the same path as a key replacement).
    /// `.review`/`.confirm`: call again with what the user confirmed.
    public func removeMember(_ vaultId: String, userId: String, reviewed: String? = nil, confirmed: Set<String> = []) async throws -> MemberChange {
        try await lock.run {
            defer { vaultKeysChanged() }
            try await syncLocked()
            let outcome = try await rotateLocked(vaultId, confirmed: confirmed, reviewed: reviewed, personalOnly: false, removing: userId)
            try? await syncLocked()
            switch outcome {
            case .rotated: return .done(invited: false)
            case .review(_, let r): return .review(r)
            case .confirm(_, let people): return .confirm(people)
            case .shared: throw UserError(ServerSupport.updateServer)
            case .skipped: throw UserError(VaultSharingText.manageOnly)
            }
        }
    }
}
