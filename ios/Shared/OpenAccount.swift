import Foundation
import PassAuthCore

// Small things the app does with the unlocked account: what an open editor holds over a lock, the
// Secret Key kept on this device, the profile name, the trash deadline.

extension VaultRepository {
    // MARK: An unfinished edit over a lock

    /// Seal text of the app's own (an unfinished edit) with the account's key, for as long as the
    /// vault is locked. The keys must still be here (`onVaultClosing`). Only the same account can
    /// open it again, after an unlock.
    public func sealForLock(_ text: String, account id: String) throws -> String {
        guard let session = sessions[id] else { throw UserError("Your vault is locked.") }
        return try session.account.sealOfflineChanges(json: text)
    }

    /// The text `sealForLock` sealed, for the active account once it is unlocked again.
    public func openAfterLock(_ sealed: String) throws -> String {
        guard let session = sessions[activeId] else { throw UserError("Your vault is locked.") }
        return try session.account.openOfflineChanges(sealed: sealed)
    }

    // MARK: The Secret Key kept on this device

    /// The active account's Secret Key as this device keeps it, after its master password was
    /// checked here (with that key, so a key that no longer fits is never shown as the right one).
    public func keptSecretKey(password: String) async throws -> String {
        let id = activeId
        do {
            try await verifyMasterPassword(password)
        } catch let e as UserError where e.message == storedSecretKeyRejectedMessage {
            // This page shows the kept key, so there is no field to type another one in.
            throw UserError("Wrong master password, or the Secret Key kept on this device is out of date.")
        }
        let s = store.get()
        guard activeId == id, isUnlocked, let a = s.active, let key = s.secrets.secretKey(server: a.server, email: a.email) else {
            throw UserError("This device doesn't have your Secret Key.")
        }
        return key
    }

    // MARK: Profile

    /// The longest profile name the server takes.
    public nonisolated static let nameMax = 100

    /// Change the profile name (`PUT /account/profile`); the account's other devices get it with
    /// their next sync.
    public func setName(_ name: String) async throws {
        let id = activeId
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count <= Self.nameMax else { throw UserError("Names can be at most \(Self.nameMax) characters. Shorten it and save again.") }
        _ = try await api.call(id, "/account/profile", body: ["name": .string(trimmed)], method: "PUT")
        store.updateAccount(id) { $0.name = trimmed }
        if activeId == id { try? await sync() }
    }

    // MARK: Trash

    /// Days after which the server's admin has trashed items deleted (0: never); nil when the
    /// server hasn't said so in this session (offline, an older server).
    public var trashDays: Int64? {
        guard vault != nil, let c = copy, c.account == activeId else { return nil }
        return c.snapshot.trashDays
    }
}
