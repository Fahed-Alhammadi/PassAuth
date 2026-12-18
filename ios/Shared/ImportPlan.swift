import Foundation
import PassAuthCore

/// Import (the web vault's `pages/Import.tsx`): an export file from another password manager, or
/// PassAuth's own, read on this device by the core (`importFile`; plaintext never reaches the
/// server), previewed, then saved item by item through the normal create path (key epoch,
/// manifests, ids kept across a retry). Reading the file needs the core's importers, which only
/// the Mac core has (core-ffi feature `import`, `scripts/build-macos-core.sh`), so that part is
/// macOS only; the phones' cores don't link the importers.
public struct ImportPreview: Sendable {
    /// The core's format name (`bitwarden_json`, `kdbx`…).
    public var format: String
    public var items: [Item]
    /// Notes for the user (skipped entries, unsupported data), as sentences.
    public var warnings: [String]
}

public enum ImportPlan {
    public static let formatLabels = [
        "pass_auth_json": "PassAuth export",
        "bitwarden_json": "Bitwarden JSON",
        "bitwarden_csv": "Bitwarden CSV",
        "one_password1pux": "1Password (.1pux)",
        "one_password_1pux": "1Password (.1pux)",
        "one_password_csv": "1Password CSV",
        "passbolt_csv": "Passbolt CSV",
        "kdbx": "KeePass database",
        "lastpass_csv": "LastPass CSV",
        "chrome_csv": "Browser CSV (Chrome, Edge, Firefox or Safari)",
        "generic_csv": "CSV file (columns matched by name)",
    ]
    /// The file types the open panel offers.
    public static let extensions = ["json", "csv", "1pux", "kdbx"]

    public static let wrongPassword = "That password did not open the file. Check it and try again; it is the password set when the file was exported, not your PassAuth master password."

    public static func formatLabel(_ f: String) -> String { formatLabels[f] ?? f }

    /// Core warnings are terse lower-case notes; present them as sentences.
    public static func sentence(_ s: String) -> String {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = t.first else { return t }
        let up = first.uppercased() + t.dropFirst()
        return [".", "!", "?"].contains(where: { up.hasSuffix($0) }) ? up : up + "."
    }

    /// Why the file couldn't be read, in the app's words.
    public static func readError(_ message: String) -> String {
        "PassAuth could not read this file: \(sentence(message)) Check that it is an unmodified export from Bitwarden, Vaultwarden, 1Password, Passbolt, KeePass, LastPass or a browser, then try again."
    }

    /// The core's import result (`{format, items, warnings}`) as items this app saves. An item
    /// this app can't read is left out with a warning; the others are still imported.
    public static func read(_ json: String) throws -> ImportPreview {
        let j = try JSON.parse(json)
        let raw = j["items"]?.array ?? []
        let items = raw.compactMap { try? ItemCodec.decode($0.text) }
        var warnings = (j["warnings"]?.array ?? []).compactMap(\.string).map(sentence)
        let skipped = raw.count - items.count
        if skipped > 0 {
            warnings.append(skipped == 1 ? "1 item couldn't be read and was skipped." : "\(skipped) items couldn't be read and were skipped.")
        }
        return ImportPreview(format: j["format"]?.string ?? "", items: items, warnings: warnings)
    }

    /// Counts per kind (in the editor's order) and the folders, for the preview.
    public static func summary(_ items: [Item]) -> (counts: [(kind: ItemKind, count: Int)], folders: [String]) {
        var counts: [ItemKind: Int] = [:]
        var folders = Set<String>()
        for i in items {
            counts[i.kind, default: 0] += 1
            if let f = i.folder, !f.isEmpty { folders.insert(f) }
        }
        return (ItemKind.allCases.compactMap { k in counts[k].map { (k, $0) } },
                folders.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending })
    }

    /// An imported item as it is saved: without a file list (its files belong to the item they
    /// were attached to, and the keys of another account's files mean nothing here).
    public static func forImport(_ item: Item) -> Item {
        var i = item
        i.attachments = nil
        i.extra["attachments"] = nil
        return i
    }
}

#if os(macOS)
/// What reading a file asks for next.
public enum ImportRead: Sendable {
    case preview(ImportPreview)
    /// The file is password protected (an encrypted export, a KeePass database).
    case needsPassword
}

extension ImportPlan {
    /// Read an export file with the core's importers (Mac core only). `password`: the file's own
    /// password, not the master password. Throws `UserError` with the reason.
    public static func readFile(_ data: Data, password: String?) async throws -> ImportRead {
        do {
            let json = try await Task.detached { try importFile(data: data, password: password) }.value
            return .preview(try read(json))
        } catch CoreError.PasswordRequired {
            return .needsPassword
        } catch CoreError.DecryptFailed {
            throw UserError(password == nil ? readError("it is damaged or encrypted in a way PassAuth doesn't know") : wrongPassword)
        } catch CoreError.Invalid(let message) {
            throw UserError(readError(message))
        } catch let e as UserError {
            throw e
        } catch {
            throw UserError(readError(error.localizedDescription))
        }
    }
}
#endif

extension VaultRepository {
    /// Save imported items into `vaultId`, one create each, starting at `from` (the next item
    /// after an earlier attempt stopped). `ids[n]` is item n's id, made once by the caller, so an
    /// item whose create reached the server before a failure isn't saved twice when it is tried
    /// again. Needs a connection (nothing is queued offline). Returns how many are saved in all.
    public func importItems(_ items: [Item], ids: [String], into vaultId: String, from: Int = 0,
                            progress: @MainActor (Int) -> Void) async throws -> Int {
        precondition(ids.count == items.count)
        guard let v = vault, !v.offline else { throw UserError("You're offline. Importing needs a connection to your server.") }
        guard v.vaults.contains(where: { $0.id == vaultId && $0.role != .read }) else { throw UserError("Choose a vault you can add items to.") }
        var done = from
        while done < items.count {
            guard vault != nil else { throw UserError("The vault was locked during the import. Unlock it and import the file again.") }
            try await createItem(ImportPlan.forImport(items[done]), vaultId: vaultId, id: ids[done])
            if lastWriteQueued {
                // Went offline: this item waits in the offline list and is sent later; stop here.
                done += 1
                progress(done)
                throw UserError("You went offline. \(done) of \(items.count) items are imported or waiting to be sent; import the rest when you're back online.")
            }
            done += 1
            progress(done)
        }
        return done
    }

    /// New item ids for an import (one per item, kept across retries).
    public func newItemIds(_ count: Int) throws -> [String] {
        try (0..<count).map { _ in try newId() }
    }
}
