@testable import PassAuthKit

extension VaultRepository {
    /// For the tests of client rules that script a server from before signed sharing (their
    /// `/api/config` lists other features, or nothing): release builds, and every test that
    /// doesn't ask for this, refuse such a server (`ServerSupport`, `ServerSupportTests`).
    @MainActor
    func allowingOlderServers() -> VaultRepository {
        requiresSignedSharing = false
        return self
    }

    /// Logins of the unlocked account that match a page, as AutoFill's list picks them.
    @MainActor
    func loginsFor(_ pageUrl: String) -> [Entry] {
        let fallback = store.get().settings.defaultMatch
        guard let v = vault else { return [] }
        return v.entries.filter { e in e.item.login.map { UrlMatcher.matchesAny(pageUrl, $0, fallback: fallback, allowRegex: v.isPersonal(e)) } ?? false }
    }
}

extension SecureStore {
    /// The highest edit counter this device remembers per item id.
    @MainActor
    func readItemRevs(_ id: String) -> [String: UInt64]? { readItemRevMemory(id)?.revs }
}
