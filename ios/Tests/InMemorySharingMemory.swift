import Foundation
@testable import PassAuthKit

/// The sharing memory in memory only; merges like the Keychain one. `failReads`/`failWrites` act like a
/// Keychain that refuses reads or writes.
final class InMemorySharingMemory: SharingMemory, @unchecked Sendable {
    private var records: [String: SharingMemoryRecord] = [:]
    private let lock = NSLock()
    var failReads = false
    var failWrites = false

    init() {}

    func load(_ account: String) -> SharingMemoryRecord {
        lock.lock()
        defer { lock.unlock() }
        if failReads { return .unreadableRecord }
        return records[account] ?? SharingMemoryRecord()
    }

    @discardableResult
    func save(_ account: String, _ record: SharingMemoryRecord, resolve: SharingMemoryResolver?) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if failReads || failWrites { return false }
        let have = records[account] ?? SharingMemoryRecord()
        records[account] = have.merging(resolve?(have, record) ?? record)
        return true
    }

    /// Replaces the record as it is (tests set up a device's memory with it).
    func put(_ account: String, _ record: SharingMemoryRecord) {
        lock.lock()
        records[account] = record
        lock.unlock()
    }

    func clear(_ account: String) {
        lock.lock()
        records[account] = nil
        lock.unlock()
    }
}
