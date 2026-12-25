import Foundation
import PassAuthCore
@testable import PassAuthKit
import XCTest

/// What a large vault costs in memory: iOS ends an AutoFill extension at about 120 MB, so opening
/// the copy and writing it must not hold it more often than needed (`AutofillRoom`).
@MainActor
final class LargeVaultTests: XCTestCase {
    /// The most this process's heap held while `body` ran, above what it held before.
    private final class Heap: @unchecked Sendable {
        private let lock = NSLock()
        private var stopped = false
        private var most: UInt64 = 0
        private let before = Heap.now()

        static func now() -> UInt64 {
            var m = malloc_statistics_t()
            malloc_zone_statistics(nil, &m)
            return UInt64(m.size_in_use)
        }

        init() {
            Thread.detachNewThread { [self] in
                while lock.withLock({ most = max(most, Heap.now()); return !stopped }) { usleep(1000) }
            }
        }

        func end() -> UInt64 {
            lock.withLock {
                stopped = true
                return most - min(most, before)
            }
        }
    }

    private func rows(_ n: Int, size: Int) -> [SyncItem] {
        (0..<n).map { i in
            SyncItem(id: "item-\(i)", vaultId: "v", itemKey: "k\(i)", data: String(repeating: "abcdefg\(i % 10)", count: size / 8), revision: Int64(i),
                     deletedAt: i % 7 == 0 ? 5 : nil, createdAt: 1, updatedAt: 2, dataSha256: nil)
        }
    }

    func testTheCopyIsWrittenItemByItemAndReadsBackTheSame() throws {
        var all = rows(30, size: 64)
        all[7].itemKey = nil
        all[7].data = nil
        all[7].dataSha256 = "hash"
        all[8].servedSha256 = "served"
        for items in [all, []] {
            var s = SyncSnapshot(revision: 9, cursor: "c", user: ["id": "u", "name": "A \"quoted\" / name"], bundle: ["items": .array([])],
                                 vaults: [SyncVault(id: "v", meta: "m", wrappedKey: "w")], items: items)
            s.warned = LocalWarnings(vaults: ["v"])
            let data = try s.encoded()
            XCTAssertEqual(SyncSnapshot.decode(data), s)
            XCTAssertEqual(try JSONDecoder().decode(SyncSnapshot.self, from: data), s)
            s.cursor = nil
            s.user = nil
            s.warned = nil
            XCTAssertEqual(SyncSnapshot.decode(try s.encoded()), s)
        }
    }

    /// The hash made here is the core's, and a manifest over hashes is the one over the data.
    func testARowsHashIsTheCores() throws {
        for text in ["", "a", "AbC-_09", String(repeating: "x", count: 100_000), "ünïcode"] {
            XCTAssertEqual(VaultManifest.dataHash(text), manifestDataHash(data: text))
        }
        let created = try createAccount(accountId: try newId(), password: "correct horse battery staple", withSecretKey: false)
        let vid = try newId()
        let key = try created.account.newVaultKeyBound(vaultId: vid, keyEpoch: 1).key
        let rows = rows(20, size: 200)
        let whole = JSON.array(rows.map { ["id": .string($0.id), "deleted_at": $0.deletedAt.map(JSON.int) ?? .null, "data": .string($0.data ?? "")] }).text
        let w = try key.manifestStart(vaultId: vid, keyEpoch: 1, version: 1, prev: nil, itemsJson: whole)
        let header = SyncVault(id: vid, keyEpoch: 1, seq: 1, manifest: w.sealed, manifestSeq: 1, manifestPrev: w.prev)
        XCTAssertEqual(VaultManifest.verify(header, key: key, remembered: nil, rows: rows).status, .ok)
        var changed = rows
        changed[3].data = "other"
        XCTAssertEqual(VaultManifest.verify(header, key: key, remembered: nil, rows: changed).status, .mismatch)
        XCTAssertFalse(VaultManifest.rowsJson(rows).contains("abcdefg"), "never the data itself")
    }

    func testWritingAndCheckingALargeCopyHoldsItOnce() throws {
        let items = rows(2000, size: 8000)
        let size = items.reduce(UInt64(0)) { $0 + UInt64($1.data?.utf8.count ?? 0) }
        let s = SyncSnapshot(revision: 9, cursor: "c", user: nil, bundle: nil, vaults: [], items: items)
        var heap = Heap()
        XCTAssertGreaterThan(try s.encoded().count, Int(size))
        let written = heap.end()
        XCTAssertLessThan(written, size * 3 / 2, "written: \(written >> 20) MB for \(size >> 20) MB")
        heap = Heap()
        XCTAssertFalse(VaultManifest.rowsJson(items).isEmpty)
        let checked = heap.end()
        XCTAssertLessThan(checked, size / 2, "checked: \(checked >> 20) MB for \(size >> 20) MB")
    }
}
