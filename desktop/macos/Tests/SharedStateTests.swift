import Foundation
@testable import PassAuthKit
import XCTest

/// The Mac app and its AutoFill extension share one state directory (App Group).
@MainActor
final class SharedStateTests: XCTestCase {
    private func tempDir() throws -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("pa-shared-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        addTeardownBlock {
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: d.path)
            try? FileManager.default.removeItem(at: d)
        }
        return d
    }

    /// The other process holds the state lock (it is creating the state right now): this one
    /// must not start a fresh state of its own (that wipes the other's Keychain key).
    func testNoFreshStateWhileTheOtherProcessHoldsTheLock() throws {
        let dir = try tempDir()
        let held = try XCTUnwrap(FileLock.acquireSync(FileLock.url("state", directory: dir)))
        defer { held.release() }
        let store = SecureStore(directory: dir, role: .app)
        store.load()
        XCTAssertFalse(store.loaded, "must retry later, not start fresh")
    }

    /// The directory can't be listed (e.g. the group container was refused): not a fresh install.
    func testUnreadableDirectoryIsNotAFreshInstall() throws {
        let dir = try tempDir()
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: dir.path)
        let store = SecureStore(directory: dir, role: .app)
        store.load()
        XCTAssertFalse(store.loaded)
    }

    func testMacAppNamesItselfDesktop() {
        XCTAssertEqual(SharedConfig.macClient(isApp: true).header, "desktop")
        XCTAssertEqual(SharedConfig.macClient(isApp: true).device, "PassAuth for Mac")
        XCTAssertEqual(SharedConfig.macClient(isApp: false).header, "macos-autofill")
        XCTAssertEqual(SharedConfig.macClient(isApp: false).device, "PassAuth for Mac AutoFill")
    }

    /// A shared copy holds whole trashed rows (the app shows the trash); a private extension copy
    /// may keep summaries.
    func testSharedCopyFetchesWholeTrash() {
        XCTAssertFalse(SharedConfig.macTrashSummary(sharedState: true))
        XCTAssertTrue(SharedConfig.macTrashSummary(sharedState: false))
    }
}
