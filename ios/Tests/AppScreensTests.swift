import PassAuthCore
@testable import PassAuthKit
import UIKit
import SwiftUI
import XCTest
@testable import PassAuth

/// The rules behind the app's screens: the list, the item page, the trash, notices, wording.
@MainActor
final class AppScreensTests: XCTestCase {
    // MARK: Item page and trash

    func testActionsOfWaitingAndViewOnlyItems() {
        XCTAssertTrue(ItemActions.canRestore(canWrite: true, pending: nil))
        XCTAssertTrue(ItemActions.canRestore(canWrite: true, pending: .trash), "taking a waiting trash back works offline")
        XCTAssertFalse(ItemActions.canRestore(canWrite: true, pending: .edit))
        XCTAssertFalse(ItemActions.canRestore(canWrite: false, pending: nil))
        XCTAssertTrue(ItemActions.canPurge(canWrite: true, pending: nil))
        XCTAssertFalse(ItemActions.canPurge(canWrite: true, pending: .trash), "the server refuses it until the trash is synced")
        XCTAssertFalse(ItemActions.canPurge(canWrite: false, pending: nil))
        XCTAssertNil(ItemActions.moveProblem(targets: 1, pending: nil))
        XCTAssertEqual(ItemActions.moveProblem(targets: 0, pending: nil), ItemActions.noTarget)
        XCTAssertEqual(ItemActions.moveProblem(targets: 0, pending: .edit), ItemActions.moveWaits)
    }

    func testTrashDeadline() {
        XCTAssertFalse(TrashText.rule(nil).contains("days"), "offline or an older server: nothing is claimed")
        XCTAssertTrue(TrashText.rule(0).contains("until you delete them"))
        XCTAssertTrue(TrashText.rule(30).contains("after 30 days in the trash at the earliest"))
        XCTAssertTrue(TrashText.rule(1).contains("after 1 day in"))
        XCTAssertTrue(TrashText.confirm(80, skipped: 2).contains("80 items"))
        XCTAssertTrue(TrashText.confirm(80, skipped: 2).contains("2 items stay"))
    }

    func testEmptyTrashGoesOnAfterOneItemAndStopsWithoutAConnection() async {
        var seen: [Int] = []
        var r = await TrashEmptier.run([1, 2, 3], purge: { n in
            seen.append(n)
            if n == 2 { throw ConflictError(itemId: "2") }
        }, progress: { _ in })
        XCTAssertEqual(seen, [1, 2, 3])
        XCTAssertEqual(r.deleted, 2)
        XCTAssertEqual(r.failed, 1)

        seen = []
        r = await TrashEmptier.run([1, 2, 3], purge: { n in
            seen.append(n)
            if n == 2 { throw UserError(cantReachServerMessage) }
        }, progress: { _ in })
        XCTAssertEqual(seen, [1, 2], "every other item would fail the same way")
        XCTAssertEqual(r.deleted, 1)
        XCTAssertEqual(r.failed, 2)
        XCTAssertTrue(TrashText.done(deleted: 1, failed: 2, error: cantReachServerMessage).contains(cantReachServerMessage))
        XCTAssertTrue(TrashEmptier.stops(ApiError(status: 429, code: "rate_limited", message: "")))
        XCTAssertFalse(TrashEmptier.stops(ApiError(status: 403, code: "forbidden", message: "")))
    }

    // MARK: Signing out

    func testSignOutWording() {
        XCTAssertEqual(LogoutCopy.forgetKey("phone"), "Also forget the Secret Key on this phone")
        XCTAssertEqual(LogoutCopy.forgetKey("iPad"), "Also forget the Secret Key on this iPad")
        XCTAssertEqual(LogoutCopy.forgetKeyHelp, "You'll need your Emergency Kit to sign in here again.")
        XCTAssertTrue(LogoutCopy.unsavedKey("phone").contains("it stays on this phone"))
        XCTAssertEqual(AccountText.changeEmail, "To change your email address, use the web vault.")
    }

    /// The choice about the Secret Key must not hide below the sheet's button.
    func testSignOutQuestionOpensAtFullHeightWithLargeText() {
        XCTAssertEqual(SignOutQuestion.heights(asksAboutKey: true, .large), [.fraction(0.68), .large])
        XCTAssertEqual(SignOutQuestion.heights(asksAboutKey: false, .large), [.medium, .large])
        for size in [DynamicTypeSize.xxLarge, .accessibility1, .accessibility5] {
            XCTAssertEqual(SignOutQuestion.heights(asksAboutKey: true, size), [.large])
            XCTAssertEqual(SignOutQuestion.heights(asksAboutKey: false, size), [.large])
        }
    }

    // MARK: Vault list

    func testSortKeepsTheNameOrderForTies() {
        func item(_ name: String, created: Int64, updated: Int64) -> Item { Item(name: name, login: Login(), createdAt: created, updatedAt: updated) }
        let items = [item("a", created: 10, updated: 50), item("b", created: 30, updated: 30), item("c", created: 10, updated: 90), item("d", created: 30, updated: 0)]
        XCTAssertEqual(VaultSort.name.apply(items) { $0 }.map(\.name), ["a", "b", "c", "d"])
        XCTAssertEqual(VaultSort.edited.apply(items) { $0 }.map(\.name), ["c", "a", "b", "d"])
        XCTAssertEqual(VaultSort.newest.apply(items) { $0 }.map(\.name), ["b", "d", "a", "c"])
    }

    func testCodesFilter() {
        var f = ListFilter()
        XCTAssertFalse(f.active)
        f.codes = true
        XCTAssertTrue(f.active)
        var i = Item(login: Login())
        XCTAssertNil(setupKey(i))
        i.login?.totp = "  "
        XCTAssertNil(setupKey(i))
        i.login?.totp = "JBSWY3DPEHPK3PXP"
        XCTAssertEqual(setupKey(i), "JBSWY3DPEHPK3PXP")
    }

    func testOnlyAWideIPadShowsTwoColumns() {
        XCTAssertTrue(VaultTab.splits(.pad, .regular))
        XCTAssertFalse(VaultTab.splits(.pad, .compact), "a narrow window")
        XCTAssertFalse(VaultTab.splits(.phone, .regular), "a large iPhone in landscape stays as it is")
        XCTAssertNil(ReadableWidth.margin(402, pad: true))
        XCTAssertNil(ReadableWidth.margin(720, pad: true))
        XCTAssertNil(ReadableWidth.margin(832, pad: false), "iPhones keep their margins, also in landscape")
        XCTAssertEqual(ReadableWidth.margin(1032, pad: true), 196)
    }

    func testAShortcutNeverReplacesAnOpenEditor() {
        XCTAssertEqual(EditTarget.next(nil, .new(.login), editing: false)?.id, "new:login")
        XCTAssertEqual(EditTarget.next(.edit("a"), .new(.login), editing: false)?.id, "edit:a")
        XCTAssertEqual(EditTarget.next(.new(.card), .edit("a"), editing: true)?.id, "new:card")
        XCTAssertNil(EditTarget.next(nil, .new(.login), editing: true), "an edit that came back after a lock")
    }

    // MARK: Words

    func testNoticesStayLongEnough() {
        XCTAssertEqual(NoticeTime.seconds("Moved.", voiceOver: false), 3.5)
        let long = String(repeating: "word ", count: 30)
        XCTAssertGreaterThan(NoticeTime.seconds(long, voiceOver: false), 9)
        XCTAssertEqual(NoticeTime.seconds(long + long, voiceOver: false), 12)
        XCTAssertGreaterThan(NoticeTime.seconds("Moved.", voiceOver: true), 3.5)
    }

    func testKeyChangeIsNamedAfterWhatChanges() {
        let on = KeyChangeWords(change: .turnOn, newPassword: false)
        for text in [on.question, on.action, on.busy, on.done] { XCTAssertFalse(text.lowercased().contains("password"), text) }
        XCTAssertTrue(KeyChangeWords(change: .turnOff, newPassword: false).done.hasPrefix("Secret Key turned off"))
        for change in [SecretKeyChange.turnOn, .turnOff, .keep] {
            XCTAssertTrue(KeyChangeWords(change: change, newPassword: true).done.hasPrefix("Master password changed"))
        }
    }

    func testPendingCodeSaysWhatToDo() {
        XCTAssertTrue(PendingCodeNote.text(label: "Shop", locked: true).hasSuffix("Unlock PassAuth to save it."))
        XCTAssertTrue(PendingCodeNote.text(label: "", locked: false).hasSuffix("Sign in to PassAuth to save it."))
    }

    func testShownSecretsAreSpelledOut() {
        XCTAssertEqual(spelled("kT 9"), "k T space 9")
        let key = String(repeating: "A", count: 400)
        XCTAssertEqual(spelled(key), key)
    }

    func testCopyrightYear() {
        XCTAssertEqual(copyrightYear(Date(timeIntervalSince1970: 0)), 2026)
        XCTAssertEqual(copyrightYear(Date(timeIntervalSince1970: 1_830_384_000)), 2028)
    }

    func testWebsiteMatchingNamesEveryChoice() {
        XCTAssertEqual(Set(MatchNames.choices + [.default]), Set(UrlMatch.allCases))
        XCTAssertEqual(MatchNames.choices.map(MatchNames.label), ["Base domain", "Host", "Starts with", "Exact", "Regular expression", "Never"])
    }

    // MARK: Generator

    func testGeneratorFollowsTheUsersOptions() throws {
        var g = GeneratorSettings()
        g.length = 32
        g.symbols = false
        let p = try XCTUnwrap(GeneratorOptions.generate(g))
        XCTAssertEqual(p.count, 32)
        XCTAssertTrue(p.allSatisfy { $0.isLetter || $0.isNumber })
        g.passphrase = true
        g.words = 6
        g.separator = "."
        XCTAssertEqual(try XCTUnwrap(GeneratorOptions.generate(g)).split(separator: ".").count, 6)
    }

    func testOldGeneratorOptionsMoveAtTheStart() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("pa-gen-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let suite = "pa-gen-\(UUID().uuidString)"
        let d = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer {
            SecureStore.wipeAll(directory: dir)
            try? FileManager.default.removeItem(at: dir)
            d.removePersistentDomain(forName: suite)
        }
        let store = SecureStore(directory: dir, role: .app)
        let repo = VaultRepository(store: store, api: ApiClient(store: store))
        d.set(40.0, forKey: "generator.length")
        await GeneratorOptions.migrate(repo, from: d)
        XCTAssertNotNil(d.object(forKey: "generator.length"), "kept while the settings can't be written")
        store.load()
        await GeneratorOptions.migrate(repo, from: d)
        XCTAssertEqual(repo.state.settings.generator.length, 40)
        XCTAssertNil(d.object(forKey: "generator.length"))
    }

    // MARK: Connecting

    func testConnectProblemsSayWhatToLookAt() {
        func text(_ c: URLError.Code) -> String { ConnectProblem.text(URLError(c)) }
        XCTAssertEqual(text(.notConnectedToInternet), ConnectProblem.offline)
        XCTAssertEqual(text(.serverCertificateUntrusted), ConnectProblem.certificate)
        XCTAssertEqual(text(.serverCertificateHasUnknownRoot), ConnectProblem.certificate)
        XCTAssertEqual(text(.serverCertificateHasBadDate), ConnectProblem.certificateDate)
        XCTAssertEqual(text(.secureConnectionFailed), ConnectProblem.secureConnection)
        XCTAssertEqual(text(.cannotFindHost), ConnectProblem.name)
        XCTAssertEqual(text(.timedOut), ConnectProblem.slow)
        XCTAssertEqual(text(.networkConnectionLost), ConnectProblem.lost)
        XCTAssertEqual(text(.appTransportSecurityRequiresSecureConnection), ConnectProblem.plainHttp)
        XCTAssertEqual(text(.cannotConnectToHost), ConnectProblem.noServer)
        XCTAssertEqual(ConnectProblem.text(UserError("x")), ConnectProblem.noServer)
    }

    func testSetServerPassesTheReasonOn() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("pa-connect-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer {
            SecureStore.wipeAll(directory: dir)
            try? FileManager.default.removeItem(at: dir)
        }
        let store = SecureStore(directory: dir, role: .app)
        store.load()
        let repo = VaultRepository(store: store, api: ApiClient(store: store) { $0.protocolClasses = [UntrustedServer.self] })
        do {
            try await repo.setServer("https://home.example")
            XCTFail("nothing answers")
        } catch {
            XCTAssertEqual(errorMessage(error), ConnectProblem.certificate)
        }
    }

    func testKindInATitle() {
        XCTAssertEqual(ItemKind.allCases.map(\.inSentence), ["login", "secure note", "card", "identity", "SSH key"])
    }

    // MARK: Attachments

    func testPreviewDeletesItsFileHoweverItCloses() async throws {
        func file() throws -> URL {
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent("pa-preview-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let url = dir.appendingPathComponent("note.txt")
            try Data("hello".utf8).write(to: url)
            return url
        }
        let url = try file()
        XCTAssertTrue(FilePreview.canShow(url))
        FilePreview.present(url) { AttachmentTransfer.discardDownload(url) }
        FilePreview.dismiss()
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path), "the vault closed")
        let other = try file()
        var ran = 0
        let vc = FilePreview.Preview(url: other) { ran += 1 }
        vc.previewControllerDidDismiss(vc)
        vc.viewDidDisappear(false)
        XCTAssertEqual(ran, 1)
        AttachmentTransfer.discardDownload(other)
    }
}

/// Every request fails as with a certificate this device doesn't trust.
private final class UntrustedServer: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() { client?.urlProtocol(self, didFailWithError: URLError(.serverCertificateUntrusted)) }
    override func stopLoading() {}
}
