@testable import PassAuthKit
import PassAuthCore
import XCTest

/// Import on the Mac: the core's importers (Mac core only, feature `import`), the preview and
/// what is saved.
final class ImportPlanTests: XCTestCase {
    func testReadsACsvExport() async throws {
        let csv = "name,url,username,password\nExample,https://example.com,alex,hunter22\nNotes only,,,\n"
        guard case .preview(let p) = try await ImportPlan.readFile(Data(csv.utf8), password: nil) else { return XCTFail("no preview") }
        XCTAssertEqual(p.items.first?.name, "Example")
        XCTAssertEqual(p.items.first?.login?.password, "hunter22")
        XCTAssertFalse(p.format.isEmpty)
        XCTAssertNotEqual(ImportPlan.formatLabel(p.format), "")
    }

    func testAsksForThePasswordOfAnEncryptedExportAndSaysWhenItIsWrong() async throws {
        var item = Item()
        item.name = "Secret"
        item.folder = "Work"
        let file = try exportVaultEncrypted(itemsJson: "[\(ItemCodec.encode(item))]", password: "file-password-1")
        guard case .needsPassword = try await ImportPlan.readFile(Data(file.utf8), password: nil) else { return XCTFail("no password asked") }
        do {
            _ = try await ImportPlan.readFile(Data(file.utf8), password: "wrong-password")
            XCTFail("opened with a wrong password")
        } catch let e as UserError {
            XCTAssertEqual(e.localizedDescription, ImportPlan.wrongPassword)
        }
        guard case .preview(let p) = try await ImportPlan.readFile(Data(file.utf8), password: "file-password-1") else { return XCTFail("no preview") }
        XCTAssertEqual(p.items.map(\.name), ["Secret"])
        let s = ImportPlan.summary(p.items)
        XCTAssertEqual(s.folders, ["Work"])
        XCTAssertEqual(s.counts.first?.kind, .note)
    }

    func testSaysWhatIsWrongWithAFileItCantRead() async {
        do {
            _ = try await ImportPlan.readFile(Data([0xff, 0xfe, 0x00]), password: nil)
            XCTFail("read garbage")
        } catch {
            XCTAssertTrue(error.localizedDescription.hasPrefix("PassAuth could not read this file:"), error.localizedDescription)
        }
    }

    func testImportedItemsLeaveTheirFilesBehind() {
        var item = Item()
        item.attachments = [["id": "f1"]]
        XCTAssertNil(ImportPlan.forImport(item).attachments)
        XCTAssertEqual(ImportPlan.sentence("skipped 2 entries"), "Skipped 2 entries.")
    }

    /// One item the app can't read doesn't stop the import: it is left out with a warning.
    func testSkipsAnItemItCantReadWithAWarning() throws {
        let json = #"{"format":"bitwarden_json","items":[{"name":"Kept"},42,"text"],"warnings":["skipped 1 folder"]}"#
        let p = try ImportPlan.read(json)
        XCTAssertEqual(p.items.map(\.name), ["Kept"])
        XCTAssertEqual(p.warnings, ["Skipped 1 folder.", "2 items couldn't be read and were skipped."])
        let one = try ImportPlan.read(#"{"format":"x","items":[42]}"#)
        XCTAssertEqual(one.warnings, ["1 item couldn't be read and was skipped."])
        XCTAssertEqual(try ImportPlan.read(#"{"format":"x","items":[]}"#).warnings, [])
    }
}
