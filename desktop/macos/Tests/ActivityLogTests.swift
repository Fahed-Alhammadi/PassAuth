@testable import PassAuthKit
import XCTest

/// The activity log's reading and sentences: the same cases as the web vault's `activity.test.ts`.
final class ActivityLogTests: XCTestCase {
    let me = "u-me"
    lazy var account = ActivityContext(me: me, vaultName: { ["v-personal": "Personal", "v-family": "Family"][$0] },
                                       itemName: { ["i-github": "GitHub"][$0] })
    let alex: JSON = ["id": "u-alex", "email": "alex@example.com", "name": "Alex Morgan"]

    func ev(_ type: String, actor: JSON? = nil, vault: String? = nil, item: String? = nil, target: JSON? = nil, data: JSON = [:]) -> ActivityEvent {
        var o: [String: JSON] = ["id": "e1", "at": 1_700_000_000, "type": .string(type), "data": data,
                                 "actor": actor ?? ["id": .string(me), "email": "me@example.com", "name": "Me"]]
        if let vault { o["vault_id"] = .string(vault) }
        if let item { o["item_id"] = .string(item) }
        if let target { o["target_user"] = target }
        return ActivityLog.readEvent(.object(o))!
    }

    func testReadsEventsAndTheCursorLeavingMalformedOnesOut() {
        let page = ActivityLog.readPage([
            "events": [
                ["id": "a", "at": 1, "type": "item.created"],
                ["id": "b", "type": "item.created"],
                ["id": "c", "at": 2, "type": "member.removed", "target_user": ["id": "t"]],
            ],
            "next": "cursor-1",
        ])
        XCTAssertEqual(page.next, "cursor-1")
        XCTAssertEqual(page.events.map(\.id), ["a", "c"])
        XCTAssertEqual(page.events[1].targetUser?.id, "t")
        XCTAssertNil(page.events[1].targetUser?.email)
        XCTAssertNil(ActivityLog.readPage("nonsense").next)
        XCTAssertNil(ActivityLog.readPage(["events": [], "next": ""]).next)
    }

    func testNamesTheReadersOwnActionsVaultsAndItems() {
        XCTAssertEqual(ActivityLog.describe(ev("item.updated", vault: "v-personal", item: "i-github"), account).text, "You edited \"GitHub\" in \"Personal\"")
        XCTAssertEqual(ActivityLog.describe(ev("item.created", actor: alex, vault: "v-family", item: "i-github"), account).text,
                       "Alex Morgan added \"GitHub\" to \"Family\"")
        XCTAssertEqual(ActivityLog.describe(ev("vault.renamed", vault: "v-family"), account).text, "You renamed the vault \"Family\"")
    }

    func testSaysWhatCantBeDecrypted() {
        XCTAssertEqual(ActivityLog.describe(ev("item.deleted", vault: "v-gone", item: "i-gone"), account).text,
                       "You deleted an item for good in a vault you can't open")
        XCTAssertEqual(ActivityLog.describe(ev("vault.deleted", vault: "v-gone"), account).text, "You deleted a vault")
        let removed = ActivityLog.describe(ev("member.removed", actor: alex, vault: "v-gone", target: ["id": .string(me), "email": "me@example.com"],
                                              data: ["status": "active", "rotated": true]), account)
        XCTAssertEqual(removed, ActivityText(text: "Alex Morgan removed you from a vault you can't open", detail: "The vault key was replaced at the same time."))
    }

    func testCallsTheVaultBeingViewedThisVault() {
        var ctx = account
        ctx.vault = "v-family"
        XCTAssertEqual(ActivityLog.describe(ev("item.trashed", actor: alex, vault: "v-family", item: "i-github"), ctx).text,
                       "Alex Morgan moved \"GitHub\" to the trash")
        XCTAssertEqual(ActivityLog.describe(ev("member.invited", vault: "v-family", target: ["id": "u-b", "email": "bo@example.com"], data: ["role": "write"]), ctx),
                       ActivityText(text: "You invited bo@example.com to this vault", detail: "Access: can edit."))
        XCTAssertEqual(ActivityLog.describe(ev("item.moved", vault: "v-family", item: "i-github", data: ["to": "v-personal"]), ctx).text,
                       "You moved \"GitHub\" from this vault to \"Personal\"")
    }

    func testInvitationsAndTheirAnswers() {
        let changed = ev("member.role_changed", vault: "v-family", target: ["id": "u-b", "email": "bo@example.com"],
                         data: ["role": "write", "from": "read", "status": "invited"])
        XCTAssertEqual(ActivityLog.describe(changed, account),
                       ActivityText(text: "You changed bo@example.com's invitation to the vault \"Family\"", detail: "From can view to can edit."))
        let cancelled = ev("member.removed", vault: "v-family", target: ["id": "u-b", "email": "bo@example.com"], data: ["status": "invited"])
        XCTAssertEqual(ActivityLog.describe(cancelled, account), ActivityText(text: "You cancelled bo@example.com's invitation to the vault \"Family\""))
    }

    func testFlagsFailedSignInsAndDescribesSecondSteps() {
        let failed = ev("auth.signin_failed", actor: .null, target: ["id": .string(me), "email": "me@example.com"], data: ["reason": "password", "count": 3])
        XCTAssertEqual(ActivityLog.describe(failed, account),
                       ActivityText(text: "Failed sign-in to your account", detail: "Wrong master password, 3 times.", warn: true))
        XCTAssertEqual(ActivityLog.describe(ev("auth.signed_in", data: ["two_step": "totp", "new_device": true]), account),
                       ActivityText(text: "You signed in", detail: "New device. Second step: authenticator code."))
    }

    func testFilesAndSizes() {
        let t = ActivityLog.describe(ev("attachment.added", vault: "v-personal", item: "i-github", data: ["size": 3_145_728]), account)
        XCTAssertEqual(t.text, "You attached a file to \"GitHub\" in \"Personal\"")
        XCTAssertEqual(t.detail, "3 MB encrypted.")
        XCTAssertEqual(ActivityLog.formatSize(1536), "1.5 KB")
        XCTAssertEqual(ActivityLog.formatSize(800), "800 bytes")
    }

    func testUnknownTypesShowTheirCategory() {
        XCTAssertEqual(ActivityLog.describe(ev("item.teleported"), account), ActivityText(text: "Item activity by you", detail: "Recorded as item.teleported."))
    }

    func testCollapsesAMoveListedInBothVaults() {
        let left = ev("item.moved", vault: "v-a", item: "i", data: ["to": "v-b"])
        var reachedJ: [String: JSON] = ["id": "e2", "at": 1_700_000_000, "type": "item.moved", "vault_id": "v-b", "item_id": "i",
                                        "data": ["from": "v-a"], "actor": ["id": .string(me)]]
        let reached = ActivityLog.readEvent(.object(reachedJ))!
        XCTAssertEqual(ActivityLog.collapseMoves([reached, left]).map(\.id), ["e1"])
        reachedJ["item_id"] = "other"
        XCTAssertEqual(ActivityLog.collapseMoves([ActivityLog.readEvent(.object(reachedJ))!, left]).count, 2)
    }
}
