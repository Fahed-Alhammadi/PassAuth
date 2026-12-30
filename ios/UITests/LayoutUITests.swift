import PassAuthCore
import XCTest

/// The main screens with a waiting emergency request and the sign-out question, to look at: nothing
/// cut off, and every control in reach. Run once per look, on an iPhone and an iPad (which turns too):
///
///   PA_DARK=1        dark mode
///   PA_TEXT_SIZE     a content size category, e.g. UICTContentSizeCategoryAccessibilityXXXL
///   PA_SHOT_SUFFIX   added to the names of the pictures, e.g. "-dark"
@MainActor
final class LayoutUITests: UITestBase {
    private var isPad: Bool { UIDevice.current.userInterfaceIdiom == .pad }

    private func look(_ name: String) {
        sleep(1)
        shot("layout-\(name)\(env["PA_SHOT_SUFFIX"] ?? "")")
    }

    private func show(_ name: String) {
        let t = app.tabBars.buttons[name].firstMatch
        if t.waitForExistence(timeout: 3) { t.tap() } else { wait(app.buttons[name].firstMatch).tap() }
    }

    private func reach(_ e: XCUIElement) {
        for _ in 0..<14 where !e.exists || !e.isHittable { app.swipeUp(velocity: .slow) }
        XCTAssertTrue(e.exists && e.isHittable, "not in reach: \(e)")
    }

    private func declineSystemPasswordSave() {
        let board = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        for b in [board.buttons["Not Now"].firstMatch, app.buttons["Not Now"].firstMatch] where b.waitForExistence(timeout: 4) {
            b.tap()
            return
        }
    }

    /// `owner` names `contact`, who accepts, is confirmed, and asks for access.
    private func emergencyRequest(_ srv: TestServer, owner: TestServer.Session, contact: TestServer.Session) async throws {
        let id = try await srv.call("POST", "/emergency-access", ["grantee_email": contact.email, "wait_days": 7], session: owner)["id"] as! String
        try await srv.call("POST", "/emergency-access/\(id)/accept", session: contact)
        let sync = try await srv.call("GET", "/sync", session: owner)
        let me = (sync["user"] as! [String: Any])["id"] as! String
        let v = (sync["vaults"] as! [[String: Any]]).first { $0["role"] as? String == "owner" }!
        let vid = v["id"] as! String, epoch = v["key_epoch"] as? Int ?? 0
        let key = try owner.account.openVaultKey(vaultId: vid, wrapped: v["wrapped_key"] as! String, kind: v["key_kind"] as! String, keyEpoch: UInt64(epoch), legacyAllowed: true)
        let made = try owner.account.newEmergencyKey(grantId: id)
        try await srv.call("POST", "/emergency-access/\(id)/confirm", [
            "sealed_key": try made.key.sealFor(contactPublicKey: contact.account.publicKey(), grantorId: me, grantId: id),
            "grantor_key": made.wrapped,
            "vault_keys": [["vault_id": vid, "wrapped_key": try made.key.wrapVaultKey(vaultKey: key, vaultId: vid), "key_epoch": epoch]],
        ], session: owner)
        try await srv.call("POST", "/emergency-access/\(id)/request", session: contact)
    }

    func testScreens() async throws {
        continueAfterFailure = false
        XCUIDevice.shared.appearance = env["PA_DARK"] == "1" ? .dark : .light
        XCUIDevice.shared.orientation = .portrait
        defer {
            XCUIDevice.shared.appearance = .light
            XCUIDevice.shared.orientation = .portrait
        }
        let id = UUID().uuidString.prefix(8).lowercased()
        let email = "alex-\(id)@example.com", bea = "bea-\(id)@example.com"
        let srv = TestServer(server)

        let secretKey = try await srv.registerWithSecretKey(email: email, password: password, name: "Alex Morgan")
        let me = try await srv.login(email: email, password: password, secretKey: secretKey)
        for (name, user, pw, star) in [("Copperleaf", "alex@example.com", "Copper-Lantern-Ridge-48!", true), ("Fernhill Bank", "alex.morgan", "Quartz-Harbor-Lumen-73!", true),
                                       ("Atlas Travel", "alexmorgan", "sunshine1", false), ("Harbor Health", "AM-40211", "Meadow-Silver-Anchor-19!", false)] {
            try await srv.createItem(me, [
                "name": name, "notes": "", "favorite": star, "fields": [], "created_at": 1_796_000_000, "updated_at": 1_796_000_000,
                "login": ["username": user, "password": pw, "totp": "JBSWY3DPEHPK3PXP", "urls": [["url": "https://\(name.lowercased().replacingOccurrences(of: " ", with: "-")).example"]]],
            ])
        }
        try await srv.register(email: bea, password: password, name: "Bea Contact")
        try await emergencyRequest(srv, owner: me, contact: try await srv.login(email: bea, password: password))

        app.launchArguments = ["-PAResetState"]
        app.launch()
        connect()
        wait(app.staticTexts["Sign in to PassAuth"], 20)
        type(app.textFields["Email"], email)
        type(app.secureTextFields["Master password"], password)
        dismissKeyboard()
        button("Sign in").tap()
        type(wait(app.textFields["Secret Key"], 30), secretKey)
        dismissKeyboard()
        wait(button("Sign in")).tap()
        wait(app.navigationBars["Vault"], 60)
        declineSystemPasswordSave()

        // From here in the text size asked for; the vault is locked after the start.
        app.terminate()
        app.launchArguments = env["PA_TEXT_SIZE"].map { ["-UIPreferredContentSizeCategoryName", $0] } ?? []
        app.launch()
        wait(app.staticTexts["Unlock PassAuth"], 20)
        look("01-unlock")
        unlock()
        declineSystemPasswordSave()

        let notice = app.descendants(matching: .any)["notice.emergency"].firstMatch
        wait(notice, 30)
        look("02-vault-emergency")
        let row = app.buttons["item:Copperleaf"].firstMatch
        for _ in 0..<8 where !row.exists || !row.isHittable { swipeList(up: true) }
        wait(row).tap()
        wait(app.navigationBars["View login"], 20)
        look("03-item")
        if isPad {
            XCUIDevice.shared.orientation = .landscapeLeft
            sleep(2)
            look("04-item-landscape")
            wait(button("Edit")).tap()
            wait(app.textFields["edit.name"])
            look("05-edit-landscape")
            button("Cancel").tap()
            XCUIDevice.shared.orientation = .portrait
            sleep(2)
        } else {
            wait(button("Edit")).tap()
            wait(app.textFields["edit.name"])
            look("05-edit")
            button("Cancel").tap()
            sleep(1)
            back()
        }

        // The request, one tap from the vault.
        for _ in 0..<8 where !notice.exists || !notice.isHittable { swipeList(up: false) }
        app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'notice.emergency' OR label CONTAINS 'request'")).firstMatch.tap()
        wait(app.navigationBars["Emergency access"], 20)
        look("06-emergency")
        // The answer is in reach where the notice leads, not below the page's explanations.
        if env["PA_TEXT_SIZE"] == nil { XCTAssertTrue(wait(button("Reject request")).isHittable) }
        wait(button("Done")).tap()
        XCTAssertTrue(app.navigationBars["Emergency access"].waitForNonExistence(timeout: 10))

        show("Generator")
        look("07-generator")
        // Neither button is wider than its panel, whatever the text size.
        let panel = app.windows.firstMatch.frame.insetBy(dx: 16, dy: 0)
        for b in [app.buttons["generator.copy"].firstMatch, button("Regenerate")] {
            reach(b)
            XCTAssertTrue(b.frame.minX >= panel.minX && b.frame.maxX <= panel.maxX, "\(b.label) sticks out: \(b.frame)")
        }
        show("Settings")
        look("08-settings")
        reach(app.buttons["settings.security"])
        app.buttons["settings.security"].tap()
        wait(app.navigationBars["Account security"])
        look("09-security")
        back()
        let account = app.buttons["settings.account"]
        for _ in 0..<8 where !account.exists || !account.isHittable { app.swipeDown(velocity: .slow) }
        account.tap()
        wait(app.navigationBars["Account"])
        look("10-account")
        reach(app.buttons["logout"])
        look("11-account-end")
        app.buttons["logout"].tap()
        wait(app.buttons["signOut.confirm"])
        look("12-sign-out")
        if isPad {
            XCUIDevice.shared.orientation = .landscapeLeft
            sleep(2)
            look("13-sign-out-landscape")
        }
        let forget = app.switches["signOut.forgetKey"]
        for _ in 0..<8 where !forget.exists || !forget.isHittable { app.swipeUp(velocity: .slow) }
        XCTAssertTrue(forget.isHittable, "the choice about the Secret Key is in reach")
        XCTAssertEqual(forget.value as? String, "0")
        look("14-sign-out-choice")
        XCTAssertTrue(app.buttons["signOut.confirm"].isHittable)
        app.buttons["signOut.confirm"].tap()
        wait(app.staticTexts["Sign in to PassAuth"], 30)
        look("15-signed-out")
    }
}
