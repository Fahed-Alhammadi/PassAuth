import PassAuthCore
import XCTest

/// Two questions name a person by a key fingerprint: confirming an emergency contact and accepting an invitation. With
/// large text the fingerprint can lie below the first screen, and the button must not be there before it.
/// PA_TEXT_SIZE: a content size category (the largest one when unset).
@MainActor
final class ReadFirstUITests: UITestBase {
    private var size: String { env["PA_TEXT_SIZE"] ?? "UICTContentSizeCategoryAccessibilityXXXL" }

    private func declineSystemPasswordSave() {
        let board = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        for b in [board.buttons["Not Now"].firstMatch, app.buttons["Not Now"].firstMatch] where b.waitForExistence(timeout: 3) {
            b.tap()
            return
        }
    }

    private func reach(_ e: XCUIElement) {
        for _ in 0..<16 where !e.exists || !e.isHittable { app.swipeUp(velocity: .slow) }
        XCTAssertTrue(e.exists && e.isHittable, "not in reach: \(e)")
    }

    /// Signs in with ordinary text, then starts again with `size` and opens a page of Settings.
    private func open(_ page: String, as email: String) {
        app.launchArguments = ["-PAResetState"]
        app.launch()
        connect()
        wait(app.staticTexts["Sign in to PassAuth"], 20)
        type(app.textFields["Email"], email)
        type(app.secureTextFields["Master password"], password)
        dismissKeyboard()
        button("Sign in").tap()
        wait(app.navigationBars["Vault"], 60)
        declineSystemPasswordSave()
        app.terminate()
        app.launchArguments = ["-UIPreferredContentSizeCategoryName", size]
        app.launch()
        wait(app.staticTexts["Unlock PassAuth"], 20)
        unlock()
        declineSystemPasswordSave()
        let tab = app.tabBars.buttons["Settings"].firstMatch
        if tab.waitForExistence(timeout: 3) { tab.tap() } else { wait(app.buttons["Settings"].firstMatch).tap() }
        reach(app.buttons["settings.\(page)"])
        app.buttons["settings.\(page)"].tap()
    }

    /// Scrolls the open question to its button. The end of the fingerprint must have been in sight by then: on a small
    /// phone the row alone is taller than the screen.
    private func readsFirst(_ confirm: String, _ picture: String) {
        let sheet = app.navigationBars.buttons["Cancel"].firstMatch
        wait(sheet, 10)
        sleep(1)
        let button = app.buttons[confirm].firstMatch
        let prints = app.descendants(matching: .any).matching(identifier: "invitation.fingerprint")
        let window = app.windows.firstMatch.frame
        var seen = false
        for step in 0..<20 {
            // The page behind the sheet may show one too: only what can be touched is in the sheet.
            for i in 0..<prints.count {
                let row = prints.element(boundBy: i)
                if row.exists, row.isHittable, row.frame.maxY > sheet.frame.maxY, row.frame.maxY <= window.maxY { seen = true }
            }
            if step == 0 { shot("\(picture)-1-first") }
            if button.exists, button.isHittable {
                shot("\(picture)-2-button")
                XCTAssertTrue(seen, "the button can be tapped before the fingerprint was in sight")
                return
            }
            app.swipeUp(velocity: .slow)
        }
        XCTFail("the button is not in reach")
    }

    func testConfirmingAContact() async throws {
        continueAfterFailure = false
        let id = UUID().uuidString.prefix(8).lowercased()
        let ada = "ada-\(id)@example.com", bea = "bea-\(id)@example.com"
        let srv = TestServer(server)
        for (email, name) in [(ada, "Ada Lovelace"), (bea, "Bea Contact")] { try await srv.register(email: email, password: password, name: name) }
        let adaS = try await srv.login(email: ada, password: password), beaS = try await srv.login(email: bea, password: password)
        let grant = try await srv.call("POST", "/emergency-access", ["grantee_email": bea, "wait_days": 1], session: adaS)["id"] as! String
        try await srv.call("POST", "/emergency-access/\(grant)/accept", session: beaS)

        open("emergency", as: ada)
        let ask = app.buttons["Check and confirm…"].firstMatch
        reach(ask)
        ask.tap()
        readsFirst("emergency.confirm", "read-contact")
        app.buttons["emergency.confirm"].firstMatch.tap()
        XCTAssertTrue(app.buttons["emergency.confirm"].waitForNonExistence(timeout: 30), "confirmed")
        let list = try await srv.call("GET", "/emergency-access", session: beaS)
        XCTAssertEqual((list["as_grantee"] as? [[String: Any]])?.first?["status"] as? String, "confirmed")
    }

    func testAcceptingAnInvitation() async throws {
        continueAfterFailure = false
        let id = UUID().uuidString.prefix(8).lowercased()
        let ada = "ada-\(id)@example.com", bea = "bea-\(id)@example.com"
        let srv = TestServer(server)
        for (email, name) in [(ada, "Ada Lovelace"), (bea, "Bea Owner")] { try await srv.register(email: email, password: password, name: name) }
        let adaS = try await srv.login(email: ada, password: password), beaS = try await srv.login(email: bea, password: password)
        _ = try await srv.makeIdentity(adaS)
        let signing = try await srv.makeIdentity(beaS)
        let vault = try await srv.newVault(beaS, name: "Family")
        try await srv.shareSigned(beaS, signing: signing, vault: vault.id, key: vault.key, epoch: 0, to: ada, role: "read", current: [(try signing.publicIdentityJson(), "owner")])

        open("invitations", as: ada)
        let accept = app.buttons["invitation.accept.\(vault.id)"].firstMatch
        reach(accept)
        accept.tap()
        readsFirst("invitation.confirm", "read-invitation")
        app.buttons["invitation.confirm"].firstMatch.tap()
        XCTAssertTrue(app.buttons["invitation.confirm"].waitForNonExistence(timeout: 30), "accepted")
    }
}
