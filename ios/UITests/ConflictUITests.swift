import XCTest

/// A change made offline that another device made too, decided on the item's page (against a
/// throwaway server, see PassAuthUITests).
///
///   PA_SERVER         the server, for the other device
///   PA_SERVER_PROXY   `site/offline-proxy.mjs` in front of it, for the app; skipped without it
@MainActor
final class ConflictUITests: UITestBase {
    override var server: String { env["PA_SERVER_PROXY"] ?? "" }

    private func proxy(_ path: String) async throws {
        _ = try await URLSession.shared.data(from: URL(string: "\(server)/\(path)")!)
    }

    func testDecideOnTheItemsPage() async throws {
        try XCTSkipIf(server.isEmpty, "PA_SERVER_PROXY isn't set")
        continueAfterFailure = false
        try await proxy("__up")
        let srv = TestServer(super.server)
        let email = "conflict\(Int(Date().timeIntervalSince1970))@example.com"
        try await srv.register(email: email, password: password, name: "Alex Morgan")
        let other = try await srv.login(email: email, password: password)
        try await srv.createItem(other, [
            "name": "Copperleaf", "notes": "", "favorite": false, "fields": [], "created_at": 1_780_000_000, "updated_at": 1_780_000_000,
            "login": ["username": "alex", "password": "first-Pass-111", "urls": [["url": "https://copperleaf.example"]]],
        ])

        app.launchArguments = ["-PAResetState"]
        app.launch()
        connect()
        wait(app.staticTexts["Sign in to PassAuth"], 20)
        type(app.textFields["Email"], email)
        type(app.secureTextFields["Master password"], password)
        dismissKeyboard()
        button("Sign in").tap()
        let item = wait(app.buttons["item:Copperleaf"].firstMatch, 60)
        // iOS's own "Save Password?" covers the app.
        let board = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        for _ in 0..<10 {
            if let b = [app, board].map({ $0.buttons["Not Now"].firstMatch }).first(where: { $0.exists && $0.isHittable }) {
                b.tap()
                break
            }
            sleep(1)
        }

        try await proxy("__down")
        // A first tap can still be taken by the system's sheet.
        for _ in 0..<4 where !button("Edit").exists {
            if let b = [app, board].map({ $0.buttons["Not Now"].firstMatch }).first(where: { $0.exists }) { b.tap() }
            item.tap()
            _ = button("Edit").waitForExistence(timeout: 3)
        }
        wait(button("Edit")).tap()
        replace(app.textFields["edit.username"], "changed-here")
        app.buttons["edit.save"].tap()
        notice(contains: "Saved on this device")
        back()
        wait(app.staticTexts["1 change waiting to sync."], 10)
        shot("conflict-00-waiting")
        item.tap()
        try await srv.editItem(other, named: "Copperleaf") { $0["notes"] = "changed there" }
        try await proxy("__up")
        XCUIDevice.shared.press(.home)
        sleep(2)
        app.activate()

        // The sheet opens from the item's own page, not only from the list's notice.
        wait(app.buttons["offline.decide"], 40).tap()
        wait(app.staticTexts["Changed on another device"], 10)
        // Only what differs is listed, so the first answer is in sight without scrolling.
        XCTAssertTrue(wait(app.buttons["offline.choice.keepMine"]).isHittable)
        shot("conflict-01-sheet")
        let both = app.buttons["offline.choice.keepBoth"]
        for _ in 0..<5 where !both.exists || !both.isHittable { app.swipeUp(velocity: .slow) }
        wait(both).tap()
        wait(app.buttons["offline.apply"]).tap()
        XCTAssertTrue(app.buttons["offline.apply"].waitForNonExistence(timeout: 30))
        back()
        wait(app.buttons["item:Copperleaf (offline copy)"].firstMatch, 20)
        XCTAssertTrue(app.buttons["item:Copperleaf"].firstMatch.exists)
        shot("conflict-02-both")
    }
}
