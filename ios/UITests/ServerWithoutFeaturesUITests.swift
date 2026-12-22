import XCTest

/// Nothing disappears because of the server (App Review 2.5.19): against a server that doesn't list
/// Send, attachments, emergency access, device sign-in, profile pictures and the breach check, their
/// controls are on screen, turned off, with the reason. Then the privacy cover over an open sheet.
///
///   PA_SERVER_OFF   address of such a server (for example a proxy that removes them from
///                   `/api/config`); the test is skipped without it
@MainActor
final class ServerWithoutFeaturesUITests: UITestBase {
    override var server: String { env["PA_SERVER_OFF"] ?? "" }

    private func reason(_ what: String) {
        wait(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", "This server doesn't offer \(what)")).firstMatch, 15)
    }

    func testControlsStayWithTheReason() throws {
        try XCTSkipIf(server.isEmpty, "PA_SERVER_OFF isn't set")
        continueAfterFailure = false
        app.launchArguments = ["-PAResetState"]
        app.launch()
        connect()
        wait(app.staticTexts["Sign in to PassAuth"], 20)
        XCTAssertFalse(wait(app.buttons["signInWithDevice"]).isEnabled)
        reason("sign-in with another device")
        shot("off-01-sign-in")

        register(email: "off\(Int(Date().timeIntervalSince1970))@example.com", name: "Alex Morgan", secretKey: false)
        newItem("Login")
        type(app.textFields["edit.name"], "Copperleaf")
        // Password health has something to show only then.
        type(app.secureTextFields["edit.password"], "sunshine1")
        app.buttons["edit.save"].tap()
        wait(app.navigationBars["View login"], 30)
        app.swipeUp()
        XCTAssertFalse(wait(app.buttons["attachments.add"]).isEnabled)
        reason("attachments")
        shot("off-02-attachments")

        tab("Settings")
        wait(app.buttons["settings.invitations"])
        wait(app.buttons["settings.sharedVaults"])
        shot("off-03-settings")
        app.buttons["settings.send"].tap()
        XCTAssertFalse(wait(app.buttons["send.new"]).isEnabled)
        reason("Send")
        shot("off-04-send")
        back()
        wait(app.buttons["settings.emergency"]).tap()
        reason("emergency access")
        XCTAssertFalse(wait(app.buttons["emergency.add"]).isEnabled)
        app.swipeUp()
        shot("off-05-emergency")
        back()
        wait(app.buttons["settings.health"]).tap()
        app.swipeUp()
        XCTAssertFalse(wait(app.buttons["health.check"]).isEnabled)
        shot("off-06-health")
        back()
        wait(app.buttons["settings.account"]).tap()
        reason("profile pictures")
        shot("off-07-account")
    }

    /// Switching apps with the item editor open: the switcher's picture has the cover, not the
    /// sheet; an error from inside the sheet is seen above it.
    func testCoverAndNoticesAreAboveSheets() throws {
        try XCTSkipIf(server.isEmpty, "PA_SERVER_OFF isn't set")
        continueAfterFailure = false
        app.launchArguments = ["-PAResetState"]
        app.launch()
        connect()
        wait(app.staticTexts["Sign in to PassAuth"], 20)
        register(email: "cover\(Int(Date().timeIntervalSince1970))@example.com", name: "Alex Morgan", secretKey: false)
        newItem("Login")
        type(app.textFields["edit.username"], "visible-in-sheet")
        dismissKeyboard()
        wait(app.buttons["totp.scan"]).tap()
        // The simulator has no camera.
        notice(contains: "No camera found")
        shot("cover-01-notice-over-sheet")
        // Up from the bottom edge and held: the app switcher.
        let bottom = app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.999))
        bottom.press(forDuration: 0.05, thenDragTo: app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.55)), withVelocity: .slow, thenHoldForDuration: 1.2)
        sleep(2)
        shot("cover-02-switcher")
        XCUIDevice.shared.press(.home)
        sleep(1)
        app.activate()
        wait(app.textFields["edit.username"])
        shot("cover-03-back")
        XCTAssertEqual(app.textFields["edit.username"].value as? String, "visible-in-sheet")
    }
}
