import XCTest

/// The account's email address changed on another device, and the Secret Key at sign-out, against a
/// real server (see `UITestBase`; one without email, so the change needs no code).
@MainActor
final class EmailChangeUITests: UITestBase {
    private func openAccountPage() {
        let account = app.buttons["settings.account"]
        for _ in 0..<4 {
            tab("Settings")
            if account.waitForExistence(timeout: 4) { break }
            // iOS offers to save the password just typed, over the app and outside its element tree: "Not Now".
            app.coordinate(withNormalizedOffset: CGVector(dx: 0.315, dy: 0.63)).tap()
        }
        wait(account).tap()
        wait(app.navigationBars["Account"])
    }

    /// The sign-out question from the end of the Account page.
    private func askToSignOut() {
        for _ in 0..<6 where !app.buttons["logout"].exists || !app.buttons["logout"].isHittable { app.swipeUp(velocity: .slow) }
        wait(app.buttons["logout"]).tap()
        wait(app.buttons["signOut.confirm"])
    }

    private func signIn(_ email: String) {
        wait(app.staticTexts["Sign in to PassAuth"], 30)
        let field = app.textFields["Email"]
        if field.value as? String != email {
            // At the end of the text, or only what is before the caret would go.
            field.coordinate(withNormalizedOffset: CGVector(dx: 0.97, dy: 0.5)).tap()
            field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: (field.value as? String ?? "").count) + email)
        }
        type(app.secureTextFields["Master password"], password)
        dismissKeyboard()
        wait(button("Sign in")).tap()
    }

    func testANewAddressAndTheSecretKeyAtSignOut() async throws {
        let id = UUID().uuidString.prefix(8).lowercased()
        let old = "old-\(id)@example.com", new = "new-\(id)@example.com"
        app.launchArguments = ["-PAResetState"]
        app.launch()
        connect()
        wait(button("Create account")).tap()
        type(app.textFields["Email"], old)
        type(app.textFields["Your name"], "Alex Morgan")
        type(app.secureTextFields["Confirm master password"], password)
        type(app.secureTextFields["Master password"], password)
        toggleOn("secretKeyToggle")
        dismissKeyboard()
        wait(button("Create account")).tap()
        let secretKey = wait(app.staticTexts["secretKey"], 60).label.replacingOccurrences(of: " ", with: "")
        toggleOn("savedToggle")
        wait(button("Open my vault"), 60).tap()
        wait(app.navigationBars["Vault"], 60)

        // Changed on another device while the app is on screen: live sync brings it.
        let other = TestServer(server)
        let session = try await other.login(email: old, password: password, secretKey: secretKey)
        try await other.changeEmail(session, to: new, secretKey: secretKey)
        openAccountPage()
        wait(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", new)).firstMatch, 30)
        wait(app.buttons["account.changeEmail"])
        shot("email-1-account")

        // Locked, the Secret Key is still known.
        for _ in 0..<6 where !app.buttons["account.lock"].exists || !app.buttons["account.lock"].isHittable { app.swipeUp(velocity: .slow) }
        app.buttons["account.lock"].tap()
        wait(app.staticTexts["Unlock PassAuth"], 20)
        XCTAssertFalse(app.textFields["Secret Key"].exists)
        type(app.secureTextFields["Master password"], password)
        button("Unlock").tap()
        wait(app.navigationBars["Vault"], 60)

        // Sign out keeps it (off by default).
        openAccountPage()
        askToSignOut()
        XCTAssertEqual(app.switches["signOut.forgetKey"].value as? String, "0")
        shot("email-2-sign-out")
        app.buttons["signOut.confirm"].tap()
        signIn(new)
        wait(app.navigationBars["Vault"], 60)
        XCTAssertFalse(app.textFields["Secret Key"].exists)

        // With the choice, signing in here again needs it, also with the former address.
        openAccountPage()
        askToSignOut()
        toggleOn("signOut.forgetKey")
        app.buttons["signOut.confirm"].tap()
        signIn(old)
        let field = wait(app.textFields["Secret Key"], 30)
        shot("email-3-secret-key")
        type(field, secretKey)
        dismissKeyboard()
        wait(button("Sign in")).tap()
        wait(app.navigationBars["Vault"], 60)
        openAccountPage()
        wait(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", new)).firstMatch, 30)
    }
}
