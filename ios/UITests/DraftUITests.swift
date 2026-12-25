import XCTest

/// An unfinished edit over a lock, against a throwaway server (see PassAuthUITests): typed in the
/// editor, the app left with "Lock after" on Immediately, unlocked again, and saved. Then the
/// Emergency Kit page with the kept Secret Key.
@MainActor
final class DraftUITests: UITestBase {
    func testUnfinishedEditComesBackAfterTheLock() throws {
        continueAfterFailure = false
        app.launchArguments = ["-PAResetState"]
        app.launch()
        connect()
        wait(app.staticTexts["Sign in to PassAuth"], 20)
        register(email: "draft\(Int(Date().timeIntervalSince1970))@example.com", name: "Alex Morgan", secretKey: true)

        tab("Settings")
        wait(app.buttons["settings.security"]).tap()
        wait(app.buttons["vaultTimeout"]).tap()
        wait(button("Immediately")).tap()

        // The kept Secret Key, after the master password.
        wait(app.buttons["settings.emergencyKit"]).tap()
        type(app.secureTextFields["kit.password"], password)
        app.buttons["kit.show"].tap()
        wait(app.staticTexts["newSecretKey"], 30)
        wait(app.buttons["shareKit"])
        shot("draft-01-kit")

        tab("Vault")
        newItem("Login")
        type(app.textFields["edit.name"], "Orchard")
        type(app.textFields["edit.username"], "typed-before-the-lock")
        dismissKeyboard()
        XCUIDevice.shared.press(.home)
        sleep(2)
        app.activate()
        let field = wait(app.secureTextFields["Master password"], 30)
        shot("draft-02-locked")
        XCTAssertFalse(app.textFields["edit.name"].exists)
        type(field, password)
        button("Unlock").tap()
        notice(contains: "unsaved changes are back")
        XCTAssertEqual(wait(app.textFields["edit.name"], 30).value as? String, "Orchard")
        XCTAssertEqual(app.textFields["edit.username"].value as? String, "typed-before-the-lock")
        shot("draft-03-back")
        app.buttons["edit.save"].tap()
        wait(app.staticTexts["Orchard"], 30)
        shot("draft-04-saved")
    }
}
