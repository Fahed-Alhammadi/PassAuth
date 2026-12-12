import XCTest

/// Settings → Trash against a throwaway server: two items moved to the trash are listed there; one is restored with
/// a swipe, the other deleted forever from its item page. Run with the server on PA_SERVER (see PassAuthUITests).
@MainActor
final class TrashUITests: UITestBase {
    func testTrashPage() throws {
        continueAfterFailure = false
        app.launchArguments = ["-PAResetState"]
        app.launch()
        let stamp = Int(Date().timeIntervalSince1970)
        connect()
        wait(app.staticTexts["Sign in to PassAuth"], 20)
        register(email: "trash\(stamp)@example.com", name: "Alex Morgan", secretKey: false)

        for name in ["Copperleaf", "Northwind"] {
            newItem("Login")
            type(app.textFields["edit.name"], name)
            type(app.textFields["edit.username"], "alex@example.com")
            app.buttons["edit.save"].tap()
            wait(app.navigationBars["View login"], 30)
            button("Move to trash").tap()
            confirm("Move to trash")
            wait(app.navigationBars["Vault"], 30)
        }

        tab("Settings")
        let row = wait(app.buttons["settings.trash"])
        XCTAssertTrue(row.label.contains("2 items"), row.label)
        shot("trash-01-settings")
        row.tap()
        wait(app.navigationBars["Trash"])
        wait(app.staticTexts["Copperleaf"])
        wait(app.staticTexts["Northwind"])
        shot("trash-02-list")

        // Restore with a swipe.
        app.staticTexts["Copperleaf"].firstMatch.swipeLeft()
        wait(button("Restore")).tap()
        notice(contains: "Item restored")
        XCTAssertTrue(app.staticTexts["Copperleaf"].waitForNonExistence(timeout: 10))

        // Delete forever from the item page.
        app.staticTexts["Northwind"].firstMatch.tap()
        wait(button("Delete forever")).tap()
        shot("trash-03-confirm")
        confirm("Delete forever")
        notice(contains: "Item deleted")
        if app.navigationBars["View login"].exists { back() }
        wait(app.staticTexts["The trash is empty"], 10)
        shot("trash-04-empty")

        // The restored item is back in the vault.
        tab("Vault")
        wait(app.staticTexts["Copperleaf"])
        XCTAssertFalse(app.staticTexts["Northwind"].exists)
    }
}
