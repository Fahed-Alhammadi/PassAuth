import XCTest

/// The App Store screenshots, from this exact build with made-up data (fictional names and
/// `.example` addresses). Skipped unless PA_STORE=1. PA_SERVER is a throwaway server, PA_SHOTS the
/// folder for the pictures. Run once on a 6.3" or 6.9" iPhone and once on a 13" iPad, after:
///   xcrun simctl status_bar <sim> override --time 9:41 --batteryState discharging --batteryLevel 100 --wifiBars 3 --cellularBars 4 --cellularMode active --operatorName ''
@MainActor
final class StoreScreenshotUITests: UITestBase {
    private func show(_ name: String) {
        let item = app.tabBars.buttons[name].firstMatch
        if item.waitForExistence(timeout: 3) { item.tap() } else { wait(app.buttons[name].firstMatch).tap() }
    }

    private func dismissSavePassword() {
        let board = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        for b in [board.buttons["Not Now"].firstMatch, app.buttons["Not Now"].firstMatch] where b.waitForExistence(timeout: 3) {
            b.tap()
            return
        }
    }

    /// The simulator counts as an iPad with a keyboard and draws a ring around the row last tapped:
    /// Escape takes it away.
    private func hideFocusRing() {
        app.typeKey(.escape, modifierFlags: [])
    }

    func testStoreScreenshots() async throws {
        try XCTSkipUnless(env["PA_STORE"] == "1", "PA_STORE isn't set")
        continueAfterFailure = false
        let email = "alex.morgan@example.com"
        let srv = TestServer(server)
        // A second device's run uses the account and items the first one made.
        let fresh = (try? await srv.register(email: email, password: password, name: "Alex Morgan")) != nil
        let helper = try await srv.login(email: email, password: password)
        let base: [String: Any] = ["notes": "", "favorite": false, "fields": [], "created_at": 1_796_000_000, "updated_at": 1_796_000_000]
        func add(_ name: String, favorite: Bool = false, _ content: [String: Any]) async throws {
            guard fresh else { return }
            var i = base.merging(content) { _, new in new }
            i["name"] = name
            i["favorite"] = favorite
            try await srv.createItem(helper, i)
        }
        func login(_ user: String, _ password: String, _ host: String, totp: String? = nil) -> [String: Any] {
            var l: [String: Any] = ["username": user, "password": password, "urls": [["url": "https://\(host)"]]]
            if let totp { l["totp"] = totp }
            return ["login": l]
        }
        try await add("Copperleaf", favorite: true, login("alex@example.com", "Copper-Lantern-Ridge-48!", "shop.copperleaf.example", totp: "JBSWY3DPEHPK3PXP"))
        try await add("Fernhill Bank", favorite: true, login("alex.morgan", "Quartz-Harbor-Lumen-73!", "fernhill-bank.example"))
        try await add("Atlas Travel", login("alexmorgan", "sunshine1", "atlas-travel.example"))
        try await add("Bluebird Social", login("alexmorgan", "sunshine1", "bluebird.example"))
        try await add("Harbor Health", login("AM-40211", "Meadow-Silver-Anchor-19!", "harbor-health.example"))
        try await add("Northwind Mail", login("alex.morgan@northwind.example", "Violet-Orbit-Cascade-55!", "northwind.example"))
        try await add("Pinecrest Library", login("alex.m", "qwerty", "pinecrest-library.example"))
        try await add("Summit Cloud", login("alex@example.com", "Granite-Willow-Summit-61!", "summit-cloud.example"))
        try await add("Fernhill Visa", ["card": ["cardholder_name": "Alex Morgan", "brand": "Visa", "number": "4111111111111111", "exp_month": "08", "exp_year": "2030", "code": "123"]])
        try await add("Home Wi-Fi", ["notes": "Network: Morgan-Home"])

        app.launchArguments = ["-PAResetState"]
        app.launch()
        connect()
        wait(app.staticTexts["Sign in to PassAuth"], 20)
        type(app.textFields["Email"], email)
        type(app.secureTextFields["Master password"], password)
        dismissKeyboard()
        button("Sign in").tap()
        wait(app.navigationBars["Vault"], 60)
        dismissSavePassword()
        wait(app.staticTexts["Copperleaf"].firstMatch, 30)
        // The hint about AutoFill, shown once on a new device.
        let hint = app.buttons["Dismiss"].firstMatch
        if hint.waitForExistence(timeout: 5) { hint.tap() }
        // The iPad has the list and the item side by side: an item is open in every picture of the vault.
        let isPad = UIDevice.current.userInterfaceIdiom == .pad
        if isPad {
            app.staticTexts["Fernhill Bank"].firstMatch.tap()
            wait(app.navigationBars["View login"], 20)
            hideFocusRing()
        }
        sleep(1)
        shot("01-vault")

        app.staticTexts["Copperleaf"].firstMatch.tap()
        wait(app.navigationBars["View login"], 20)
        if isPad { hideFocusRing() }
        sleep(1)
        shot("02-login")
        button("Edit").tap()
        wait(app.textFields["edit.name"])
        // Hidden fields are left out of screenshots by iOS and would look empty.
        for eye in [app.buttons["Show password"].firstMatch, app.buttons["Show setup key"].firstMatch] where eye.waitForExistence(timeout: 3) { eye.tap() }
        sleep(1)
        shot("03-edit")
        button("Cancel").tap()
        wait(app.navigationBars["View login"], 20)
        if !isPad { back() }

        show("Generator")
        wait(app.buttons["Passphrase"].firstMatch).tap()
        sleep(1)
        shot("04-generator")

        show("Settings")
        wait(app.buttons["settings.health"])
        sleep(1)
        shot("05-settings")
        app.buttons["settings.health"].tap()
        wait(app.buttons["health.check"], 20)
        sleep(1)
        shot("06-password-health")
        defer { XCUIDevice.shared.appearance = .light }
        if !isPad {
            // Not for the store: the About page, in light and dark.
            back()
            let about = app.buttons["settings.about"]
            for _ in 0..<4 where !about.exists || !about.isHittable { app.swipeUp(velocity: .slow) }
            wait(about).tap()
            wait(app.navigationBars["About PassAuth"])
            sleep(1)
            shot("about-light")
            XCUIDevice.shared.appearance = .dark
            sleep(2)
            shot("about-dark")
        }
        XCUIDevice.shared.appearance = .dark
        show("Vault")
        wait(app.navigationBars["Vault"], 20)
        if isPad { hideFocusRing() }
        sleep(2)
        shot("07-vault-dark")
    }
}
