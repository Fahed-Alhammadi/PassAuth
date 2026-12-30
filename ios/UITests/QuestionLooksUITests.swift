import PassAuthCore
import XCTest

/// Questions and notices that only come up when something went wrong, to look at: a file whose
/// listing waited here, a trash with a password that was never sent, and vaults an emergency contact
/// doesn't get. Against a throwaway server; run once per look (`PA_DARK`, `PA_TEXT_SIZE` and
/// `PA_SHOT_SUFFIX` as for `LayoutUITests`).
///
///   PA_SERVER         the server, for the other device
///   PA_SERVER_PROXY   `site/offline-proxy.mjs` in front of it, for the app; skipped without it
@MainActor
final class QuestionLooksUITests: UITestBase {
    override var server: String { env["PA_SERVER_PROXY"] ?? "" }

    override func setUp() async throws {
        try XCTSkipIf(server.isEmpty, "PA_SERVER_PROXY isn't set")
        continueAfterFailure = false
        XCUIDevice.shared.appearance = env["PA_DARK"] == "1" ? .dark : .light
        try await proxy("__up")
    }

    /// Not async: after a failed step XCTest runs this inside the test, which holds the main actor, and an
    /// async one would wait for it for ever.
    nonisolated override func tearDown() {
        MainActor.assumeIsolated { XCUIDevice.shared.appearance = .light }
    }

    private func proxy(_ path: String) async throws {
        _ = try await URLSession.shared.data(from: URL(string: "\(server)/\(path)")!)
    }

    private func look(_ name: String) {
        sleep(1)
        shot("question-\(name)\(env["PA_SHOT_SUFFIX"] ?? "")")
    }

    private func reach(_ e: XCUIElement, max: Int = 14) {
        for _ in 0..<max where !e.exists || !e.isHittable { app.swipeUp(velocity: .slow) }
        XCTAssertTrue(e.exists && e.isHittable, "not in reach: \(e)")
    }

    /// An answer of the question, clear of the buttons at the bottom (behind them it counts as hittable).
    private func pick(_ choice: String) {
        let e = app.buttons["offline.choice.\(choice)"], apply = wait(app.buttons["offline.apply"])
        for _ in 0..<14 where !e.exists || e.frame.maxY > apply.frame.minY { app.swipeUp(velocity: .slow) }
        e.tap()
        XCTAssertTrue(apply.isEnabled, "picked")
    }

    private func declineSystemPasswordSave() {
        let board = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        for b in [board.buttons["Not Now"].firstMatch, app.buttons["Not Now"].firstMatch] where b.waitForExistence(timeout: 4) {
            b.tap()
            return
        }
    }

    /// Signed in at the ordinary text size, then started again in the one asked for.
    private func open(_ email: String) {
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
        restart()
    }

    private func restart(_ sized: Bool = true) {
        app.terminate()
        app.launchArguments = !sized ? [] : env["PA_TEXT_SIZE"].map { ["-UIPreferredContentSizeCategoryName", $0] } ?? []
        app.launch()
        unlock()
        declineSystemPasswordSave()
    }

    private func openItem(_ name: String) {
        let row = app.buttons["item:\(name)"].firstMatch
        _ = row.waitForExistence(timeout: 20)
        for _ in 0..<14 where !row.exists || !row.isHittable { swipeList(up: true) }
        row.tap()
        wait(app.navigationBars["View login"], 20)
    }

    private func foreground() {
        XCUIDevice.shared.press(.home)
        sleep(2)
        app.activate()
    }

    private func login(_ name: String) -> [String: Any] {
        ["name": name, "notes": "", "favorite": false, "fields": [], "created_at": 1_780_000_000, "updated_at": 1_780_000_000,
         "login": ["username": "alex", "password": "first-Pass-111", "urls": [["url": "https://copperleaf.example"]]]]
    }

    /// The file was uploaded, but listing it with the item never arrived; another device changed the item since.
    func testAFileWhoseListingWaited() async throws {
        let srv = TestServer(super.server)
        let email = "file\(Int(Date().timeIntervalSince1970))@example.com"
        try await srv.register(email: email, password: password, name: "Alex Morgan")
        let other = try await srv.login(email: email, password: password)
        try await srv.createItem(other, login("Copperleaf"))
        open(email)
        // At the largest text the system's photo picker covers its pictures with a message.
        restart(false)
        openItem("Copperleaf")
        let add = app.buttons["attachments.addPhoto"]
        reach(add)
        try await proxy("__cut")
        add.tap()
        // The picker runs out of process: tap the first cell once it loaded (as Phase3UITests).
        let waits = app.buttons["offline.discard"].firstMatch
        for attempt in 0..<3 where !waits.exists {
            sleep(attempt == 0 ? 8 : 5)
            if !add.isHittable { app.coordinate(withNormalizedOffset: CGVector(dx: 0.165, dy: 0.445)).tap() }
            sleep(6)
            for _ in 0..<6 where !waits.exists { app.swipeDown(velocity: .slow) }
        }
        restart()
        openItem("Copperleaf")
        look("01-file-waits")
        try await srv.editItem(other, named: "Copperleaf") { $0["notes"] = "changed there" }
        try await proxy("__up")
        foreground()
        let decide = app.buttons["offline.decide"]
        _ = decide.waitForExistence(timeout: 40)
        reach(decide)
        decide.tap()
        wait(app.staticTexts["Changed on another device"], 10)
        look("02-file-sheet")
        reach(app.staticTexts["Attached files"].firstMatch)
        look("03-file-row")
        pick("keepMine")
        look("04-file-choices")
        wait(app.buttons["offline.apply"]).tap()
        XCTAssertTrue(app.buttons["offline.apply"].waitForNonExistence(timeout: 30))
        let item = try await srv.items(other).first
        XCTAssertEqual((item?["attachments"] as? [Any])?.count, 1, "the file stays with the item")
        XCTAssertEqual(item?["notes"] as? String, "")
    }

    /// A password saved offline, then the trash; another device changed the item meanwhile.
    func testATrashWithAPasswordThatWasNeverSent() async throws {
        let srv = TestServer(super.server)
        let email = "trash\(Int(Date().timeIntervalSince1970))@example.com"
        try await srv.register(email: email, password: password, name: "Alex Morgan")
        let other = try await srv.login(email: email, password: password)
        try await srv.createItem(other, login("Copperleaf"))
        open(email)
        openItem("Copperleaf")
        try await proxy("__down")
        wait(button("Edit")).tap()
        let field = app.secureTextFields["edit.password"]
        reach(field)
        replace(field, "offline-Pass-222")
        app.buttons["edit.save"].tap()
        XCTAssertTrue(app.buttons["edit.save"].waitForNonExistence(timeout: 20))
        let trash = button("Move to trash")
        reach(trash)
        trash.tap()
        confirm("Move to trash")
        wait(app.navigationBars["Vault"], 20)
        look("05-trash-waits")
        try await srv.editItem(other, named: "Copperleaf") { $0["notes"] = "changed there" }
        try await proxy("__up")
        foreground()
        // The item left the list, so the notice is the way to the question.
        let review = app.buttons.matching(NSPredicate(format: "label CONTAINS 'Tap to decide'")).firstMatch
        _ = review.waitForExistence(timeout: 40)
        // At the largest text the list is still scrolled down, and the notice stands at its top.
        for _ in 0..<6 where !review.exists || !review.isHittable { app.swipeDown(velocity: .slow) }
        XCTAssertTrue(review.exists && review.isHittable, "the notice is in reach")
        look("06-trash-asks")
        review.tap()
        wait(app.staticTexts["Changed on another device"], 10)
        look("07-trash-sheet")
        pick("trashAnyway")
        look("08-trash-choices")
        wait(app.buttons["offline.apply"]).tap()
        XCTAssertTrue(app.buttons["offline.apply"].waitForNonExistence(timeout: 30))
        let item = try await srv.items(other, trashed: true).first
        XCTAssertEqual(item?["notes"] as? String, "changed there")
        XCTAssertEqual((item?["password_history"] as? [[String: Any]])?.compactMap { $0["password"] as? String }, ["offline-Pass-222", "first-Pass-111"])
    }

    /// The two columns of an iPad: the question opened from the list while its item is shown beside it, upright and
    /// sideways. It stays open when the iPad turns. Skipped on an iPhone. For dark pictures first run `simctl ui <id> appearance dark`.
    func testAQuestionBesideItsItem() async throws {
        try XCTSkipIf(UIDevice.current.userInterfaceIdiom != .pad, "for an iPad")
        let device = XCUIDevice.shared
        device.orientation = .portrait
        defer { device.orientation = .portrait }
        let srv = TestServer(super.server)
        let email = "pad\(Int(Date().timeIntervalSince1970))@example.com"
        try await srv.register(email: email, password: password, name: "Alex Morgan")
        let other = try await srv.login(email: email, password: password)
        for name in ["Atlas Travel", "Copperleaf", "Harbor Health"] { try await srv.createItem(other, login(name)) }
        open(email)
        openItem("Copperleaf")
        try await proxy("__down")
        wait(button("Edit")).tap()
        let field = app.secureTextFields["edit.password"]
        reach(field)
        replace(field, "offline-Pass-222")
        app.buttons["edit.save"].tap()
        XCTAssertTrue(app.buttons["edit.save"].waitForNonExistence(timeout: 20))
        try await srv.editItem(other, named: "Copperleaf") { $0["notes"] = "changed there" }
        try await proxy("__up")
        foreground()
        let review = app.buttons.matching(NSPredicate(format: "label CONTAINS 'Tap to decide'")).firstMatch
        // The notice stands at the top of the list, which large text leaves scrolled down.
        func toReview() {
            // A row that has scrolled up out of sight still counts as hittable: look where it is, too.
            func inSight() -> Bool { review.exists && review.isHittable && review.frame.minY > 150 }
            for _ in 0..<10 where !inSight() { swipeList(up: false) }
            XCTAssertTrue(inSight(), "the notice is in reach")
        }
        _ = review.waitForExistence(timeout: 40)
        toReview()
        look("20-pad-upright")
        review.tap()
        let title = app.staticTexts["Changed on another device"].firstMatch
        wait(app.buttons["offline.apply"], 10)
        look("21-pad-sheet-upright")
        device.orientation = .landscapeLeft
        sleep(3)
        XCTAssertTrue(app.buttons["offline.apply"].exists && title.exists, "open after the turn")
        look("22-pad-sheet-sideways")
        button("Decide later").tap()
        XCTAssertTrue(app.buttons["offline.apply"].waitForNonExistence(timeout: 10))
        look("23-pad-sideways")
        // From the list again, after the item's page asked too.
        reach(app.buttons["offline.decide"])
        app.buttons["offline.decide"].tap()
        wait(app.buttons["offline.apply"], 10)
        button("Decide later").tap()
        XCTAssertTrue(app.buttons["offline.apply"].waitForNonExistence(timeout: 10))
        toReview()
        review.tap()
        wait(app.buttons["offline.apply"], 10)
        // A sync that draws the list anew doesn't close it.
        try await srv.editItem(other, named: "Atlas Travel") { $0["name"] = "Atlas Trips" }
        foreground()
        sleep(5)
        XCTAssertTrue(app.buttons["offline.apply"].exists, "open after a sync")
        pick("keepBoth")
        look("24-pad-picked-sideways")
        app.buttons["offline.apply"].tap()
        XCTAssertTrue(app.buttons["offline.apply"].waitForNonExistence(timeout: 30))
        let copy = app.buttons["item:Copperleaf (offline copy)"].firstMatch
        _ = copy.waitForExistence(timeout: 20)
        for _ in 0..<14 where !copy.exists { swipeList(up: true) }
        XCTAssertTrue(copy.exists, "the copy is in the list")
        look("25-pad-both-sideways")
        device.orientation = .portrait
        sleep(2)
        look("26-pad-both-upright")
        let items = try await srv.items(other)
        XCTAssertEqual(items.count, 4)

        // Signed out, so the iPad can be deleted.
        let settings = app.tabBars.buttons["Settings"].firstMatch
        if settings.waitForExistence(timeout: 3) { settings.tap() } else { wait(app.buttons["Settings"].firstMatch).tap() }
        reach(app.buttons["settings.account"])
        app.buttons["settings.account"].tap()
        reach(app.buttons["logout"])
        app.buttons["logout"].tap()
        reach(app.buttons["signOut.confirm"])
        app.buttons["signOut.confirm"].tap()
        wait(app.staticTexts["Sign in to PassAuth"], 30)
    }

    /// A contact is confirmed; later someone leaves another vault and it gets no new key.
    func testAVaultTheContactDoesntGet() async throws {
        let srv = TestServer(super.server)
        let stamp = Int(Date().timeIntervalSince1970)
        let ada = "ada-q\(stamp)@example.com", bea = "bea-q\(stamp)@example.com", cy = "cy-q\(stamp)@example.com"
        for (email, name) in [(ada, "Ada Lovelace"), (bea, "Bea Contact"), (cy, "Cy Former")] {
            try await srv.register(email: email, password: password, name: name)
        }
        let adaS = try await srv.login(email: ada, password: password)
        let beaS = try await srv.login(email: bea, password: password)
        let cyS = try await srv.login(email: cy, password: password)
        let adaId = try await srv.makeIdentity(adaS)
        _ = try await srv.makeIdentity(cyS)
        let grant = try await srv.call("POST", "/emergency-access", ["grantee_email": bea, "wait_days": 7], session: adaS)["id"] as! String
        try await srv.call("POST", "/emergency-access/\(grant)/accept", session: beaS)

        open(ada)
        openEmergency()
        let check = button("Check and confirm…")
        _ = check.waitForExistence(timeout: 20)
        reach(check)
        check.tap()
        reach(app.buttons["emergency.confirm"])
        app.buttons["emergency.confirm"].tap()
        notice(contains: "is your emergency contact now")

        let team = try await srv.newVault(adaS, name: "Family")
        try await srv.createItem(adaS, vault: team.id, key: team.key, name: "Router")
        try await srv.shareSigned(adaS, signing: adaId, vault: team.id, key: team.key, epoch: 0, to: cy, role: "write",
                                  current: [(try adaId.publicIdentityJson(), "owner")])
        try await srv.call("POST", "/vaults/\(team.id)/invitation/accept", session: cyS)
        let user = try await srv.call("GET", "/sync", session: cyS)["user"] as! [String: Any]
        try await srv.call("DELETE", "/vaults/\(team.id)/members/\(user["id"] as! String)", session: cyS)
        app.terminate()
        app.launch()
        unlock()
        declineSystemPasswordSave()
        openEmergency()
        let left = app.descendants(matching: .any)["emergency.leftOut"].firstMatch
        // At the largest text it is below the page's explanations.
        if !left.waitForExistence(timeout: 20) { reach(left) }
        look("09-left-out")
        let rotate = app.buttons["emergency.rotate"]
        reach(rotate)
        look("10-replace-keys")
        rotate.tap()
        wait(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", "no longer a member")).firstMatch, 30)
        look("11-replace-question")
        confirm("Replace the key")
        XCTAssertTrue(rotate.waitForNonExistence(timeout: 40))
        XCTAssertTrue(left.waitForNonExistence(timeout: 30), "the contact gets the vault now")
        let listed = try await srv.call("GET", "/emergency-access", session: adaS)["as_grantor"] as? [[String: Any]]
        XCTAssertEqual((listed?.first?["missing_vaults"] as? [String])?.count, 0, "every vault's key was given")
        look("12-settled")
    }

    private func openEmergency() {
        let t = app.tabBars.buttons["Settings"].firstMatch
        if t.waitForExistence(timeout: 3) { t.tap() } else { wait(app.buttons["Settings"].firstMatch).tap() }
        reach(app.buttons["settings.emergency"])
        app.buttons["settings.emergency"].tap()
        wait(app.navigationBars["Emergency access"])
    }
}
