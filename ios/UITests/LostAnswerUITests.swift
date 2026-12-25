import XCTest

/// Changes the server takes while its answers get lost: each is made once, and none is called
/// another device's change (against a throwaway server, see PassAuthUITests).
///
///   PA_SERVER         the server, to look at what it holds
///   PA_SERVER_PROXY   `site/offline-proxy.mjs` in front of it, for the app; skipped without it
@MainActor
final class LostAnswerUITests: UITestBase {
    override var server: String { env["PA_SERVER_PROXY"] ?? "" }

    /// The next change gets no answer (0), or the one a proxy gives when it has waited long enough.
    private func lose(_ status: Int) async throws {
        _ = try await URLSession.shared.data(from: URL(string: "\(server)/__lose/\(status)")!)
    }

    private func until(_ what: String, _ check: () async throws -> Bool) async throws {
        for _ in 0..<40 {
            if try await check() { return }
            try await Task.sleep(for: .seconds(1))
        }
        XCTFail("timed out: \(what)")
    }

    func testEveryChangeIsMadeOnce() async throws {
        try XCTSkipIf(server.isEmpty, "PA_SERVER_PROXY isn't set")
        continueAfterFailure = false
        // Another test may have left the proxy closed.
        _ = try await URLSession.shared.data(from: URL(string: "\(server)/__up")!)
        let srv = TestServer(super.server)
        let email = "lost\(Int(Date().timeIntervalSince1970))@example.com"
        app.launchArguments = ["-PAResetState"]
        app.launch()
        connect()
        wait(app.staticTexts["Sign in to PassAuth"], 20)
        register(email: email, name: "Alex Morgan", secretKey: false)
        let other = try await srv.login(email: email, password: password)
        func live() async throws -> [[String: Any]] { try await srv.items(other) }
        func secret(_ i: [String: Any]?) -> String? { (i?["login"] as? [String: Any])?["password"] as? String }

        // A new item: no answer. It waits here, and is there once after the next sync.
        newItem("Login")
        type(app.textFields["edit.name"], "Copperleaf")
        type(app.secureTextFields["edit.password"], "first-Pass-111")
        try await lose(0)
        app.buttons["edit.save"].tap()
        wait(app.navigationBars["View login"], 30)
        try await until("sent") { !self.app.staticTexts["Waiting to sync"].exists }
        var items = try await live()
        XCTAssertEqual(items.count, 1)

        // An edit, answered 524 although it was taken; the user types on and saves again.
        button("Edit").tap()
        replace(app.textFields["edit.name"], "Copperleaf 2")
        try await lose(524)
        app.buttons["edit.save"].tap()
        sleep(3)
        XCTAssertTrue(app.buttons["edit.save"].exists, "the editor stays open with the reason")
        items = try await live()
        XCTAssertEqual(items.first?["name"] as? String, "Copperleaf 2", "the server has it")
        shot("lost-01-editor")
        replace(app.textFields["edit.name"], "Copperleaf 3")
        app.buttons["edit.save"].tap()
        wait(app.staticTexts["Copperleaf 3"], 30)
        XCTAssertFalse(app.alerts.firstMatch.exists)
        items = try await live()
        XCTAssertEqual(items.compactMap { $0["name"] as? String }, ["Copperleaf 3"])
        XCTAssertEqual(secret(items.first), "first-Pass-111")

        // To the trash, without an answer.
        try await lose(0)
        wait(button("Move to trash")).tap()
        confirm("Move to trash")
        wait(app.navigationBars["Vault"], 30)
        try await until("in the trash once") {
            let trash = try await srv.items(other, trashed: true), left = try await live()
            return trash.count == 1 && left.isEmpty && !self.app.staticTexts["1 change waiting to sync."].exists
        }
        XCTAssertFalse(app.buttons["offline.decide"].exists)
        shot("lost-02-trash")

        // A new item, answered 524 although it was taken, and changed on another device while the form is still
        // open: Save asks, and "Keep my version" keeps the other password in the history.
        newItem("Login")
        type(app.textFields["edit.name"], "Driftwood")
        type(app.secureTextFields["edit.password"], "mine-Pass-222")
        try await lose(524)
        app.buttons["edit.save"].tap()
        sleep(3)
        XCTAssertTrue(app.buttons["edit.save"].exists, "the form stays open with the reason")
        try await srv.editItem(other, named: "Driftwood") { i in
            var login = i["login"] as? [String: Any] ?? [:]
            login["password"] = "theirs-Pass-333"
            i["login"] = login
        }
        replace(app.textFields["edit.name"], "Driftwood 2")
        app.buttons["edit.save"].tap()
        wait(app.staticTexts["This item was changed on another device"], 30)
        items = try await live()
        XCTAssertEqual(secret(items.first), "theirs-Pass-333", "nothing goes over it unasked")
        shot("lost-03-new-item-asks")
        app.buttons["Keep my version"].tap()
        wait(app.staticTexts["Driftwood 2"], 30)
        items = try await live()
        XCTAssertEqual(items.compactMap { $0["name"] as? String }, ["Driftwood 2"])
        XCTAssertEqual(secret(items.first), "mine-Pass-222")
        XCTAssertEqual((items.first?["password_history"] as? [[String: Any]])?.compactMap { $0["password"] as? String }, ["theirs-Pass-333"])
    }
}
