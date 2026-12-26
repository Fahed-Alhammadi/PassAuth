import Foundation
import PassAuthCore
@testable import PassAuthKit
import XCTest

/// Which vault keys an emergency contact gets (docs/ARCHITECTURE.md "Signed sharing", step 7), end
/// to end through the repository with the real core, against a server that keeps its state and can
/// be made to lie. The web vault's cases (`vault-signed.test.ts`, "emergency access after sharing").
@MainActor
final class EmergencyVaultTests: XCTestCase {
    private var dirs: [URL] = []
    private var users: [String] = []
    nonisolated private static let password = "correct horse battery staple"

    override func setUp() async throws { ScriptedServer.reset() }

    override func tearDown() async throws {
        for d in dirs {
            SecureStore.wipeAll(directory: d)
            try? FileManager.default.removeItem(at: d)
        }
        for u in users { Keychain.delete("emergency-roster.\(u)") }
        ScriptedServer.reset()
    }

    // MARK: The server

    private struct Person {
        let id: String
        let email: String
        let created: NewAccount
        let signing: SigningIdentity
        let record: String
        let pub: String

        init(_ name: String) throws {
            id = try newId()
            email = "\(name)@example.com"
            created = try createAccount(accountId: id, password: EmergencyVaultTests.password, withSecretKey: false)
            let made = try created.account.newSigningIdentity()
            signing = made.identity
            record = made.recordJson
            pub = try made.identity.publicIdentityJson()
        }

        func row(_ role: String) -> [String: Any] {
            var o = Self.object(pub)
            o["email"] = email
            o["name"] = email
            o["role"] = role
            o["status"] = "active"
            o["key_kind"] = role == "owner" ? "account" : "sealed"
            return o
        }

        static func object(_ s: String) -> [String: Any] { (try? JSONSerialization.jsonObject(with: Data(s.utf8))) as? [String: Any] ?? [:] }
    }

    private struct Vault {
        var id: String
        var name: String
        var epoch = 0
        var wrapped: String
        var meta: String
        var items: [[String: Any]]
        var rosters: [String] = []
        var members: [(who: Person, role: String)]
        var pending = false
    }

    /// The account under test is Alice's; she names Bob as her emergency contact. Carol comes and goes.
    /// Its state is only touched by the test and by the server's answers, never at the same time.
    private final class World: @unchecked Sendable {
        let alice: Person, bob: Person, carol: Person
        var vaults: [Vault] = []
        var revision = 5
        var pins: (seq: Int, sealed: String)?
        var identity: String
        let grant: String
        var access: (status: String, grantorKey: String?, sealed: String?) = ("accepted", nil, nil)
        var wraps: [String: (key: String, epoch: Int)] = [:]
        var roster: (sealed: String?, seq: Int) = (nil, 0)
        /// Runs before (`before`) or after (`after`) the server did its part; an answer here replaces the server's.
        var before: ((ScriptedServer.Request) -> (Int, String)?)?
        var after: ((ScriptedServer.Request) -> (Int, String)?)?

        init() throws {
            alice = try Person("alice")
            bob = try Person("bob")
            carol = try Person("carol")
            identity = alice.record
            grant = try newId()
        }

        func addVault(_ name: String) throws -> String {
            let id = try newId(), itemId = try newId()
            let made = try alice.created.account.newVaultKey(vaultId: id)
            var item = Item.empty(.login, now: 1_700_000_000)
            item.name = "Mail in \(name)"
            let enc = try made.key.encryptItem(itemJson: ItemCodec.encode(item), id: itemId, vaultId: id)
            vaults.append(Vault(id: id, name: name, wrapped: made.wrapped, meta: try made.key.encryptMeta(vaultId: id, metaJson: "{\"name\":\"\(name)\"}"),
                                items: [["id": itemId, "vault_id": id, "item_key": enc.key, "data": enc.data, "revision": 3, "deleted_at": NSNull(),
                                         "created_at": 1_700_000_000, "updated_at": 1_700_000_000]],
                                members: [(alice, "owner")]))
            return id
        }

        func index(_ id: String) -> Int { vaults.firstIndex { $0.id == id }! }

        func key(_ id: String) throws -> VaultKey {
            let v = vaults[index(id)]
            return try alice.created.account.openVaultKey(vaultId: id, wrapped: v.wrapped, kind: "account", keyEpoch: UInt64(v.epoch), legacyAllowed: true)
        }

        /// Alice shares the vault with Carol from another device: the next member list at the same key.
        func share(_ id: String) throws {
            let i = index(id)
            vaults[i].members.append((carol, "write"))
            try sign(id)
        }

        /// The member list as the server has it, signed by Alice as the vault's next one.
        func sign(_ id: String) throws {
            let i = index(id), v = vaults[i]
            let members = v.members.compactMap { SharingIdentity.memberJson($0.who.pub, role: $0.role) }
            vaults[i].rosters.append(try SignedSharingTests.signRoster(alice.signing, key: try key(id), vault: id, previous: v.rosters.last,
                                                                      epoch: UInt64(v.epoch), members: members))
            revision += 1
        }

        /// Everyone but Alice is out; nobody gave the vault a new key.
        func leave(_ id: String) {
            vaults[index(id)].members.removeAll { $0.who.id != alice.id }
            revision += 1
        }

        /// A new key for the members the server lists, as Alice's other device replaces it.
        func rekey(_ id: String) throws {
            let i = index(id), old = try key(id), v = vaults[i]
            let made = try alice.created.account.newVaultKey(vaultId: id)
            vaults[i].items = try v.items.map { row in
                let json = try old.decryptItem(encrypted: EncryptedItem(id: row["id"] as! String, vaultId: id, key: row["item_key"] as! String, data: row["data"] as! String))
                let enc = try made.key.encryptItem(itemJson: json, id: row["id"] as! String, vaultId: id)
                return row.merging(["item_key": enc.key, "data": enc.data]) { _, new in new }
            }
            vaults[i].meta = try made.key.encryptMeta(vaultId: id, metaJson: "{\"name\":\"\(v.name)\"}")
            vaults[i].wrapped = made.wrapped
            vaults[i].epoch += 1
            vaults[i].pending = false
            if !v.rosters.isEmpty { try sign(id) }
            revision += 1
        }

        /// Shared with Carol, who was removed with a new key.
        func shareAndRemove(_ id: String) throws {
            try share(id)
            leave(id)
            try rekey(id)
        }

        private func text(_ o: Any) -> String { String(decoding: (try? JSONSerialization.data(withJSONObject: o, options: [.fragmentsAllowed])) ?? Data(), as: UTF8.self) }
        private func error(_ status: Int, _ code: String) -> (Int, String) { (status, text(["error": code, "message": code])) }

        func grantRow() -> [String: Any] {
            func person(_ p: Person) -> [String: Any] { ["id": p.id, "email": p.email, "name": p.email, "public_key": p.created.account.publicKey()] }
            let missing = vaults.filter { $0.members.count == 1 && wraps[$0.id]?.epoch != $0.epoch }.map(\.id)
            return ["id": grant, "status": access.status, "wait_days": 7, "created_at": 1, "updated_at": 1, "grantor": person(alice), "grantee": person(bob),
                    "key_version": 2, "grantor_key": access.grantorKey ?? NSNull(), "reconfirm": false, "v1_exposed": false, "missing_vaults": missing]
        }

        /// The wraps as an honest server takes them.
        private func take(_ body: [String: Any]) -> (Int, String)? {
            let keys = body["vault_keys"] as? [[String: Any]] ?? []
            for k in keys {
                let v = vaults[index(k["vault_id"] as! String)]
                if k["key_epoch"] as? Int != v.epoch { return error(409, "vault_key_changed") }
                if v.members.count != 1 { return error(409, "emergency_vaults_changed") }
            }
            for k in keys { wraps[k["vault_id"] as! String] = (k["wrapped_key"] as! String, k["key_epoch"] as! Int) }
            return nil
        }

        func answer(_ r: ScriptedServer.Request) -> (Int, String)? {
            let parts = r.path.split(separator: "/").map(String.init)
            switch (r.method, r.path) {
            case ("GET", "/api/config"):
                return (200, #"{"api":2,"features":["signed_sharing","emergency_access","emergency_vault_keys"]}"#)
            case ("GET", "/api/sync"):
                return (200, text([
                    "revision": revision,
                    "user": ["id": alice.id, "email": alice.email, "name": "Alice", "email_verified": true, "key_pins_seq": pins?.seq ?? 0,
                             "identity": Person.object(identity)] as [String: Any],
                    "bundle": Person.object(alice.created.bundleJson), "invitations": [] as [Any],
                    "vaults": vaults.map { v -> [String: Any] in
                        ["id": v.id, "wrapped_key": v.wrapped, "key_kind": "account", "role": "owner", "key_epoch": v.epoch, "seq": revision, "meta": v.meta,
                         "share": NSNull(), "member_roster": v.rosters.last ?? NSNull(), "member_roster_seq": v.rosters.count, "rotation_pending": v.pending ? 1 : 0]
                    },
                    "items": vaults.flatMap(\.items),
                ] as [String: Any]))
            case ("GET", "/api/account/key-pins"):
                return (200, text(["key_pins": pins?.sealed ?? NSNull(), "seq": pins?.seq ?? 0] as [String: Any]))
            case ("PUT", "/api/account/key-pins"):
                guard r.body["seq"] as? Int == (pins?.seq ?? 0) + 1 else { return error(409, "key_pins_changed") }
                pins = (r.body["seq"] as! Int, r.body["key_pins"] as! String)
                return (200, "{}")
            case ("GET", "/api/emergency-access"):
                return (200, text(["as_grantor": access.status == "gone" ? [] : [grantRow()], "as_grantee": [] as [Any], "roster": roster.sealed ?? NSNull(),
                                   "roster_seq": roster.seq] as [String: Any]))
            case ("PUT", "/api/emergency-access/roster"):
                roster = (r.body["roster"] as? String, r.body["seq"] as! Int)
                return (200, "{}")
            case ("POST", "/api/emergency-access/\(grant)/confirm"):
                if let refused = take(r.body) { return refused }
                access = ("confirmed", r.body["grantor_key"] as? String, r.body["sealed_key"] as? String)
                return (200, text(grantRow()))
            case ("PUT", "/api/emergency-access/\(grant)/vault-keys"):
                return take(r.body) ?? (200, text(grantRow()))
            case ("DELETE", "/api/emergency-access/\(grant)"):
                access.status = "gone"
                let held = wraps.keys.sorted()
                for id in held { vaults[index(id)].pending = true }
                revision += 1
                return (200, text(["ok": true, "rotation_pending": held] as [String: Any]))
            default: break
            }
            guard parts.count == 4, parts[1] == "vaults", let i = vaults.firstIndex(where: { $0.id == parts[2] }) else { return nil }
            let v = vaults[i]
            switch (r.method, parts[3]) {
            case ("GET", "members"):
                return (200, text(["members": v.members.map { $0.who.row($0.role) }, "key_epoch": v.epoch, "member_roster": v.rosters.last ?? NSNull(),
                                   "member_roster_seq": v.rosters.count] as [String: Any]))
            case ("GET", "rosters"):
                let after = Int(r.query.split(separator: "=").last ?? "0") ?? 0
                return (200, text(["rosters": Array(v.rosters.dropFirst(after)), "latest": v.rosters.count, "more": false] as [String: Any]))
            case ("POST", "rotate"):
                guard r.body["key_epoch"] as? Int == v.epoch else { return error(409, "vault_key_changed") }
                let mine = (r.body["keys"] as? [[String: Any]])?.first { $0["user_id"] as? String == alice.id }
                vaults[i].wrapped = mine?["wrapped_key"] as? String ?? ""
                vaults[i].epoch += 1
                vaults[i].meta = r.body["meta"] as? String ?? ""
                for new in r.body["items"] as? [[String: Any]] ?? [] {
                    guard let n = v.items.firstIndex(where: { $0["id"] as? String == new["id"] as? String }) else { continue }
                    vaults[i].items[n].merge(["item_key": new["key"] ?? "", "data": new["data"] ?? ""]) { _, now in now }
                }
                if let next = r.body["roster"] as? String { vaults[i].rosters.append(next) }
                vaults[i].pending = false
                revision += 1
                return (200, "{}")
            default: return nil
            }
        }

        func serve() {
            ScriptedServer.handler = { [self] r in
                if let first = before?(r) { return (first.0, Data(first.1.utf8)) }
                let a = answer(r)
                return (after?(r) ?? a).map { ($0.0, Data($0.1.utf8)) }
            }
        }

        /// What Bob reads with the key he was given: the name of the vault's item.
        func bobReads(_ id: String) throws -> String {
            let ek = try bob.created.account.openSealedEmergencyKey(grantorId: alice.id, grantId: grant, sealed: XCTUnwrap(access.sealed))
            let vk = try ek.openVaultKey(vaultId: id, wrapped: XCTUnwrap(wraps[id]).key)
            let row = vaults[index(id)].items[0]
            return try ItemCodec.decode(try vk.decryptItem(encrypted: EncryptedItem(id: row["id"] as! String, vaultId: id, key: row["item_key"] as! String,
                                                                                    data: row["data"] as! String))).name
        }

        var bobsGrant: Grant { Emergency.readGrant(try? JSON.parse(text(grantRow())))! }
    }

    /// Alice's app on a device (`memory` nil: one that never saw the account).
    private func device(_ w: World, memory: InMemorySharingMemory = InMemorySharingMemory()) async throws -> VaultRepository {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("pa-emergency-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        dirs.append(dir)
        users.append(w.alice.id)
        Keychain.delete("emergency-roster.\(w.alice.id)")
        let store = SecureStore(directory: dir, role: .app)
        store.load()
        store.update { s in
            var acc = AccountData(server: "https://fake.passauth.test", email: w.alice.email)
            acc.bundle = w.alice.created.bundleJson
            acc.features = [signedSharingFeature]
            acc.featuresAt = Date().timeIntervalSince1970
            s.file.accounts["acc"] = acc
            s.file.activeId = "acc"
            s.secrets.tokens["acc"] = Tokens(access: "A", refresh: "R")
        }
        w.serve()
        let repo = VaultRepository(store: store, api: ApiClient(store: store) { $0.protocolClasses = [ScriptedServer.self] })
        repo.sharingMemory = memory
        repo.isApp = true
        try await repo.unlock(password: Self.password, secretKey: nil)
        try await repo.sync()
        return repo
    }

    private func world(_ names: String...) throws -> (w: World, ids: [String]) {
        let w = try World()
        return (w, try names.map(w.addVault))
    }

    /// Confirming Bob fails (with `text`) and nothing is wrapped.
    private func assertRefused(_ repo: VaultRepository, _ w: World, _ text: String?, _ note: String = "", file: StaticString = #filePath, line: UInt = #line) async {
        do {
            try await repo.emergency.confirmContact(w.bobsGrant)
            XCTFail("confirmed \(note)", file: file, line: line)
        } catch {
            if let text { XCTAssertTrue(errorMessage(error).contains(text), "\(note) \(errorMessage(error))", file: file, line: line) }
        }
        XCTAssertTrue(w.wraps.isEmpty, note, file: file, line: line)
        XCTAssertEqual(w.access.status, "accepted", note, file: file, line: line)
    }

    private let given = "\"Team\" can't be given to an emergency contact yet"
    private func rostersAsked(_ id: String) -> Int { ScriptedServer.recorded().filter { $0.path == "/api/vaults/\(id)/rosters" && $0.query == "after=0" }.count }

    // MARK: Allowed

    func testAVaultNeverSharedAndOneSharedBeforeAreGivenAlsoFromANewDevice() async throws {
        for fresh in [false, true] {
            let (w, ids) = try world("Own", "Team")
            let memory = InMemorySharingMemory()
            if !fresh {
                // This device knew the vault as shared.
                try w.share(ids[1])
                let before = try await device(w, memory: memory)
                XCTAssertNotNil(memory.load("acc").rosters[ids[1]])
                await before.lockActive()
                w.leave(ids[1])
                try w.rekey(ids[1])
            } else {
                try w.shareAndRemove(ids[1])
            }
            let repo = try await device(w, memory: memory)
            try await repo.emergency.confirmContact(w.bobsGrant)
            XCTAssertEqual(w.access.status, "confirmed")
            XCTAssertEqual(try ids.map(w.bobReads), ["Mail in Own", "Mail in Team"])
            XCTAssertTrue(repo.pendingRotations.isEmpty)
        }
    }

    func testAContactConfirmedEarlierGetsTheVaultAtTheNextFill() async throws {
        let (w, ids) = try world("Team")
        let repo = try await device(w)
        try await repo.emergency.confirmContact(w.bobsGrant)
        XCTAssertEqual(w.wraps[ids[0]]?.epoch, 0)
        try w.shareAndRemove(ids[0])
        try await repo.sync()
        try await repo.emergency.fill()
        XCTAssertEqual(w.wraps[ids[0]]?.epoch, 1)
        XCTAssertEqual(try w.bobReads(ids[0]), "Mail in Team")
        XCTAssertNil(repo.emergencyNotice)
    }

    func testTheHistoryIsAskedOncePerMemberListAndTheAnswerNeverStandsForAnotherKey() async throws {
        let (w, ids) = try world("Team")
        let old = try w.key(ids[0])
        try w.shareAndRemove(ids[0])
        let repo = try await device(w)
        let ek = CoreEmergencyKey(try w.alice.created.account.newEmergencyKey(grantId: w.grant).key)
        guard case .wrapped(_, 1) = repo.judgeAndWrap(ids[0], try await repo.keyEvidence(ids[0]), ek) else { return XCTFail("refused") }
        let asked = rostersAsked(ids[0])
        let evidence = try await repo.keyEvidence(ids[0])
        XCTAssertEqual(rostersAsked(ids[0]), asked)
        repo.vaultKeys[ids[0]] = old
        XCTAssertEqual(repo.judgeAndWrap(ids[0], evidence, ek), .refused(.unknown))
        // Cleared by a lock.
        await repo.lockActive()
        XCTAssertEqual(repo.judgeAndWrap(ids[0], evidence, ek), .refused(.unknown), "no session")
        let none = try await repo.keyEvidence(ids[0])
        XCTAssertNil(none)
        try await repo.unlock(password: Self.password, secretKey: nil)
        try await repo.sync()
        _ = try await repo.keyEvidence(ids[0])
        XCTAssertGreaterThan(rostersAsked(ids[0]), asked)
    }

    // MARK: Refused

    func testSomeoneLeftWithoutANewKeyIsRefusedByNameAndANewKeySettlesIt() async throws {
        let (w, ids) = try world("Team")
        try w.share(ids[0])
        w.leave(ids[0])
        let repo = try await device(w)
        XCTAssertTrue(repo.pendingRotations.isEmpty, "the server doesn't ask for a new key")
        await assertRefused(repo, w, given)
        // The Emergency access page offers one all the same, until it is done.
        XCTAssertEqual(repo.pendingRotations.map(\.id), ids)
        try await repo.sync()
        XCTAssertEqual(repo.pendingRotations.map(\.id), ids)
        let first = try await repo.rotateVaultKeys(ids)
        XCTAssertEqual(first.confirm.map(\.userIds), [[w.carol.id]], "the list still names Carol")
        let done = try await repo.rotateVaultKeys(ids, confirmed: first.confirmedIds)
        XCTAssertEqual(done.rotated, ids)
        XCTAssertTrue(repo.pendingRotations.isEmpty)
        try await repo.emergency.confirmContact(w.bobsGrant)
        XCTAssertEqual(try w.bobReads(ids[0]), "Mail in Team")
    }

    func testOneBadVaultDoesntStopTheOthersAndTheNoticeNamesIt() async throws {
        let (w, ids) = try world("Team", "Own")
        let repo = try await device(w)
        try await repo.emergency.confirmContact(w.bobsGrant)
        w.wraps = [:]
        try w.share(ids[0])
        w.leave(ids[0])
        try await repo.sync()
        try await repo.emergency.fill()
        XCTAssertEqual(Set(w.wraps.keys), [ids[1]])
        XCTAssertEqual(repo.emergencyNotice, Emergency.leftOutText(given: ["Team"], unknown: []))
        XCTAssertEqual(repo.pendingRotations.map(\.id), [ids[0]])
        try await repo.rotateVaultKeys([ids[0]], confirmed: [ids[0]: [w.carol.id]])
        try await repo.emergency.fill()
        XCTAssertEqual(try w.bobReads(ids[0]), "Mail in Team")
        XCTAssertNil(repo.emergencyNotice)
    }

    func testAFailedRequestIsTheConnectionErrorIsntKeptAndWorksNextTime() async throws {
        let (w, ids) = try world("Team")
        try w.shareAndRemove(ids[0])
        let repo = try await device(w)
        for part in ["rosters", "members"] {
            w.before = { $0.path == "/api/vaults/\(ids[0])/\(part)" ? (503, #"{"error":"unavailable","message":"down"}"#) : nil }
            do {
                try await repo.emergency.confirmContact(w.bobsGrant)
                XCTFail("confirmed without an answer")
            } catch let e as ApiError {
                XCTAssertEqual(e.status, 503)
            }
            XCTAssertTrue(w.wraps.isEmpty)
        }
        XCTAssertTrue(repo.pendingRotations.isEmpty)
        w.before = nil
        try await repo.emergency.confirmContact(w.bobsGrant)
        XCTAssertEqual(try w.bobReads(ids[0]), "Mail in Team")
    }

    func testAVaultSharedOrGivenANewKeyWhileItIsCheckedIsntWrapped() async throws {
        for (part, rekeyed) in [("rosters", false), ("members", false), ("rosters", true), ("members", true)] {
            let (w, ids) = try world("Team")
            try w.shareAndRemove(ids[0])
            let repo = try await device(w)
            let old = w.vaults[0].epoch
            var once = true
            w.after = { r in
                guard once, r.method == "GET", r.path == "/api/vaults/\(ids[0])/\(part)" else { return nil }
                once = false
                // The answer from before, and then the change.
                let answer = w.answer(r)
                do { if rekeyed { try w.rekey(ids[0]) } else { try w.share(ids[0]) } } catch { XCTFail("\(error)") }
                return answer
            }
            _ = try? await repo.emergency.confirmContact(w.bobsGrant)
            XCTAssertFalse(once)
            if rekeyed {
                XCTAssertNotEqual(w.wraps[ids[0]]?.epoch, old, "only the new key, after a sync")
            } else {
                XCTAssertTrue(w.wraps.isEmpty, part)
            }
        }
    }

    func testAChangeThisDeviceSyncedMeanwhileMakesTheEvidenceOld() async throws {
        for rekeyed in [false, true] {
            let (w, ids) = try world("Team")
            try w.shareAndRemove(ids[0])
            let repo = try await device(w)
            let ek = CoreEmergencyKey(try w.alice.created.account.newEmergencyKey(grantId: w.grant).key)
            let evidence = try await repo.keyEvidence(ids[0])
            if rekeyed { try w.rekey(ids[0]) } else { try w.share(ids[0]) }
            try await repo.sync()
            XCTAssertEqual(repo.judgeAndWrap(ids[0], evidence, ek), .refused(.moved))
        }
    }

    func testWithoutTrustworthyMemoryNothingIsGiven() async throws {
        // Never shared, so only the state of this device's records decides.
        let (w, ids) = try world("Own")
        let memory = InMemorySharingMemory()
        let repo = try await device(w, memory: memory)
        let ek = CoreEmergencyKey(try w.alice.created.account.newEmergencyKey(grantId: w.grant).key)
        let evidence = try await repo.keyEvidence(ids[0])
        let unsure = EmergencyText.notShared
        guard case .wrapped = repo.judgeAndWrap(ids[0], evidence, ek) else { return XCTFail("refused") }
        XCTAssertEqual(repo.judgeAndWrap(ids[0], nil, ek), .refused(.unknown))
        // This device's memory can't be read.
        memory.failReads = true
        await assertRefused(repo, w, unsure, "memory")
        memory.failReads = false
        // The server sends an older list of known keys, or doesn't give a newer one.
        let pins = try XCTUnwrap(w.pins)
        w.pins = nil
        try await repo.sync()
        await assertRefused(repo, w, unsure, "older pins")
        w.pins = (pins.seq + 1, "not a list")
        w.revision += 1
        try await repo.sync()
        await assertRefused(repo, w, unsure, "withheld pins")
        w.pins = pins
        w.revision += 1
        try await repo.sync()
        guard case .wrapped = repo.judgeAndWrap(ids[0], evidence, ek) else { return XCTFail("fine again") }
        // The server lists another identity: sharing is paused.
        w.identity = w.carol.record
        w.revision += 1
        try await repo.sync()
        XCTAssertTrue(repo.sessions["acc"]?.signingPaused ?? false)
        await assertRefused(repo, w, unsure, "paused")
        // Only the copy on the device, no sync yet.
        repo.sessions["acc"]?.signingPaused = false
        repo.sessions["acc"]?.sharingSettled = false
        XCTAssertEqual(repo.judgeAndWrap(ids[0], evidence, ek), .refused(.unknown))
    }

    /// Whatever state a lying server mixes from before and after Carol was removed, or cuts out of
    /// the history: nothing is given, on the device that knows the vault and on a new one that has
    /// the account's list of known keys.
    func testALyingServerGetsNothing() async throws {
        let lies: [(String, (Vault, Vault) -> Vault)] = [
            ("old state", { old, _ in old }),
            ("old key, new list", { old, now in
                var v = old
                v.epoch = now.epoch
                v.rosters = now.rosters
                return v
            }),
            ("new key, old list", { old, now in
                var v = now
                v.rosters = old.rosters
                return v
            }),
            ("old state, no list", { old, _ in
                var v = old
                v.rosters = []
                return v
            }),
            ("new key, no list", { _, now in
                var v = now
                v.rosters = []
                return v
            }),
        ]
        for (name, lie) in lies {
            let (w, ids) = try world("Team")
            try w.share(ids[0])
            let memory = InMemorySharingMemory()
            let repo = try await device(w, memory: memory)
            let old = w.vaults[0]
            w.leave(ids[0])
            try w.rekey(ids[0])
            try await repo.sync()
            w.vaults[0] = lie(old, w.vaults[0])
            w.leave(ids[0])
            for (device, repo) in [("same", repo), ("new", try await self.device(w))] {
                try? await repo.sync()
                await assertRefused(repo, w, nil, "\(name), \(device) device")
            }
        }
        // The history without its first version, or with another one in its place.
        for cut in [true, false] {
            let (w, ids) = try world("Team")
            try w.shareAndRemove(ids[0])
            let repo = try await device(w)
            let chain = w.vaults[0].rosters
            let answer = String(decoding: try JSONSerialization.data(withJSONObject: ["rosters": cut ? [chain[1]] : [chain[1], chain[0]], "more": false] as [String: Any]), as: UTF8.self)
            w.before = { $0.path.hasSuffix("/rosters") && $0.query == "after=0" ? (200, answer) : nil }
            await assertRefused(repo, w, EmergencyText.notShared, "cut history")
            // Asked again next time.
            w.before = nil
            try await repo.emergency.confirmContact(w.bobsGrant)
        }
    }

    /// Lists Alice didn't sign as the only owner: another owner, the admin's, one with Carol cut
    /// out, one without a signature. On the device that knew the vault before and on a new one.
    func testALyingServerGetsNothingForAListAliceDidntSign() async throws {
        for name in ["foreign owner", "signed by the admin", "cut out", "no signature", "after a foreign one"] {
            let (w, ids) = try world("Team")
            let id = ids[0], key = try w.key(id)
            func list(_ by: Person, alice: String, carol: String, previous: String? = nil) throws -> String {
                let members = [SharingIdentity.memberJson(w.alice.pub, role: alice), SharingIdentity.memberJson(w.carol.pub, role: carol)].compactMap { $0 }
                XCTAssertEqual(members.count, 2)
                return try SignedSharingTests.signRoster(by.signing, key: key, vault: id, previous: previous, epoch: 0, members: members)
            }
            func edited(_ list: String, _ change: [String: Any] = [:]) throws -> String {
                var o = Person.object(list)
                o["members"] = (o["members"] as? [[String: Any]])?.filter { $0["user_id"] as? String == w.alice.id }
                return String(decoding: try JSONSerialization.data(withJSONObject: o.merging(change) { _, new in new }), as: UTF8.self)
            }
            let both = try list(w.alice, alice: "owner", carol: "admin")
            let foreign = try list(w.carol, alice: "admin", carol: "owner")
            let known = try await device(w)
            w.vaults[0].rosters = switch name {
            case "foreign owner": [foreign]
            case "signed by the admin": [both, try list(w.carol, alice: "owner", carol: "admin", previous: both)]
            case "cut out": [try edited(both)]
            case "no signature": [try edited(both, ["signature": ""])]
            default: [foreign, try edited(both, ["version": 2])]
            }
            w.revision += 1
            for (which, repo) in [("same", known), ("new", try await device(w))] {
                try? await repo.sync()
                await assertRefused(repo, w, nil, "\(name), \(which) device")
            }
        }
    }

    /// The history of another vault, or this one's in another order, cut or empty: no proof.
    func testAHistoryThatIsntThisVaultsIsNoProof() async throws {
        let (w, ids) = try world("Team", "Club")
        for id in ids { try w.shareAndRemove(id) }
        let repo = try await device(w)
        let real = w.vaults[0].rosters
        for (name, lie) in [("another vault's", w.vaults[1].rosters), ("reversed", real.reversed()), ("cut", Array(real.dropFirst())), ("empty", [])] {
            let answer = String(decoding: try JSONSerialization.data(withJSONObject: ["rosters": lie, "more": false] as [String: Any]), as: UTF8.self)
            w.before = { $0.path == "/api/vaults/\(ids[0])/rosters" && $0.query == "after=0" ? (200, answer) : nil }
            await assertRefused(repo, w, EmergencyText.notShared, name)
        }
        w.before = nil
        try await repo.emergency.confirmContact(w.bobsGrant)
        XCTAssertEqual(try ids.map(w.bobReads), ["Mail in Team", "Mail in Club"])
    }

    /// Shared again, or given a new key, after the last answer was made and before the key is
    /// wrapped, and this device syncs it: the key looked at before is never wrapped.
    func testAVaultSharedBetweenTheLastAnswerAndTheWrapIsntGiven() async throws {
        for rekeyed in [false, true] {
            let (w, ids) = try world("Team")
            try w.shareAndRemove(ids[0])
            let repo = try await device(w)
            let old = w.vaults[0].epoch
            var once = true, env = repo.emergency.env
            let ask = env.evidence
            env.evidence = { id in
                let evidence = try await ask(id)
                if once {
                    once = false
                    if rekeyed { try w.rekey(id) } else { try w.share(id) }
                    try await repo.sync()
                }
                return evidence
            }
            _ = try? await EmergencyClient(env).confirmContact(w.bobsGrant)
            XCTAssertFalse(once)
            if rekeyed { XCTAssertEqual(w.wraps[ids[0]]?.epoch, old + 1) } else { XCTAssertTrue(w.wraps.isEmpty) }
        }
    }

    /// An older list of known keys counts as no; a lock and an unlock from the copy on the device,
    /// while the server doesn't answer the sync, don't turn that into a yes.
    func testALockDoesntForgetThatTheServerCouldntBeTrusted() async throws {
        let (w, _) = try world("Own")
        let repo = try await device(w)
        let pins = try XCTUnwrap(w.pins)
        w.pins = nil
        w.revision += 1
        try await repo.sync()
        await assertRefused(repo, w, EmergencyText.notShared, "older pins")
        await repo.lockActive()
        w.before = { $0.path == "/api/sync" ? (503, "{}") : nil }
        try await repo.unlock(password: Self.password, secretKey: nil)
        try? await repo.sync()
        XCTAssertNotNil(repo.vault)
        await assertRefused(repo, w, nil, "older pins, then no sync")
        w.pins = pins
        await assertRefused(repo, w, nil, "no sync yet")
        w.before = nil
        try await repo.sync()
        try await repo.emergency.confirmContact(w.bobsGrant)
    }

    /// The replacement sealed the new key to Carol and was carried out; the server says it failed,
    /// then hides her and the member list: the vault looks never shared.
    func testAKeySealedToSomeoneInAReplacementThatSeemedToFailIsNeverGiven() async throws {
        let (w, ids) = try world("Team")
        w.vaults[0].members.append((w.carol, "write"))
        let memory = InMemorySharingMemory()
        let repo = try await device(w, memory: memory)
        let shown = try await repo.rotateVaultKeys(ids)
        let digest = try XCTUnwrap(shown.review.first).review.digest
        w.after = { $0.method == "POST" && $0.path.hasSuffix("/rotate") ? (400, #"{"error":"bad_request","message":"no"}"#) : nil }
        do {
            try await repo.rotateVaultKeys(ids, reviewed: [ids[0]: digest])
            XCTFail("expected the error")
        } catch {}
        w.after = nil
        XCTAssertEqual(w.vaults[0].epoch, 1)
        XCTAssertEqual(w.vaults[0].rosters.count, 1)
        let kept = memory.load("acc")
        XCTAssertEqual(kept.given[ids[0]], [try w.key(ids[0]).keyId(vaultId: ids[0])])
        XCTAssertNil(kept.rosters[ids[0]])
        XCTAssertFalse(kept.signed.contains(ids[0]), "an honest error must not block the vault")
        w.vaults[0].rosters = []
        w.leave(ids[0])
        try await repo.sync()
        await assertRefused(repo, w, given)
        await repo.lockActive()
        try await repo.unlock(password: Self.password, secretKey: nil)
        try await repo.sync()
        await assertRefused(repo, w, given, "after a new unlock")
        XCTAssertEqual(repo.pendingRotations.map(\.id), ids)
        let done = try await repo.rotateVaultKeys(ids)
        XCTAssertEqual(done.rotated, ids)
        try await repo.emergency.confirmContact(w.bobsGrant)
        XCTAssertEqual(try w.bobReads(ids[0]), "Mail in Team")
    }

    /// Asked again after the answer to a replacement got lost: another key, and both are remembered as given.
    func testAReplacementAskedAgainAfterALostAnswerMakesAnotherKey() async throws {
        let (w, ids) = try world("Team")
        w.vaults[0].members.append((w.carol, "write"))
        let memory = InMemorySharingMemory()
        let repo = try await device(w, memory: memory)
        let shown = try await repo.rotateVaultKeys(ids)
        let digest = try XCTUnwrap(shown.review.first).review.digest
        w.after = { $0.method == "POST" && $0.path.hasSuffix("/rotate") ? (502, "{}") : nil }
        do {
            try await repo.rotateVaultKeys(ids, reviewed: [ids[0]: digest])
            XCTFail("expected the error")
        } catch {}
        w.after = nil
        XCTAssertEqual(w.vaults[0].epoch, 1)
        let first = try w.key(ids[0]).keyId(vaultId: ids[0])
        let done = try await repo.rotateVaultKeys(ids)
        XCTAssertEqual(done.rotated, ids)
        XCTAssertEqual(w.vaults[0].epoch, 2)
        let second = try w.key(ids[0]).keyId(vaultId: ids[0])
        XCTAssertNotEqual(first, second)
        XCTAssertEqual(memory.load("acc").given[ids[0]], [first, second])
        let sent = ScriptedServer.recorded().filter { $0.method == "POST" && $0.path.hasSuffix("/rotate") }
        XCTAssertEqual(sent.count, 2)
        func sealed(_ r: ScriptedServer.Request) -> Set<String> { Set((r.body["keys"] as? [[String: Any]] ?? []).compactMap { $0["wrapped_key"] as? String }) }
        XCTAssertTrue(sealed(sent[0]).isDisjoint(with: sealed(sent[1])), "nothing of the first request is sent again")
    }

    func testAKeyThatCantBeRememberedAsGivenIsntSent() async throws {
        let (w, ids) = try world("Team")
        try w.share(ids[0])
        let memory = InMemorySharingMemory()
        let repo = try await device(w, memory: memory)
        memory.failWrites = true
        do {
            try await repo.rotateVaultKeys(ids)
            XCTFail("sent")
        } catch {
            XCTAssertEqual(errorMessage(error), SharingText.memoryUnreadable)
        }
        XCTAssertEqual(w.vaults[0].epoch, 0)
        memory.failWrites = false
        let done = try await repo.rotateVaultKeys(ids)
        XCTAssertEqual(done.rotated, ids)
        XCTAssertEqual(memory.load("acc").given[ids[0]], [try w.key(ids[0]).keyId(vaultId: ids[0])])
    }

    // MARK: Removing a contact

    func testRemovingAContactReplacesTheKeyOfAVaultSharedBeforeAndNamesWhatIsLeft() async throws {
        let (w, ids) = try world("Team", "Own", "Club")
        for id in ids where id != ids[1] { try w.shareAndRemove(id) }
        let repo = try await device(w)
        try await repo.emergency.confirmContact(w.bobsGrant)
        XCTAssertEqual(w.wraps.count, 3)
        // Club was shared again and Carol left: its list still names her. The history can't be fetched.
        try w.share(ids[2])
        w.leave(ids[2])
        try await repo.sync()
        w.before = { $0.path.hasSuffix("/rosters") && $0.query == "after=0" ? (503, "{}") : nil }
        let epochs = w.vaults.map(\.epoch)
        let done = try await repo.emergency.removeContact(w.bobsGrant)
        XCTAssertEqual(done, Removal(rotated: 2, left: ["Club"]))
        XCTAssertEqual(zip(w.vaults, epochs).map { $0.epoch - $1 }, [1, 1, 0])
        XCTAssertEqual(repo.pendingRotations.map(\.id), [ids[2]], "the server keeps asking")
    }

    // MARK: After an unlock

    /// The copy on the device is shown before the first sync: contacts get their keys once the
    /// server answered, and no notice claims meanwhile that the vaults couldn't be checked.
    func testAnUnlockFromTheCopyOnTheDeviceFillsAfterTheFirstSync() async throws {
        let (w, ids) = try world("Team")
        let repo = try await device(w)
        try await repo.emergency.confirmContact(w.bobsGrant)
        await repo.lockActive()
        w.wraps = [:]
        w.before = { $0.path == "/api/sync" ? (503, "{}") : nil }
        try await repo.unlock(password: Self.password, secretKey: nil)
        try? await repo.sync()
        XCTAssertNotNil(repo.vault)
        XCTAssertNil(repo.emergencyNotice)
        XCTAssertTrue(w.wraps.isEmpty)
        w.before = nil
        try await repo.sync()
        for _ in 0..<100 where w.wraps.isEmpty { try await Task.sleep(for: .milliseconds(50)) }
        XCTAssertEqual(w.wraps[ids[0]]?.epoch, 0)
        XCTAssertNil(repo.emergencyNotice)
    }
}
