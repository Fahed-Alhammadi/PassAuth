package io.passauth.app.data

import io.passauth.core.Account
import io.passauth.core.SigningIdentity
import io.passauth.core.newId
import io.passauth.core.pinSet
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private const val OLD = "alex@old.example"
private const val NEW = "alex@new.example"
private const val PASSWORD = "correct horse battery"

/** The account's address was changed in the web vault: what this phone keeps under the old one goes along ([Stored.adoptingEmail], [Stored.signedIn]). */
class EmailChangeTest {
    private val server = FakeVaultServer()
    private val phones = mutableListOf<TestPhone>()
    private val home = server.url
    private val work = "https://work.example.com"
    private val pending = PendingSecretKey("PENDING", "w", 1)

    private fun phone(vararg more: FakeVaultServer) = TestPhone(server, *more).also { phones += it }

    @After
    fun stop() = phones.forEach { it.stop() }

    private fun bundle(id: String) = """{"account_id":"$id"}"""

    private fun kept(vararg more: Pair<String, AccountData>) = Stored(
        activeId = "1",
        accounts = mapOf("1" to AccountData(server = home, email = "Alex@Old.example", bundle = bundle("u"))) + more,
        rememberTokens = mapOf("$home|$OLD" to "TOKEN"),
        secretKeys = mapOf("$home|$OLD" to "KEY"),
        pendingSecretKeys = mapOf("$home|$OLD" to listOf(pending)),
    )

    // ------------------------------------------------------------ the move

    @Test
    fun everythingKeptMovesWithTheAddress() {
        val s = kept().adoptingEmail("1", NEW)
        assertEquals(NEW, s.accounts["1"]!!.email)
        assertEquals(mapOf("$home|$NEW" to "KEY"), s.secretKeys)
        assertEquals(mapOf("$home|$NEW" to "TOKEN"), s.rememberTokens)
        assertEquals(mapOf("$home|$NEW" to listOf(pending)), s.pendingSecretKeys)
        // Twice, or for the address it has (written another way): nothing changes.
        assertEquals(s, s.adoptingEmail("1", NEW))
        assertEquals(s, s.adoptingEmail("1", " Alex@NEW.example "))
        assertEquals(s, s.adoptingEmail("1", " "))
        assertEquals(s, s.adoptingEmail("gone", OLD))
    }

    @Test
    fun aStaleTargetIsReplacedAndStaysWithoutAnOldEntry() {
        val stale = kept().copy(
            secretKeys = mapOf("$home|$OLD" to "KEY", "$home|$NEW" to "STALE"), rememberTokens = mapOf("$home|$OLD" to "TOKEN", "$home|$NEW" to "STALE"),
        )
        assertEquals(mapOf("$home|$NEW" to "KEY"), stale.adoptingEmail("1", NEW).secretKeys)
        assertEquals(mapOf("$home|$NEW" to "TOKEN"), stale.adoptingEmail("1", NEW).rememberTokens)
        val only = Stored(accounts = kept().accounts, secretKeys = mapOf("$home|$NEW" to "THERE"))
        val s = only.adoptingEmail("1", NEW)
        assertEquals(NEW, s.accounts["1"]!!.email)
        assertEquals("THERE", s.secretKey(home, NEW))
    }

    @Test
    fun nothingMovesToAnAddressAnotherRecordOfTheServerUses() {
        for (same in listOf(home, "$home/", "HTTPS://Vault.Example.com:443")) {
            val s = kept("2" to AccountData(server = same, email = "ALEX@new.example"))
            assertEquals(same, s, s.adoptingEmail("1", NEW))
        }
    }

    /** The same address on another server is another account: the new address is taken over, and nothing of that account changes. */
    @Test
    fun anAddressUsedOnAnotherServerIsTakenOver() {
        val theirs = PendingSecretKey("WORK-PENDING", "w2", 2)
        val s = kept("2" to AccountData(server = work, email = NEW, bundle = bundle("u2"))).let {
            it.withSecretKey(work, NEW, "WORK").addingPendingKey(work, NEW, theirs).copy(rememberTokens = it.rememberTokens + ("$work|$NEW" to "WORK-TOKEN"))
        }
        val next = s.adoptingEmail("1", NEW)
        assertEquals(NEW, next.accounts["1"]!!.email)
        assertEquals(s.accounts["2"], next.accounts["2"])
        assertEquals(mapOf("$home|$NEW" to "KEY", "$work|$NEW" to "WORK"), next.secretKeys)
        assertEquals(mapOf("$home|$NEW" to "TOKEN", "$work|$NEW" to "WORK-TOKEN"), next.rememberTokens)
        assertEquals(mapOf("$home|$NEW" to listOf(pending), "$work|$NEW" to listOf(theirs)), next.pendingSecretKeys)
        // The other account changes to the same address too.
        val both = kept("2" to AccountData(server = work, email = OLD)).withSecretKey(work, OLD, "WORK").adoptingEmail("1", NEW).adoptingEmail("2", NEW)
        assertEquals(mapOf("$home|$NEW" to "KEY", "$work|$NEW" to "WORK"), both.secretKeys)
        assertEquals(listOf(NEW, NEW), both.accounts.values.map { it.email })
    }

    /** Entries of versions up to 0.17.1 name no server: whatever is taken over, each one stays readable for the server it may belong to. */
    @Test
    fun anOldEntryOfAnotherServerIsNeverOverwrittenOrLost() {
        val other = kept("2" to AccountData(server = work, email = NEW)).copy(secretKeys = mapOf(OLD to "HOME", NEW to "WORK")).migrated()
        val s = other.adoptingEmail("1", NEW)
        assertEquals(NEW, s.accounts["1"]!!.email)
        assertEquals("HOME", s.secretKey(home, NEW))
        assertEquals("WORK", s.secretKey(work, NEW))
        assertEquals("WORK", s.secretKeys[NEW])
        // The other server's account isn't listed any more; its key was the last one used with the address in 0.17.1.
        val gone = kept().copy(secretKeys = mapOf(OLD to "WORK")).migrated().withSecretKey(home, OLD, "HOME").adoptingEmail("1", NEW)
        assertEquals("HOME", gone.secretKey(home, NEW))
        assertEquals("WORK", gone.secretKey(work, OLD))
        // Without a key of its own the account takes a copy along, which goes once a key opened the account.
        val copied = kept().copy(secretKeys = mapOf(OLD to "KEY")).adoptingEmail("1", NEW)
        assertEquals(listOf("KEY", "KEY"), listOf(copied.secretKey(home, NEW), copied.secretKey(work, OLD)))
        assertEquals(mapOf("$home|$NEW" to "KEY"), copied.withSecretKey(home, NEW, "KEY").secretKeys)
    }

    @Test
    fun anEntryAnotherRecordUsesStays() {
        val s = kept("2" to AccountData(server = home, email = OLD)).adoptingEmail("1", NEW)
        assertEquals(mapOf("$home|$OLD" to "KEY", "$home|$NEW" to "KEY"), s.secretKeys)
        assertEquals(mapOf("$home|$OLD" to "TOKEN", "$home|$NEW" to "TOKEN"), s.rememberTokens)
        // The same address on another server has a key of its own.
        val two = kept("2" to AccountData(server = work, email = OLD)).withSecretKey(work, OLD, "WORK").adoptingEmail("1", NEW)
        assertEquals("KEY", two.secretKey(home, NEW))
        assertNull(two.secretKey(home, OLD))
        assertEquals("WORK", two.secretKey(work, OLD))
        assertNull(two.secretKey(work, NEW))
    }

    /** A key that versions up to 0.17.1 kept by the email alone goes along too, and stays as it was: it may be another server's. */
    @Test
    fun aKeyKeptByTheEmailAloneMoves() {
        val s = kept().copy(secretKeys = mapOf(OLD to "KEY"))
        assertEquals(mapOf(OLD to "KEY", "$home|$NEW" to "KEY"), s.adoptingEmail("1", NEW).secretKeys)
        val shared = kept("2" to AccountData(server = work, email = OLD)).copy(secretKeys = mapOf(OLD to "KEY")).adoptingEmail("1", NEW)
        assertEquals(mapOf(OLD to "KEY", "$home|$NEW" to "KEY"), shared.secretKeys)
    }

    // ------------------------------------------------------- at a sign-in

    private val tokens = Tokens("a", "r")

    @Test
    fun signingInWithTheOtherAddressTakesOverTheRecordOfTheSameAccount() {
        // The record is known by the account's id, whatever its address.
        val s = kept("2" to AccountData(server = home)).copy(activeId = "2")
        assertEquals(setOf("1"), s.duplicatesOf("2", "u", NEW))
        val next = s.signedIn("2", NEW, tokens, bundle("u"), setOf("1"))
        assertEquals(setOf("2"), next.accounts.keys)
        assertEquals(mapOf("$home|$NEW" to "KEY"), next.secretKeys)
        assertEquals(mapOf("$home|$NEW" to listOf(pending)), next.pendingSecretKeys)
        assertEquals(mapOf("$home|$NEW" to "TOKEN"), next.rememberTokens)
        // What came with this sign-in is newer than what the record had.
        val fresh = s.copy(rememberTokens = s.rememberTokens + ("$home|$NEW" to "FRESH")).signedIn("2", NEW, tokens, bundle("u"), setOf("1"), provenKey = "PROVEN")
        assertEquals(mapOf("$home|$NEW" to "FRESH"), fresh.rememberTokens)
        assertEquals("PROVEN", fresh.secretKey(home, NEW))
        // The same record: also there.
        assertEquals("KEY", kept().signedIn("1", NEW, tokens, bundle("u"), emptySet()).secretKey(home, NEW))
        // Another record still uses the old address on this server: its entries stay.
        val other = s.copy(accounts = s.accounts + ("3" to AccountData(server = home, email = OLD, bundle = bundle("someone")))).signedIn("2", NEW, tokens, bundle("u"), setOf("1"))
        assertEquals("KEY", other.secretKey(home, OLD))
    }

    @Test
    fun aRecordOfAnotherAccountIsNeverTakenOver() {
        // Someone else's record with the same address (it was released): not a duplicate, and nothing of it moves.
        val s = kept("2" to AccountData(server = home)).copy(activeId = "2")
        assertTrue(s.duplicatesOf("2", "another", OLD).isEmpty())
        assertEquals("KEY", s.signedIn("2", NEW, tokens, bundle("another"), emptySet()).secretKey(home, OLD))
        // The record that signs in had another account: that one's key stays where it is.
        val taken = kept().signedIn("1", NEW, tokens, bundle("another"), emptySet())
        assertEquals("KEY", taken.secretKey(home, OLD))
        assertNull(taken.secretKey(home, NEW))
        // A signed-out record names no account: it goes by its address, as before.
        val out = kept("2" to AccountData(server = home)).signedOutRecord("1")
        assertEquals(setOf("1"), out.duplicatesOf("2", "u", OLD))
        assertTrue(out.duplicatesOf("2", "u", NEW).isEmpty())
        assertTrue(kept("2" to AccountData(server = work)).duplicatesOf("2", "u", OLD).isEmpty())
    }

    // ----------------------------------------------- the app and its server

    private fun keysOf(s: Stored) = s.secretKeys.keys

    @Test
    fun aLiveSyncTakesTheNewAddressAndUnlockingStillFindsTheKey() = phone().run {
        val (a, _, key) = server.addAccount(OLD, PASSWORD, secretKey = true)
        signIn(server, OLD, PASSWORD, key)
        a.changeEmail(NEW)
        repo.refreshIfStale()
        until("the new address shows") { repo.state.value.email == NEW }
        assertEquals(setOf("$home|$NEW"), keysOf(store.get()))
        repo.lock()
        repo.unlock(PASSWORD, null)
        repo.sync()
        // The password check of a sensitive action and a new sign-in use the new one.
        repo.logout()
        until("signed out") { repo.state.value.status == Status.LoggedOut }
        assertEquals(LoginResult.Done, repo.login(NEW, PASSWORD, null))
    }

    /** The screens that open with an unlock ask too, before the copy is shown. The unlock's own sync must not get lost among them. */
    @Test
    fun anUnlockAsksTheServerWhateverTheScreensAskMeanwhile() = phone().run {
        val (a, _, key) = server.addAccount(OLD, PASSWORD, secretKey = true)
        signIn(server, OLD, PASSWORD, key)
        repo.sync()
        repo.lock()
        a.changeEmail(NEW)
        coroutineScope {
            repeat(3) {
                launch {
                    repo.state.first { it.status == Status.Unlocked }
                    assertNull(repo.vault.value)
                    repo.refreshIfStale()
                }
            }
            repo.unlock(PASSWORD, null)
        }
        until("the new address") { store.get().active!!.email == NEW }
    }

    /** The server answers a sign-in with the address typed, and its sync says the current one. */
    @Test
    fun signingInWithTheFormerAddressFindsTheKeyAfterALock() {
        val phone = phone()
        phone.run { formerAddress() }
        // And once more from the start of the app.
        val again = phone.restarted(server).also { phones += it }
        again.run {
            until("loaded") { repo.state.value.loaded }
            repo.unlock(PASSWORD, null)
        }
    }

    private suspend fun TestPhone.formerAddress() {
        val (a, _, key) = server.addAccount(OLD, PASSWORD, secretKey = true)
        a.changeEmail(NEW)
        signIn(server, OLD, PASSWORD, key)
        until("adopted") { repo.state.value.email == NEW }
        assertEquals(key, repo.storedSecretKey())
        repo.lock()
        repo.unlock(PASSWORD, null)
        assertEquals(setOf("$home|$NEW"), keysOf(store.get()))
    }

    private suspend fun TestPhone.approvedSignIn(a: ServerAccount, other: Account, typed: String, secretKey: String?) {
        val request = repo.beginDeviceLogin(typed)
        val publicKey = server.deviceRequests.getValue(request.id).second
        val approval = other.approveLoginRequest(publicKey, request.id, request.phrase, secretKey)
        server.approved = buildJsonObject {
            put("status", "approved"); put("sealed_key", approval.sealed); put("user_id", a.id); put("email", typed)
        }
        assertEquals(LoginResult.CodeNeeded, repo.awaitDeviceLogin(request))
        server.approved = null
        assertEquals(CodeCheck.Confirmed, repo.confirmDeviceCode(repo.deviceCode.first { it != null }!!, approval.code))
    }

    @Test
    fun aSignInAnotherDeviceApprovedFindsTheKeyAfterALock() = phone().run {
        val (a, other, key) = server.addAccount(OLD, PASSWORD, secretKey = true)
        a.changeEmail(NEW)
        repo.setServer(home)
        approvedSignIn(a, other, OLD, key)
        until("adopted") { repo.state.value.email == NEW }
        repo.lock()
        repo.unlock(PASSWORD, null)
        assertEquals(key, repo.storedSecretKey())
    }

    /** The approving device sent no Secret Key: the one this phone keeps under the record's old address is still found. */
    @Test
    fun anApprovalWithoutASecretKeyKeepsTheOneOfTheOldAddress() = phone().run {
        val (a, other, key) = server.addAccount(OLD, PASSWORD, secretKey = true)
        signIn(server, OLD, PASSWORD, key)
        a.changeEmail(NEW)
        // No sync here since: a second sign-in with the new address, as a new account in the list.
        repo.addAccount()
        repo.setServer(home)
        approvedSignIn(a, other, NEW, null)
        assertEquals(1, store.get().accounts.size)
        assertEquals(setOf("$home|$NEW"), keysOf(store.get()))
        repo.lock()
        repo.unlock(PASSWORD, null)
    }

    @Test
    fun signingInWithTheNewAddressLeavesOneRecordAndTheProvenKey() = phone().run {
        val (a, account, key) = server.addAccount(OLD, PASSWORD, secretKey = true)
        signIn(server, OLD, PASSWORD, key)
        a.changeEmail(NEW)
        // The Secret Key was replaced on another device too: the one typed now is right, the one kept is not.
        val made = CoreSecurityCrypto(account).rewrap(a.bundle.toString(), PASSWORD, true, null, null)
        val now = made.secretKey!!
        a.bundle = AppJson.parseToJsonElement(made.bundleJson) as kotlinx.serialization.json.JsonObject
        repo.addAccount()
        server.requireTwoStep = true
        val step = signIn(server, NEW, PASSWORD, now) as LoginResult.TwoFactor
        repo.verifyTwoFactor(step.token, "totp", "123456", remember = true)
        val s = store.get()
        assertEquals(1, s.accounts.size)
        assertEquals(NEW, s.active!!.email)
        assertEquals(mapOf("$home|$NEW" to now), s.secretKeys)
        assertEquals("TOKEN", s.rememberTokens["$home|$NEW"])
        repo.lock()
        repo.unlock(PASSWORD, null)
    }

    @Test
    fun theSameAddressOnTwoServersKeepsBothKeys() {
        val second = FakeVaultServer(work)
        phone(second).run {
            val (a, _, one) = server.addAccount(OLD, PASSWORD, secretKey = true)
            val (_, _, two) = second.addAccount(OLD, PASSWORD, secretKey = true)
            signIn(server, OLD, PASSWORD, one)
            val first = repo.state.value.activeId
            repo.addAccount()
            signIn(second, OLD, PASSWORD, two)
            repo.switchAccount(first)
            a.changeEmail(NEW)
            repo.refreshIfStale()
            val s = store.get()
            assertEquals(NEW, s.active!!.email)
            assertEquals(mapOf("$home|$NEW" to one, "$work|$OLD" to two), s.secretKeys)
        }
    }

    @Test
    fun onlyALiveAnswerForTheUnlockedAccountMovesAnything() = phone().run {
        val (a, _, key) = server.addAccount(OLD, PASSWORD, secretKey = true)
        signIn(server, OLD, PASSWORD, key)
        repo.sync()
        // An answer that names no account: not taken for the one unlocked here.
        server.syncUser = buildJsonObject { put("email", NEW); put("name", "Alex") }
        a.revision++
        runCatching { repo.sync() }
        assertEquals(OLD, store.get().active!!.email)
        // One that names another account is refused as a whole.
        server.syncUser = buildJsonObject { put("id", "someone-else"); put("email", NEW) }
        a.revision++
        runCatching { repo.sync() }
        assertEquals(OLD, store.get().active!!.email)
        server.syncUser = null

        // Locked: a background refresh brings the answer, and the unlock page keeps the address it knows.
        a.changeEmail(NEW)
        repo.lock()
        repo.refreshAllCaches()
        assertEquals(OLD, store.get().active!!.email)
        assertEquals(setOf("$home|$OLD"), keysOf(store.get()))
        // Unlocked without the server: the copy of that refresh is shown and moves nothing.
        server.on = { _, _ -> throw java.io.IOException("offline") }
        repo.unlock(PASSWORD, null)
        until("offline") { repo.vault.value?.offline == true }
        assertEquals(OLD, store.get().active!!.email)
        // The server answers again.
        server.on = { _, _ -> }
        repo.sync()
        assertEquals(NEW, store.get().active!!.email)
        assertEquals(setOf("$home|$NEW"), keysOf(store.get()))
    }

    /** Another account in the list, unlocked too: its background refresh is a live answer for it. */
    @Test
    fun anUnlockedAccountInTheBackgroundAdoptsToo() {
        val second = FakeVaultServer(work)
        phone(second).run {
            val (a, _, one) = server.addAccount(OLD, PASSWORD, secretKey = true)
            second.addAccount("b@example.com", PASSWORD)
            signIn(server, OLD, PASSWORD, one)
            val first = repo.state.value.activeId
            repo.addAccount()
            signIn(second, "b@example.com", PASSWORD)
            a.changeEmail(NEW)
            repo.refreshAllCaches()
            assertEquals(NEW, store.get().accounts[first]!!.email)
            assertEquals(one, store.get().secretKey(home, NEW))
        }
    }

    /** Locked while the answer is being taken: the unlock page keeps the address it knows, and the next live answer brings the new one. */
    @Test
    fun aLockDuringTheSyncKeepsTheAddress() = phone().run {
        val (a, _, key) = server.addAccount(OLD, PASSWORD, secretKey = true)
        a.changeEmail(NEW)
        val gate = java.util.concurrent.CountDownLatch(1)
        // The first sync writes the key pins just before it keeps the answer.
        server.on = { m, p -> if (m == "PUT" && p == "/account/key-pins") gate.await() }
        coroutineScope {
            val signIn = launch { runCatching { signIn(server, OLD, PASSWORD, key) } }
            until("the answer is being taken") { server.count("PUT /account/key-pins") == 1 }
            val lock = launch { repo.lock() }
            delay(200)
            gate.countDown()
            signIn.join()
            lock.join()
        }
        assertEquals(OLD, store.get().active!!.email)
        assertEquals(setOf("$home|$OLD"), keysOf(store.get()))
        repo.unlock(PASSWORD, null)
        until("adopted") { store.get().active!!.email == NEW }
    }

    /** A key change starts with a sync when an earlier one is still open: that sync may move the address, and the new key belongs to the new one. */
    @Test
    fun aKeyChangeThatMeetsTheMoveKeepsTheNewKeyUnderTheNewAddress() = phone().run {
        val (a, _, _) = server.addAccount(OLD, PASSWORD)
        signIn(server, OLD, PASSWORD)
        repo.sync()
        store.update { it.addingPendingKey(home, OLD, PendingSecretKey("LOST", "nobody", System.currentTimeMillis())) }
        a.changeEmail(NEW)
        a.former.clear() // It was never confirmed: the old address does not sign in any more.
        val made = repo.changeMasterPassword(PASSWORD, PASSWORD, SecretKeyChoice.TurnOn, null)
        val s = store.get()
        assertEquals(NEW, s.active!!.email)
        assertEquals(made, s.secretKey(home, NEW))
        assertEquals(made, s.unsavedKey(s.activeId)!!.key)
        assertFalse(s.pendingSecretKeys.keys.any { it.endsWith(OLD) })
        assertTrue(FakeVaultServer.opens(a.bundle, PASSWORD, made))
    }

    @Test
    fun theAccountPageSaysWhereToChangeIt() {
        assertEquals("To change your email address, use the web vault.", EmailChangeText.WHERE)
        assertEquals("https://vault.example.com/settings/account", EmailChangeText.page("https://vault.example.com"))
        assertEquals("https://example.com/pass/settings/account", EmailChangeText.page("https://example.com/pass/"))
    }

    // -------------------------------------------- other people's addresses

    /** Someone else with keys of their own, as the server lists them. */
    private fun person(name: String): Triple<ServerAccount, SigningIdentity, JsonObject> {
        val (a, account, _) = server.addAccount("$name@old.example", PASSWORD)
        val identity = account.newSigningIdentity().identity
        return Triple(a, identity, AppJson.parseToJsonElement(identity.publicIdentityJson()).jsonObject)
    }

    private fun moveTo(identity: SigningIdentity, email: String) = AppJson.parseToJsonElement(identity.signEmailJson(email, 1u))

    private fun JsonObject.with(vararg more: Pair<String, JsonElement>) = JsonObject(this + more)

    private fun invitation(share: JsonElement, by: JsonElement) = buildJsonObject {
        put("vault_id", newId()); put("role", "read"); put("wrapped_key", "k"); put("meta", "m"); put("key_epoch", 0); put("share", share); put("invited_by", by)
    }

    /**
     * Bob knows Alice, who moved. A sync notes that before anyone's keys are checked: the stranger whom the server puts at
     * her new address, listed first, is a conflict. A copy a locked refresh left moves nothing.
     */
    @Test
    fun aSyncNotesTheSharersMovesBeforeItChecksAnyone() = phone().run {
        val (alice, aliceKeys, aliceRow) = person("alice")
        val (_, _, stranger) = person("stranger")
        val (bob, account, _) = server.addAccount(OLD, PASSWORD)
        bob.keyPins = account.sealKeyPins(pinSet(null, aliceRow.toString(), alice.email, true, 1), 1u)
        bob.keyPinsSeq = 1
        signIn(server, OLD, PASSWORD)
        repo.sync()
        repo.lock()
        val moved = "alice@new.example"
        bob.invitations += invitation(
            buildJsonObject { put("signature", "x"); put("signer", stranger.with("email" to JsonPrimitive(moved))); put("signer_deleted", false) }, JsonNull,
        )
        bob.invitations += invitation(JsonNull, aliceRow.with("id" to JsonPrimitive(alice.id), "email" to JsonPrimitive(moved), "name" to JsonPrimitive("Alice"), "email_statement" to moveTo(aliceKeys, moved)))
        bob.revision++
        repo.refreshAllCaches()
        server.on = { _, _ -> throw java.io.IOException("offline") }
        repo.unlock(PASSWORD, null)
        until("the refreshed copy is shown") { repo.vault.value?.let { it.offline && it.invitations.size == 2 } == true }
        assertTrue(repo.sharing.value.changed.isEmpty())

        server.on = { _, _ -> }
        repo.sync()
        val conflict = repo.sharing.value.changed.single()
        assertTrue(conflict.conflict)
        assertEquals(SignedSharing.text(stranger, "user_id"), conflict.userId)
        val pins = account.openKeyPins(bob.keyPins!!, bob.keyPinsSeq.toULong())
        assertEquals(moved, SignedSharing.text(SignedSharing.movedOf(SignedSharing.pinOf(pins, alice.id)), "email"))
    }

    /** The members of a vault that gets a new key: their moves are noted before the review, with no alarm. */
    @Test
    fun aKeyReplacementNotesTheMembersMovesBeforeTheReview() = phone().run {
        val (alice, aliceKeys, aliceRow) = person("alice")
        val (bob, account, _) = server.addAccount(OLD, PASSWORD)
        bob.keyPins = account.sealKeyPins(pinSet(null, aliceRow.toString(), alice.email, true, 1), 1u)
        bob.keyPinsSeq = 1
        val team = server.addVault(bob, account, "Team")
        signIn(server, OLD, PASSWORD)
        repo.sync()
        val moved = "alice@new.example"
        val own = AppJson.parseToJsonElement(account.openSigningIdentity(bob.identity.toString()).publicIdentityJson()).jsonObject
        bob.members[team] = listOf(
            own.with("role" to JsonPrimitive("owner"), "email" to JsonPrimitive(OLD), "email_statement" to JsonNull),
            aliceRow.with("role" to JsonPrimitive("read"), "email" to JsonPrimitive(moved), "email_statement" to moveTo(aliceKeys, moved)),
        )
        val member = repo.rotateVaultKeys(listOf(team)).reviews.single().members.single { it.userId == alice.id }
        assertEquals(PinState.Match, member.pin)
        assertEquals("alice@old.example", member.email)
        assertEquals(moved, member.usesNow)
        assertNull(member.listedEmail)
        assertTrue(repo.sharing.value.changed.isEmpty())
    }
}
