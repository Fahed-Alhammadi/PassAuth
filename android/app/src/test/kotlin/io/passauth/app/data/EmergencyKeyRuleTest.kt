package io.passauth.app.data

import io.passauth.core.Account
import io.passauth.core.SigningIdentity
import io.passauth.core.VaultKey
import io.passauth.core.pinSet
import io.passauth.core.rosterReview
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Which vaults an emergency contact gets, from the app's own repository to the key the contact opens: the real core, real
 * member lists and a server in memory that also lies ([SharingSession.judgeKey], docs/ARCHITECTURE.md "Signed sharing", step 7).
 */
class EmergencyKeyRuleTest {
    private val server = FakeVaultServer()
    private val phones = mutableListOf<TestPhone>()
    private lateinit var alice: ServerAccount
    private lateinit var keys: Account
    private lateinit var bob: ServerAccount
    private lateinit var bobsKeys: Account
    private lateinit var bobsIdentity: SigningIdentity

    /** The one access: Bob is Alice's contact. */
    private var status = "accepted"
    private var grantorKey: String? = null
    private var sealedKey: String? = null
    private var roster: String? = null
    private var rosterSeq = 0L
    private val wraps = linkedMapOf<String, Pair<String, Long>>()

    @After
    fun stop() = phones.forEach { it.stop() }

    private fun phone() = TestPhone(server).also { phones += it }

    private fun person(id: String, email: String, key: String) = buildJsonObject { put("id", id); put("email", email); put("name", ""); put("public_key", key) }

    private fun grant() = buildJsonObject {
        put("id", "g1"); put("status", status); put("wait_days", 7); put("created_at", 1); put("updated_at", 1)
        put("grantor", person(alice.id, alice.email, keys.publicKey()))
        put("grantee", person(bob.id, bob.email, bobsKeys.publicKey()))
        put("key_version", 2)
        put("grantor_key", grantorKey?.let(::JsonPrimitive) ?: JsonNull)
        // As the server sees it: Alice's own vaults without a wrap of the key in use.
        put("missing_vaults", JsonArray(alice.vaults.filter { v -> (alice.members[v.str("id")]?.size ?: 1) == 1 && wraps[v.str("id")]?.second != v.long("key_epoch") }.map { it.getValue("id") }))
    }

    private fun take(body: JsonObject) {
        for (w in body.getValue("vault_keys").jsonArray.map { it.jsonObject }) wraps[w.str("vault_id")] = w.str("wrapped_key") to w.long("key_epoch")
    }

    private fun answer(method: String, route: String, body: JsonObject): JsonElement? = when ("$method $route") {
        "GET /emergency-access" -> buildJsonObject {
            put("as_grantor", JsonArray(if (status == "gone") emptyList() else listOf(grant()))); put("as_grantee", JsonArray(emptyList()))
            put("roster", roster?.let(::JsonPrimitive) ?: JsonNull); put("roster_seq", rosterSeq)
        }
        "PUT /emergency-access/roster" -> {
            roster = body.str("roster")
            rosterSeq = body.long("seq")
            buildJsonObject { put("roster_seq", rosterSeq) }
        }
        "POST /emergency-access/g1/confirm" -> {
            take(body)
            sealedKey = body.str("sealed_key")
            grantorKey = body.str("grantor_key")
            status = "confirmed"
            grant()
        }
        "PUT /emergency-access/g1/vault-keys" -> {
            take(body)
            grant()
        }
        "DELETE /emergency-access/g1" -> {
            status = "gone"
            buildJsonObject { put("rotation_pending", JsonArray(wraps.keys.map(::JsonPrimitive))) }
        }
        else -> null
    }

    /** Alice, signed in on a phone (her signing identity exists), with the vault "Family" besides her own; Bob, known to her. */
    private suspend fun TestPhone.start(): String {
        server.features = listOf(Emergency.FEATURE, Emergency.KEYS_FEATURE)
        server.more = ::answer
        val (a, account, _) = server.addAccount("alice@example.com", PASSWORD)
        val (b, other, _) = server.addAccount("bob@example.com", PASSWORD)
        alice = a
        keys = account
        bob = b
        bobsKeys = other
        val made = other.newSigningIdentity()
        bobsIdentity = made.identity
        a.keyPins = account.sealKeyPins(pinSet(null, bobsIdentity.publicIdentityJson(), "bob@example.com", true, 1), 1u)
        a.keyPinsSeq = 1
        val family = server.addVault(a, account, "Family")
        asked(family, false)
        signIn(server, "alice@example.com", PASSWORD)
        synced()
        assertEquals(2, repo.vault.value!!.vaults.size)
        return family
    }

    private fun row(vault: String) = alice.vaults.first { it.str("id") == vault }

    private fun asked(vault: String, newKey: Boolean) = change(vault, "rotation_pending" to JsonPrimitive(if (newKey) 1 else 0))

    private fun change(vault: String, vararg more: Pair<String, JsonElement>) = synchronized(server) {
        val at = alice.vaults.indexOfFirst { it.str("id") == vault }
        alice.vaults[at] = JsonObject(alice.vaults[at] + more)
        alice.revision++
        alice.seq++
    }

    private fun open(vault: String): VaultKey = row(vault).let { keys.openVaultKey(vault, it.str("wrapped_key"), "account", it.long("key_epoch").toULong(), true) }

    private fun identity() = keys.openSigningIdentity(alice.identity.toString())

    private fun rows(withBob: Boolean): List<JsonObject> = listOfNotNull(
        JsonObject(AppJson.parseToJsonElement(identity().publicIdentityJson()).jsonObject + mapOf("role" to JsonPrimitive("owner"), "email" to JsonPrimitive(alice.email))),
        JsonObject(AppJson.parseToJsonElement(bobsIdentity.publicIdentityJson()).jsonObject + mapOf("role" to JsonPrimitive("write"), "email" to JsonPrimitive(bob.email))).takeIf { withBob },
    )

    /** The next member list of [vault], signed by Alice in the web vault. */
    private fun sign(vault: String, key: VaultKey, epoch: Long, members: List<JsonObject>) {
        val me = identity()
        val before = alice.rosters[vault].orEmpty()
        val list = JsonArray(members).toString()
        val digest = SignedSharing.text(SignedSharing.obj(rosterReview(vault, before.lastOrNull(), me.publicIdentityJson(), list, null)), "digest")!!
        alice.rosters[vault] = before + me.signRoster(key, vault, before.lastOrNull(), epoch.toULong(), list, digest)
    }

    /** In the web vault: [vault] shared with Bob. */
    private fun share(vault: String) = synchronized(server) {
        sign(vault, open(vault), row(vault).long("key_epoch"), rows(withBob = true))
        alice.members[vault] = rows(withBob = true)
        change(vault)
    }

    /** In the web vault: a new key for Alice alone (Bob, if he was there, is out). */
    private fun rekey(vault: String, signed: Boolean = true) = synchronized(server) {
        val old = open(vault)
        val made = keys.newVaultKey(vault)
        val epoch = row(vault).long("key_epoch") + 1
        if (signed) sign(vault, made.key, epoch, rows(withBob = false))
        alice.members[vault] = rows(withBob = false)
        change(
            vault, "wrapped_key" to JsonPrimitive(made.key.wrapFor(keys, vault)), "key_epoch" to JsonPrimitive(epoch),
            "meta" to JsonPrimitive(made.key.encryptMeta(vault, old.decryptMeta(vault, row(vault).str("meta")))), "rotation_pending" to JsonPrimitive(0),
        )
    }

    /** Bob leaves; the key he knows stays, and the server says nothing about it. */
    private fun leaves(vault: String) = synchronized(server) {
        alice.members[vault] = rows(withBob = false)
        change(vault)
    }

    private suspend fun TestPhone.synced() {
        repo.sync()
        assertEquals("every vault passed its checks", emptyList<String>(), repo.sharing.value.refused.map { it.name + ": " + it.reason })
    }

    private suspend fun TestPhone.confirm() = repo.emergency.confirmContact(repo.emergency.listGrants().asGrantor.single())

    private suspend fun refused(text: String, block: suspend () -> Unit) {
        try {
            block()
        } catch (e: Exception) {
            assertEquals(text, e.message)
            return
        }
        fail("went through, expected: $text")
    }

    /** What the contact can open: the wrap of [vault] is the key in use. */
    private fun contactOpens(vault: String): Boolean {
        val (wrapped, epoch) = wraps[vault] ?: return false
        if (epoch != row(vault).long("key_epoch")) return false
        return bobsKeys.openSealedEmergencyKey(alice.id, "g1", sealedKey!!).openVaultKey(vault, wrapped).keyId(vault) == open(vault).keyId(vault)
    }

    private fun own() = alice.vaults.first().str("id")
    private val needsNewKey = Emergency.needsNewKeyText(listOf("Family"))

    // ------------------------------------------------------------------ tests

    /** The reported fault: shared, everyone removed, and the contact can be confirmed and opens the vault. Also on a new phone. */
    @Test
    fun aVaultSharedBeforeGoesToTheContactOnceEveryoneIsOut() = phone().run {
        val family = start()
        share(family)
        synced()
        refused(EmergencyClient.NOT_CHECKED) {
            // The server asks for a vault it lists others in.
            val g = repo.emergency.listGrants().asGrantor.single()
            server.more = { m, r, b -> answer(m, r, b)?.let { if ("$m $r" == "GET /emergency-access") JsonObject(it.jsonObject + ("as_grantor" to JsonArray(listOf(JsonObject(grant() + ("missing_vaults" to JsonArray(listOf(JsonPrimitive(family))))))))) else it } }
            repo.emergency.confirmContact(g)
        }
        server.more = ::answer
        rekey(family)
        synced()
        confirm()
        assertTrue(contactOpens(family) && contactOpens(own()))
        // The same on a phone that never saw the vault shared.
        status = "accepted"
        grantorKey = null
        wraps.clear()
        phone().run {
            signIn(server, "alice@example.com", PASSWORD)
            synced()
            confirm()
            assertTrue(contactOpens(family) && contactOpens(own()))
        }
    }

    /** Left without a new key: refused by name, the page offers a new key although the server doesn't ask, and then it works. */
    @Test
    fun aVaultSomeoneLeftIsRefusedByNameUntilItHasANewKey() = phone().run {
        val family = start()
        share(family)
        synced()
        leaves(family)
        synced()
        fun offered() = repo.vault.value!!.vaults.filter { it.rotationPending }.map { it.name }
        assertEquals(emptyList<String>(), offered())
        refused(needsNewKey) { confirm() }
        assertTrue(wraps.isEmpty())
        assertEquals(listOf("Family"), offered())
        // Still after a sync, which knows nothing about it.
        synced()
        assertEquals(listOf("Family"), offered())
        // "Replace keys": the list still names Bob, so the user checks it first.
        val review = repo.rotateVaultKeys(listOf(family)).reviews.single()
        assertEquals(listOf(bob.id), review.missing.map { it.userId })
        assertEquals(1, repo.rotateVaultKeys(listOf(family), approvals = mapOf(family to ReviewApproval(review.digest, setOf(bob.id)))).rotated)
        assertEquals(emptyList<String>(), offered())
        confirm()
        assertTrue(contactOpens(family) && contactOpens(own()))
    }

    /** A contact confirmed before the vault was shared gets it back by itself; meanwhile the notice names it and the others go on. */
    @Test
    fun aConfirmedContactGetsTheVaultBackAtTheNextFill() = phone().run {
        val family = start()
        confirm()
        assertTrue(contactOpens(family))
        share(family)
        synced()
        wraps.clear()
        leaves(family)
        synced()
        repo.emergency.fillEmergencyKeys()
        assertEquals("one vault it can't give doesn't stop the other", setOf(own()), wraps.keys.toSet())
        assertEquals(Emergency.leftOutText(listOf("Family"), emptyList()), repo.emergencyNotice.value)
        rekey(family)
        synced()
        repo.emergency.fillEmergencyKeys()
        assertTrue(contactOpens(family))
        assertNull(repo.emergencyNotice.value)
    }

    /** The history can't be fetched: a connection error, nothing kept of it, and it works the next time. */
    @Test
    fun aFailedRequestForTheHistoryIsAConnectionErrorAndIsTriedAgain() = phone().run {
        val family = start()
        share(family)
        rekey(family)
        synced()
        server.on = { _, path -> if ("/rosters" in path) throw java.io.IOException("offline") }
        refused(UNREACHABLE) { confirm() }
        assertTrue(wraps.isEmpty())
        // A list the user doesn't have to do anything about: no new key is asked for.
        assertFalse(repo.vault.value!!.vaults.any { it.rotationPending })
        server.on = { _, _ -> }
        confirm()
        assertTrue(contactOpens(family))
    }

    /** The vault is shared, or gets another key, while the server is asked: the key looked at before is never wrapped. */
    @Test
    fun aVaultThatChangesDuringTheQuestionsIsNeverWrappedWithTheOldKey() {
        for (at in listOf("/rosters?", "/members")) for (shared in listOf(true, false)) {
            alone()
            phone().run {
                val family = start()
                share(family)
                rekey(family)
                synced()
                val once = AtomicBoolean()
                server.on = { method, path ->
                    if (method == "GET" && path.startsWith("/vaults/$family") && at in path && once.compareAndSet(false, true)) {
                        if (shared) share(family) else rekey(family)
                        runBlocking { withContext(main) { repo.sync() } }
                    }
                }
                val sent = mutableListOf<JsonObject>()
                server.more = { m, r, b -> if (r.endsWith("/confirm")) sent += b; answer(m, r, b) }
                if (shared) {
                    // The server stops asking for it once it is shared, so only the other vault goes out.
                    confirm()
                    assertFalse("$at", family in wraps)
                } else {
                    confirm()
                    assertTrue("$at", contactOpens(family))
                }
                val body = sent.single()
                assertTrue(body.getValue("vault_keys").jsonArray.none { it.jsonObject.str("vault_id") == family && it.jsonObject.long("key_epoch") != row(family).long("key_epoch") })
            }
        }
    }

    private fun alone() {
        status = "accepted"
        grantorKey = null
        sealedKey = null
        roster = null
        rosterSeq = 0
        wraps.clear()
        server.on = { _, _ -> }
        server.accounts.clear()
    }

    /** Removing a contact: a new key for a vault shared before too, also when its history can't be fetched; the rest by name. */
    @Test
    fun removingAContactReplacesTheKeyOfAVaultSharedBefore() = phone().run {
        val family = start()
        share(family)
        rekey(family)
        synced()
        confirm()
        val before = listOf(own(), family).associateWith { row(it).long("key_epoch") }
        server.on = { _, path -> if ("/rosters" in path) throw java.io.IOException("offline") }
        assertEquals(Removal(2), repo.emergency.removeContact(repo.emergency.listGrants().asGrantor.single()))
        for ((id, epoch) in before) assertEquals(epoch + 1, row(id).long("key_epoch"))
    }

    /** The answer to the key replacement gets lost: the vault has its new key, and a sync shows it. Without one it can't be told; one that never arrived is named. */
    @Test
    fun removingAContactWhenTheAnswerAboutTheNewKeyGetsLost() {
        for (how in listOf("lost", "failed", "offline since", "never arrived")) {
            alone()
            phone().run {
                val family = start()
                confirm()
                val before = listOf(own(), family).associateWith { row(it).long("key_epoch") }
                val route = "/vaults/$family/rotate"
                var out = false
                server.on = { _, p -> if (out || (how == "never arrived" && p == route)) throw java.io.IOException("offline") }
                server.after = { _, p -> if (p == route && how != "failed") { out = how == "offline since"; throw java.io.IOException("lost") } }
                server.refuseAfter = { if (it == route && how == "failed") Refusal(502, "bad_gateway") else null }
                val r = repo.emergency.removeContact(repo.emergency.listGrants().asGrantor.single())
                server.on = { _, _ -> }
                server.after = { _, _ -> }
                server.refuseAfter = { null }
                val expected = when (how) {
                    "offline since" -> Removal(1, unclear = listOf("Family"))
                    "never arrived" -> Removal(1, listOf("Family"))
                    else -> Removal(2)
                }
                assertEquals(how, expected, r)
                assertEquals(how, before.getValue(family) + (if (how == "never arrived") 0 else 1), row(family).long("key_epoch"))
                synced()
                assertFalse(how, repo.vault.value!!.vaults.any { it.rotationPending })
            }
        }
    }

    @Test
    fun removingAContactNamesAVaultWhoseListStillNamesSomeone() = phone().run {
        val family = start()
        confirm()
        share(family)
        synced()
        leaves(family)
        synced()
        // It needs the user's look at the list first; the other vault gets its key.
        assertEquals(Removal(1, listOf("Family")), repo.emergency.removeContact(repo.emergency.listGrants().asGrantor.single()))
    }

    /**
     * A vault from before signed lists, with Bob in it, gets a new key here: sealed to him, with the first list. The server
     * takes it and says it failed, then hides Bob and the list. The key counts as given, also after locking.
     */
    @Test
    fun aKeyReplacementWhoseAnswerSaysItFailedIsRemembered() = phone().run {
        val family = start()
        alice.members[family] = rows(withBob = true)
        val review = repo.rotateVaultKeys(listOf(family)).reviews.single()
        val epoch = row(family).long("key_epoch")
        server.refuseAfter = { path ->
            if (path != "/vaults/$family/rotate") null
            else {
                // Now the lie: nobody else is there, and there never was a list.
                alice.members[family] = rows(withBob = false)
                alice.rosters -= family
                Refusal(500, "internal")
            }
        }
        // The sync after it shows the very key this phone made, so it isn't said to have failed.
        assertEquals(1, repo.rotateVaultKeys(listOf(family), approvals = mapOf(family to ReviewApproval(review.digest, emptySet(), review.emailsToPin()))).rotated)
        server.refuseAfter = { null }
        assertEquals("the server took it", epoch + 1, row(family).long("key_epoch"))
        val sealed = alice.rotations.last().getValue("keys").jsonArray.map { it.jsonObject }.single { it.str("user_id") == bob.id }
        assertEquals(open(family).keyId(family), bobsKeys.openVaultKey(family, sealed.str("wrapped_key"), "sealed", (epoch + 1).toULong(), false).keyId(family))
        change(family)
        synced()
        refused(needsNewKey) { confirm() }
        repo.lock()
        repo.unlock(PASSWORD, null)
        synced()
        refused(needsNewKey) { confirm() }
        assertTrue(wraps.isEmpty())
        assertEquals(1, repo.rotateVaultKeys(listOf(family)).rotated)
        confirm()
        assertTrue(contactOpens(family) && contactOpens(own()))
    }

    // ------------------------------------------------------------ a server that lies

    /** What the server has of one vault, to be mixed with a later state. */
    private class State(val row: JsonObject, val lists: List<String>)

    private fun state(vault: String) = State(row(vault), alice.rosters[vault].orEmpty())

    /** The server's state of [vault] is [s] from now on, and it lists Alice alone. */
    private fun serve(vault: String, s: State) = synchronized(server) {
        alice.vaults[alice.vaults.indexOfFirst { it.str("id") == vault }] = s.row
        if (s.lists.isEmpty()) alice.rosters -= vault else alice.rosters[vault] = s.lists
        alice.members[vault] = rows(withBob = false)
        change(vault)
    }

    /** Asked for [vault] alone: refused, and no key of it left the phone. */
    private suspend fun TestPhone.neverGiven(what: String, vault: String) {
        runCatching { repo.sync() }
        val asks = JsonObject(grant() + ("missing_vaults" to JsonArray(listOf(JsonPrimitive(vault)))))
        val sent = mutableListOf<JsonObject>()
        server.more = { m, r, b ->
            if (r.endsWith("/confirm") || r.endsWith("/vault-keys")) sent += b
            answer(m, r, b)?.let { if ("$m $r" == "GET /emergency-access") JsonObject(it.jsonObject + ("as_grantor" to JsonArray(listOf(asks)))) else it }
        }
        val done = runCatching { repo.emergency.confirmContact(repo.emergency.listGrants().asGrantor.single()) }
        server.more = ::answer
        assertTrue("$what: ${done.exceptionOrNull()}", done.exceptionOrNull() is UserException)
        assertTrue(what, sent.isEmpty() && wraps.isEmpty() && status == "accepted")
    }

    /** The same on a phone that never saw the account: all it has is the sealed list of known keys. */
    private suspend fun neverGivenOnANewPhone(what: String, vault: String) = phone().run {
        signIn(server, "alice@example.com", PASSWORD)
        neverGiven("$what, new phone", vault)
    }

    /** Any mix of the states from before and after Bob was removed with a new key, on the phone that knows both and on a new one. */
    @Test
    fun aLyingServerGetsNothingForAnyMixOfOldAndNew() {
        val lies = linkedMapOf<String, (State, State) -> State>(
            "old state" to { old, _ -> old },
            "old key, new list" to { old, now -> State(JsonObject(old.row + ("key_epoch" to now.row.getValue("key_epoch"))), now.lists) },
            "new key, old list" to { old, now -> State(now.row, old.lists) },
            "old state, no list" to { old, _ -> State(old.row, emptyList()) },
            "old key as the new one, no list" to { old, now -> State(JsonObject(old.row + ("key_epoch" to now.row.getValue("key_epoch"))), emptyList()) },
            "new key, no list" to { _, now -> State(now.row, emptyList()) },
            "history cut" to { _, now -> State(now.row, now.lists.drop(1)) },
        )
        for ((name, lie) in lies) {
            alone()
            phone().run {
                val family = start()
                share(family)
                synced()
                val old = state(family)
                rekey(family)
                synced()
                serve(family, lie(old, state(family)))
                neverGiven(name, family)
                neverGivenOnANewPhone(name, family)
            }
        }
    }

    /** Lists Alice didn't sign as the only owner: another owner, the admin's, one with Bob cut out, one without a signature. */
    @Test
    fun aLyingServerGetsNothingForAListAliceDidntSign() {
        for (name in listOf("foreign owner", "signed by the admin", "cut out", "no signature", "after a foreign one")) {
            alone()
            phone().run {
                val family = start()
                val key = open(family)
                fun list(by: SigningIdentity, aliceIs: String, bobIs: String, before: String? = null): String {
                    val members = JsonArray(rows(withBob = true).zip(listOf(aliceIs, bobIs)) { m, role -> JsonObject(m + ("role" to JsonPrimitive(role))) }).toString()
                    val digest = SignedSharing.text(SignedSharing.obj(rosterReview(family, before, by.publicIdentityJson(), members, null)), "digest")!!
                    return by.signRoster(key, family, before, 0u, members, digest)
                }
                fun edited(list: String, vararg change: Pair<String, JsonElement>): String {
                    val o = AppJson.parseToJsonElement(list).jsonObject
                    val me = o.getValue("members").jsonArray.filter { it.jsonObject.str("user_id") == alice.id }
                    return JsonObject(o + ("members" to JsonArray(me)) + change).toString()
                }
                val both = list(identity(), "owner", "admin")
                val foreign = list(bobsIdentity, "admin", "owner")
                serve(family, State(row(family), when (name) {
                    "foreign owner" -> listOf(foreign)
                    "signed by the admin" -> listOf(both, list(bobsIdentity, "owner", "admin", both))
                    "cut out" -> listOf(edited(both))
                    "no signature" -> listOf(edited(both, "signature" to JsonPrimitive("")))
                    else -> listOf(foreign, edited(both, "version" to JsonPrimitive(2)))
                }))
                neverGiven(name, family)
                neverGivenOnANewPhone(name, family)
            }
        }
    }

    /** The history of another vault, in another order or cut only when it is asked for: not checked, and asked for again. */
    @Test
    fun aHistoryThatIsntThisVaultsIsNoProof() = phone().run {
        val family = start()
        share(family)
        rekey(family)
        val other = server.addVault(alice, keys, "Club")
        asked(other, false)
        share(other)
        rekey(other)
        synced()
        val real = alice.rosters.getValue(family)
        for (lie in listOf(alice.rosters.getValue(other), real.reversed(), real.drop(1), emptyList())) {
            alice.rosters[family] = lie
            refused(EmergencyClient.NOT_CHECKED) {
                // The members answer stays as it was: only the history lies.
                server.more = { m, r, b ->
                    if ("$m $r" == "GET /vaults/$family/members") buildJsonObject {
                        put("members", JsonArray(rows(withBob = false))); put("key_epoch", 1); put("member_roster", real.last()); put("member_roster_seq", real.size)
                    } else answer(m, r, b)
                }
                confirm()
            }
            assertTrue(wraps.isEmpty())
        }
        server.more = ::answer
        alice.rosters[family] = real
        confirm()
        assertTrue(contactOpens(family) && contactOpens(other))
    }

    /** Shared again, or given a new key, after the last answer was made and before the key is wrapped; this phone hears of it. */
    @Test
    fun aVaultSharedBetweenTheAnswerAndTheWrapIsntGiven() {
        for (shared in listOf(true, false)) {
            alone()
            phone().run {
                val family = start()
                share(family)
                rekey(family)
                synced()
                val old = row(family).long("key_epoch")
                val sent = mutableListOf<JsonObject>()
                server.more = { m, r, b -> if (r.endsWith("/confirm")) sent += b; answer(m, r, b) }
                val once = AtomicBoolean()
                server.after = { method, path ->
                    if (method == "GET" && path == "/vaults/$family/members" && once.compareAndSet(false, true)) {
                        if (shared) share(family) else rekey(family)
                        runBlocking { withContext(main) { repo.sync() } }
                    }
                }
                runCatching { confirm() }
                server.after = { _, _ -> }
                assertTrue(once.get())
                assertTrue(sent.flatMap { it.getValue("vault_keys").jsonArray }.none { it.jsonObject.str("vault_id") == family && it.jsonObject.long("key_epoch") == old })
                assertEquals(!shared, family in wraps)
            }
        }
    }

    /**
     * The server sent an older list of known keys, or lists another identity: nothing is given. A lock and an unlock from
     * the copy on the phone, with the server silent about the sync, don't change that; nor is any key given before a sync.
     */
    @Test
    fun nothingIsGivenWithoutASyncThisPhoneCanTrust() = phone().run {
        val family = start()
        confirm()
        wraps.clear()
        status = "accepted"
        grantorKey = null
        val pins = alice.keyPins to alice.keyPinsSeq
        alice.keyPins = null
        alice.keyPinsSeq = 0
        alice.revision++
        neverGiven("older pins", family)
        suspend fun unlockedFromTheCopy() {
            repo.lock()
            server.on = { _, path -> if (path.startsWith("/sync")) throw java.io.IOException("no answer") }
            repo.unlock(PASSWORD, null)
            assertEquals(2, repo.vault.value!!.vaults.size)
        }
        unlockedFromTheCopy()
        neverGiven("older pins, then no sync", family)
        assertNull("nothing is claimed before the server answered", repo.emergencyNotice.value)
        alice.keyPins = pins.first
        alice.keyPinsSeq = pins.second
        neverGiven("no sync yet", family)
        server.on = { _, _ -> }
        synced()
        // Another identity: sharing is paused.
        val mine = alice.identity
        alice.identity = AppJson.parseToJsonElement(bobsKeys.newSigningIdentity().recordJson)
        alice.revision++
        neverGiven("paused", family)
        alice.identity = mine
        alice.revision++
        synced()
        confirm()
        assertTrue(contactOpens(family) && contactOpens(own()))
    }

    /** After an unlock from the copy on the phone, a confirmed contact gets missing keys once the server answered. */
    @Test
    fun anUnlockFromTheCopyOnThePhoneFillsAfterTheFirstSync() = phone().run {
        val family = start()
        confirm()
        repo.lock()
        wraps.clear()
        server.on = { _, path -> if (path.startsWith("/sync")) throw java.io.IOException("no answer") }
        repo.unlock(PASSWORD, null)
        runCatching { repo.sync() }
        assertNull(repo.emergencyNotice.value)
        assertTrue(wraps.isEmpty())
        server.on = { _, _ -> }
        repo.sync()
        until("the contact has the keys again") { family in wraps && own() in wraps }
        assertNull(repo.emergencyNotice.value)
    }

    /** Locked meanwhile: no key, and no notice with a vault's name afterwards. */
    @Test
    fun aLockDuringAFillLeavesNoNotice() = phone().run {
        val family = start()
        confirm()
        share(family)
        synced()
        leaves(family)
        synced()
        wraps.clear()
        val once = AtomicBoolean()
        server.on = { _, path -> if (path.startsWith("/vaults/$family/members") && once.compareAndSet(false, true)) runBlocking { withContext(main) { repo.lock() } } }
        runCatching { repo.emergency.fillEmergencyKeys() }
        assertTrue(once.get())
        assertNull(repo.emergencyNotice.value)
        assertFalse(family in wraps)
    }

    // ------------------------------------------------- with changes that wait on this phone

    /** Items in both vaults, edited without a connection. */
    private suspend fun TestPhone.editsOffline(vararg vaults: String): List<String> {
        val ids = vaults.map { v -> io.passauth.core.newId().also { server.elsewhere(alice, keys, it, login("In $v", "old"), to = v) } }
        synced()
        repo.networkAvailable = { false }
        for (id in ids) repo.vault.value!!.get(id)!!.let { e -> repo.updateItem(e, e.item.copy(login = e.item.login!!.copy(password = "mine"))) }
        assertEquals(ids.size, repo.vault.value!!.changes.waiting)
        return ids
    }

    private suspend fun TestPhone.sent(ids: List<String>) {
        until("sent, and nothing asked: ${repo.vault.value!!.changes}") { repo.vault.value!!.changes.changes.isEmpty() }
        for (id in ids) {
            val row = alice.items.getValue(id)
            // Opens with the key in use, whatever key there was when it was typed.
            val item = open(row.str("vault_id")).decryptItem(io.passauth.core.EncryptedItem(id, row.str("vault_id"), row.str("item_key"), row.str("data")))
            assertEquals("mine", ItemCodec.decode(item).login!!.password)
        }
    }

    /** The contact's missing keys are added while the changes made offline are sent, also when an answer of either gets lost. */
    @Test
    fun aFillWhileOfflineChangesAreSent() {
        for (lost in listOf(null, "/items", "/vault-keys")) {
            alone()
            phone().run {
                val family = start()
                share(family)
                rekey(family)
                synced()
                confirm()
                val ids = editsOffline(own(), family, own(), family)
                val club = server.addVault(alice, keys, "Club")
                asked(club, false)
                share(club)
                rekey(club)
                wraps.clear()
                repo.networkAvailable = { true }
                val once = AtomicBoolean()
                server.after = { m, p -> if (m == "PUT" && lost != null && lost in p && once.compareAndSet(false, true)) throw java.io.IOException("lost") }
                repo.sync()
                until("$lost: the contact has every key") { contactOpens(club) && contactOpens(family) && contactOpens(own()) }
                assertEquals(lost != null, once.get())
                server.after = { _, _ -> }
                synced()
                sent(ids)
                assertNull(repo.emergencyNotice.value)
            }
        }
    }

    /** Removing a contact right after the connection is back: every vault gets a new key first, and what was typed goes under it. */
    @Test
    fun removingAContactWithOfflineChangesWaiting() = phone().run {
        val family = start()
        confirm()
        val ids = editsOffline(own(), family)
        repo.networkAvailable = { true }
        val before = listOf(own(), family).associateWith { open(it).keyId(it) }
        assertEquals(Removal(2), repo.emergency.removeContact(repo.emergency.listGrants().asGrantor.single()))
        synced()
        sent(ids)
        for ((id, key) in before) assertFalse(key == open(id).keyId(id))
    }

    /** A key sealed to Bob in a replacement that seemed to fail stays known as his while waiting changes are sent; the next one is another key. */
    @Test
    fun aGivenKeyStaysKnownWhileOfflineChangesAreSent() = phone().run {
        val family = start()
        alice.members[family] = rows(withBob = true)
        val review = repo.rotateVaultKeys(listOf(family)).reviews.single()
        val ids = editsOffline(family)
        repo.networkAvailable = { true }
        server.after = { _, p ->
            if (p == "/vaults/$family/rotate") {
                // The lie starts with the lost answer: Bob and the list were never there.
                alice.members[family] = rows(withBob = false)
                alice.rosters -= family
                throw java.io.IOException("lost")
            }
        }
        assertEquals(1, repo.rotateVaultKeys(listOf(family), approvals = mapOf(family to ReviewApproval(review.digest, emptySet(), review.emailsToPin()))).rotated)
        server.after = { _, _ -> }
        val bobs = open(family).keyId(family)
        synced()
        sent(ids)
        refused(needsNewKey) { confirm() }
        assertEquals(1, repo.rotateVaultKeys(listOf(family)).rotated)
        assertFalse(bobs == open(family).keyId(family))
        confirm()
        assertTrue(contactOpens(family) && contactOpens(own()))
    }

    private companion object {
        const val PASSWORD = "correct horse battery staple"
    }
}
