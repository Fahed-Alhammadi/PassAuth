package io.passauth.app.data

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Send ([Sends], [SendActions]): the owner-side cases of the web vault's `sends.test.ts`, and the requests against a fake server and the real core. */
class SendsTest {
    private val id = "AbCdEfGhIjKlMnOpQrSt_-"
    private val key = "k".repeat(40) + "_-A"

    @Test
    fun buildsTheLinkWithTheKeyAfterTheHash() {
        assertEquals("https://vault.example.com/send/$id#$key", Sends.link("https://vault.example.com", id, key))
        assertEquals("https://vault.example.com/send/$id#$key", Sends.link("https://vault.example.com/", id, key))
    }

    @Test
    fun hidesTheKeyWhenTheLinkIsShownNeverAnythingBeforeIt() {
        val link = Sends.link("https://vault.example.com", id, key)
        val masked = Sends.maskedLink(link)
        assertTrue(masked.startsWith("https://vault.example.com/send/$id#"))
        assertFalse(masked.contains(key))
        assertFalse(masked.contains(key.take(4)))
        assertEquals("https://vault.example.com/send/x", Sends.maskedLink("https://vault.example.com/send/x"))
    }

    /** What the server limits: version byte, 24-byte nonce, the text and 16-byte tag (one marker byte more in v2), in unpadded base64url. */
    private fun encryptedFieldLength(plainBytes: Int, v2: Boolean = false): Int =
        Math.ceil((1 + 24 + plainBytes + 16 + (if (v2) 1 else 0)) * 4 / 3.0).toInt()

    @Test
    fun measuresTextInBytes() {
        assertEquals(6, Sends.utf8Length("héllo"))
    }

    @Test
    fun knowsTheMostTextThatFits() {
        val max = Sends.maxTextBytes(Sends.DEFAULT_MAX_BYTES)
        assertTrue(encryptedFieldLength(max, v2 = true) <= Sends.DEFAULT_MAX_BYTES)
        assertTrue(encryptedFieldLength(max + 1, v2 = true) > Sends.DEFAULT_MAX_BYTES)
        assertEquals(0, Sends.maxTextBytes(10))
    }

    @Test
    fun readsTheLimitsFromApiConfigElseTheServersDefaults() {
        assertEquals(Sends.Limits(7, 2048), Sends.limits(AppJson.parseToJsonElement("""{"send_max_days":7,"send_max_bytes":2048}""")))
        assertEquals(Sends.Limits(30, Sends.DEFAULT_MAX_BYTES), Sends.limits(null))
        assertEquals(Sends.Limits(30, Sends.DEFAULT_MAX_BYTES), Sends.limits(AppJson.parseToJsonElement("""{"send_max_days":0,"send_max_bytes":"x"}""")))
    }

    @Test
    fun offersWhatTheServerAllowsAndItsLimit() {
        assertEquals(listOf("1 hour", "1 day", "2 days", "3 days", "7 days", "14 days", "30 days"), Sends.durationChoices(30).map { it.second })
        assertEquals(listOf("1 hour", "1 day", "2 days", "3 days", "7 days", "10 days"), Sends.durationChoices(10).map { it.second })
        assertEquals(listOf("1 hour", "1 day"), Sends.durationChoices(1).map { it.second })
        assertEquals(365 * 86400L to "365 days", Sends.durationChoices(365).last())
    }

    @Test
    fun deletesAfter7DaysByDefaultOrSoonerWhenTheServerSaysSo() {
        assertEquals(7 * 86400L, Sends.defaultDeletion(30))
        assertEquals(3 * 86400L, Sends.defaultDeletion(3))
    }

    private val raw = """{"id":"$id","path":"/send/$id","kind":"text","name":"enc-name","owner_key":"wrapped","size":100,"has_password":true,
        "access_salt":"sendpw-v1${'$'}m=131072,t=3,p=1${'$'}abc","max_views":5,"views":2,"expires_at":2000,"delete_at":3000,"disabled":false,
        "hide_email":true,"available":true,"created_at":100,"updated_at":200}"""

    @Test
    fun readsTheOwnersSends() {
        val s = Sends.read(AppJson.parseToJsonElement(raw))!!
        assertEquals(id, s.id)
        assertEquals("enc-name", s.name)
        assertEquals("wrapped", s.ownerKey)
        assertTrue(s.hasPassword)
        assertEquals(5L, s.maxViews)
        assertEquals(2L, s.views)
        assertEquals(2000L, s.expiresAt)
        assertEquals(3000L, s.deleteAt)
        assertTrue(s.hideEmail)
        assertNull(s.data)
        val withData = raw.replace("\"kind\"", "\"data\":\"enc-text\",\"kind\"")
        assertEquals("enc-text", Sends.read(AppJson.parseToJsonElement(withData))!!.data)
        assertEquals(1, Sends.readList(AppJson.parseToJsonElement("""{"sends":[$raw,{"id":"x"},null]}""")).size)
        assertEquals(emptyList<OwnedSend>(), Sends.readList(AppJson.parseToJsonElement("{}")))
    }

    @Test
    fun saysWhetherTheyCanBeOpened() {
        val s = Sends.read(AppJson.parseToJsonElement(raw))!!
        assertEquals(SendState.Available, Sends.state(s, 1000))
        assertEquals(SendState.Disabled, Sends.state(s.copy(disabled = true), 1000))
        assertEquals(SendState.Expired, Sends.state(s, 2000))
        assertEquals(SendState.UsedUp, Sends.state(s.copy(views = 5), 1000))
        assertEquals(SendState.Deleted, Sends.state(s, 3000))
        assertEquals(SendState.Unavailable, Sends.state(s.copy(available = false), 1000))
        assertEquals("Active", SendState.Available.label)
        assertEquals("Turned off", SendState.Disabled.label)
    }

    @Test
    fun countsViews() {
        assertEquals("Not opened yet", Sends.viewsText(0, null))
        assertEquals("Opened 1 time", Sends.viewsText(1, null))
        assertEquals("Opened 2 of 5 times", Sends.viewsText(2, 5))
        assertEquals("Opened 0 of 1 time", Sends.viewsText(0, 1))
    }

    private fun obj(vararg p: Pair<String, JsonElement>) = JsonObject(mapOf(*p))

    @Test
    fun sendsOnlyWhatChanged() {
        assertEquals(obj(), Sends.changesBody(SendChanges()))
        assertEquals(obj("name" to JsonPrimitive("n"), "disabled" to JsonPrimitive(true)), Sends.changesBody(SendChanges(name = "n", disabled = true)))
        assertEquals(
            obj("access_salt" to JsonPrimitive("s"), "access_verifier" to JsonPrimitive("v")),
            Sends.changesBody(SendChanges(password = SendPassword.Set("s", "v"))),
        )
        assertEquals(
            obj("access_verifier" to JsonNull, "max_views" to JsonNull, "expires_at" to JsonNull),
            Sends.changesBody(SendChanges(password = SendPassword.Remove, maxViews = Change(null), expiresAt = Change(null))),
        )
        assertEquals(
            obj("data" to JsonPrimitive("d"), "delete_at" to JsonPrimitive(5), "hide_email" to JsonPrimitive(false)),
            Sends.changesBody(SendChanges(deleteAt = 5, hideEmail = false, data = "d")),
        )
    }

    // ------------------------------------------- requests, with the real core

    /** A fake account key wrap around the core's real Send encryption. */
    private class Crypto : SendCrypto {
        var saltsMade = 0
        override fun newKey() = io.passauth.core.sendNewKey()
        override fun encrypt(key: String, field: String, plain: String) = io.passauth.core.sendEncrypt(key, field, plain)
        override fun decrypt(key: String, field: String, cipher: String) = io.passauth.core.sendDecrypt(key, field, cipher)
        override fun wrap(key: String) = "wrapped:$key"
        override fun unwrap(wrapped: String) = wrapped.removePrefix("wrapped:")
        override fun passwordSalt(): String {
            saltsMade++
            return "salt-$saltsMade"
        }
        // Send v2 with the real core (a real salt: one Argon2id run each).
        override fun passwordKeys(password: String, salt: String, key: String) =
            io.passauth.core.sendPasswordKeys(password, salt, key).let { SendKeys(it.verifier, it.contentKey) }
        override fun encryptV2(contentKey: String, field: String, plain: String) = io.passauth.core.sendEncryptV2(contentKey, field, plain)
        override fun open(key: String, contentKey: String?, field: String, cipher: String) = io.passauth.core.sendOpen(key, contentKey, field, cipher)
        override fun fieldVersion(cipher: String) = io.passauth.core.sendFieldVersion(cipher).toInt()
        override fun wrapContent(contentKey: String) = "content:$contentKey"
        override fun unwrapContent(wrapped: String) = if (wrapped.startsWith("content:")) wrapped.removePrefix("content:") else throw io.passauth.core.CoreException.DecryptFailed("no")
    }

    /** [Crypto] with real salts, for Send v2 (the core checks the salt's KDF parameters). */
    private class V2Crypto : SendCrypto by Crypto() {
        override fun passwordSalt(): String = io.passauth.core.sendPasswordSalt()
    }

    /** A fake server keeping one Send as the owner's API answers it. */
    private class Server {
        val calls = mutableListOf<Triple<String, String, JsonElement?>>()
        var stored: JsonObject? = null
        val transport = SecurityTransport { path, body, method, _, _ ->
            calls += Triple(method, path, body)
            when (method) {
                "POST" -> {
                    val b = body as JsonObject
                    stored = JsonObject(b + mapOf("id" to JsonPrimitive("AbCdEfGhIjKlMnOpQrSt_-"), "has_password" to JsonPrimitive(b["access_verifier"] != null)))
                    stored!!
                }
                "PUT" -> {
                    val b = body as JsonObject
                    var next = stored!! + b
                    if ("access_verifier" in b) next = next + ("has_password" to JsonPrimitive(b["access_verifier"] != JsonNull))
                    stored = JsonObject(next.filterValues { it != JsonNull })
                    stored!!
                }
                "GET" -> stored!!
                else -> JsonNull
            }
        }
        fun last(): JsonObject = calls.last().third as JsonObject
    }

    private fun text(o: JsonObject, k: String) = (o[k] as JsonPrimitive).content

    @Test
    fun sendV2EncryptsWithThePasswordAndTheOwnerReadsItWithItsContentKey() = runBlocking {
        val server = Server()
        val actions = SendActions(server.transport, sendV2 = { true }) { V2Crypto() }
        val (send, sendKey) = actions.create(NewSend("Wi-Fi", "hunter2", "pw", null, null, 5000, false))
        val body = server.last()
        assertEquals(2, io.passauth.core.sendFieldVersion(text(body, "name")).toInt())
        assertEquals(2, io.passauth.core.sendFieldVersion(text(body, "data")).toInt())
        assertTrue(text(body, "owner_content_key").startsWith("content:"))
        // The link alone doesn't open it; the password does (the visitor's way).
        try {
            io.passauth.core.sendOpen(sendKey, null, "data", text(body, "data"))
            org.junit.Assert.fail("a v2 Send opened with the link alone")
        } catch (_: io.passauth.core.CoreException.PasswordRequired) {
        }
        val visitor = io.passauth.core.sendPasswordKeys("pw", text(body, "access_salt"), sendKey)
        assertEquals(text(body, "access_verifier"), visitor.verifier)
        assertEquals("hunter2", io.passauth.core.sendOpen(sendKey, visitor.contentKey, "data", text(body, "data")))
        // The owner reads it without the password.
        assertEquals("Wi-Fi", actions.nameOf(send))
        assertEquals("hunter2", actions.textOf(actions.get(send.id)))

        // A text edit (password kept): v2 with the same content key, nothing else.
        actions.update(actions.get(send.id), SendEdit(text = "new"))
        assertEquals(setOf("data"), server.last().keys)
        assertEquals("new", io.passauth.core.sendOpen(sendKey, visitor.contentKey, "data", text(server.last(), "data")))

        // Turning the link off needs no content key at all.
        val unreadable = actions.get(send.id).copy(ownerContentKey = "broken")
        actions.update(unreadable, SendEdit(disabled = true))
        assertEquals(setOf("disabled"), server.last().keys)
        assertNull(actions.nameOf(unreadable))

        // A new password: new salt and content key, both fields again (the list's Send has no text: fetched).
        val listed = actions.get(send.id).copy(data = null)
        actions.update(listed, SendEdit(password = "pw2"))
        val change = server.last()
        assertEquals(setOf("name", "data", "access_salt", "access_verifier", "owner_content_key"), change.keys)
        val second = io.passauth.core.sendPasswordKeys("pw2", text(change, "access_salt"), sendKey)
        assertEquals("new", io.passauth.core.sendOpen(sendKey, second.contentKey, "data", text(change, "data")))
        assertEquals("Wi-Fi", io.passauth.core.sendOpen(sendKey, second.contentKey, "name", text(change, "name")))

        // Removing the password: back to v1 (link key only), the content key cleared.
        actions.update(actions.get(send.id), SendEdit(password = ""))
        val removed = server.last()
        assertEquals(setOf("name", "data", "access_verifier", "owner_content_key"), removed.keys)
        assertEquals(JsonNull, removed["owner_content_key"])
        assertEquals(JsonNull, removed["access_verifier"])
        assertEquals("new", io.passauth.core.sendDecrypt(sendKey, "data", text(removed, "data")))
        assertEquals("Wi-Fi", actions.nameOf(actions.get(send.id)))
    }

    private suspend fun refused(block: suspend () -> Unit): String? = try {
        block()
        null
    } catch (e: UserException) {
        e.message
    }

    /** Review core M4 / mobile L5 (R11): the server's feature list can't turn a password Send into one the link alone opens. */
    @Test
    fun aPasswordSendIsNeverWrittenOrRewrittenAsV1() = runBlocking {
        val needsV2 = "Update your PassAuth server to protect a Send with a password."
        val server = Server()
        val without = SendActions(server.transport, sendV2 = { false }) { V2Crypto() }
        val v2 = SendActions(server.transport, sendV2 = { true }) { V2Crypto() }
        // A server that doesn't list `send_v2`: a Send with a password isn't made at all.
        assertEquals(needsV2, refused { without.create(NewSend("A", "text", "pw", null, null, 5000, false)) })
        assertTrue("nothing was sent", server.calls.isEmpty())
        // Without a password a Send is v1 everywhere.
        for (actions in listOf(without, v2)) {
            actions.create(NewSend("B", "text", null, null, null, 5000, false))
            assertEquals(1, io.passauth.core.sendFieldVersion(text(server.last(), "data")).toInt())
            assertFalse("owner_content_key" in server.last())
            assertFalse("access_verifier" in server.last())
        }

        // A v2 Send, and the server stops listing the feature.
        val (send, key) = v2.create(NewSend("C", "secret", "pw", null, null, 5000, false))
        val made = server.last()
        val before = server.calls.size
        // Changing its password would mean v1 with a password: refused, nothing sent, the Send untouched.
        assertEquals(needsV2, refused { without.update(without.get(send.id), SendEdit(password = "pw2")) })
        assertEquals(needsV2, refused { without.update(without.get(send.id).copy(data = null), SendEdit(password = "pw2", text = "x")) })
        assertTrue(server.calls.drop(before).none { it.first == "PUT" })
        assertEquals(2, io.passauth.core.sendFieldVersion(text(server.stored!!, "data")).toInt())
        // Its text is edited with its content key: still v2, and the link alone still doesn't open it.
        without.update(without.get(send.id), SendEdit(text = "edited"))
        assertEquals(setOf("data"), server.last().keys)
        assertEquals(2, io.passauth.core.sendFieldVersion(text(server.last(), "data")).toInt())
        val visitor = io.passauth.core.sendPasswordKeys("pw", text(made, "access_salt"), key)
        assertEquals("edited", io.passauth.core.sendOpen(key, visitor.contentKey, "data", text(server.last(), "data")))
        // Only removing the password goes back to v1 (in one request, the content key cleared).
        without.update(without.get(send.id), SendEdit(password = ""))
        assertEquals(JsonNull, server.last()["owner_content_key"])
        assertEquals(JsonNull, server.last()["access_verifier"])
        assertEquals(1, io.passauth.core.sendFieldVersion(text(server.last(), "data")).toInt())

        // A v1 Send with a password from before: its text is still edited as it is; a new password
        // makes it v2 on a server that takes it, and is refused on one that doesn't.
        val (old, oldKey) = v2.create(NewSend("D", "old", null, null, null, 5000, false))
        server.stored = JsonObject(server.stored!! + mapOf("access_verifier" to JsonPrimitive("v"), "has_password" to JsonPrimitive(true)))
        without.update(without.get(old.id), SendEdit(text = "old 2"))
        assertEquals(1, io.passauth.core.sendFieldVersion(text(server.last(), "data")).toInt())
        assertEquals(needsV2, refused { without.update(without.get(old.id), SendEdit(password = "pw3")) })
        // Rule S8: on a server that takes Send v2, such a Send gets a new name or text only together with its
        // password (so it becomes v2); without it the edit is refused and nothing is sent.
        val calls = server.calls.count { it.first == "PUT" }
        assertEquals("Enter this Send's password to change its text.", SendActions.NEEDS_PASSWORD)
        assertEquals(SendActions.NEEDS_PASSWORD, refused { v2.update(v2.get(old.id), SendEdit(text = "old 3")) })
        assertEquals(SendActions.NEEDS_PASSWORD, refused { v2.update(v2.get(old.id).copy(data = null), SendEdit(name = "D2")) })
        assertEquals(SendActions.NEEDS_PASSWORD, refused { v2.changesOf(v2.get(old.id), SendEdit(text = "old 3"), v2 = true) })
        assertEquals("nothing was sent", calls, server.calls.count { it.first == "PUT" })
        // Its settings change without the password, as before.
        v2.update(v2.get(old.id), SendEdit(disabled = true))
        assertEquals(setOf("disabled"), server.last().keys)
        v2.update(v2.get(old.id), SendEdit(disabled = false))
        v2.update(v2.get(old.id), SendEdit(password = "pw3"))
        val up = server.last()
        assertEquals(2, io.passauth.core.sendFieldVersion(text(up, "data")).toInt())
        val keys = io.passauth.core.sendPasswordKeys("pw3", text(up, "access_salt"), oldKey)
        assertEquals("old 2", io.passauth.core.sendOpen(oldKey, keys.contentKey, "data", text(up, "data")))
    }

    /** The fields say what a Send is: one whose fields and content key disagree is unreadable, never "repaired" as v1. */
    @Test
    fun aSendWhoseFieldsAndContentKeyDisagreeIsUnreadableAndNotRewritten() = runBlocking {
        val server = Server()
        val v2 = SendActions(server.transport, sendV2 = { true }) { V2Crypto() }
        val (send, _) = v2.create(NewSend("C", "secret", "pw", null, null, 5000, false))
        val full = v2.get(send.id)
        // v2 fields, the content key taken away by the server.
        val stripped = full.copy(ownerContentKey = null)
        assertNull(v2.nameOf(stripped))
        assertEquals(SendActions.UNREADABLE, refused { v2.textOf(stripped) })
        val before = server.calls.size
        assertEquals(SendActions.UNREADABLE, refused { v2.update(stripped, SendEdit(text = "x")) })
        assertEquals(SendActions.UNREADABLE, refused { v2.update(stripped, SendEdit(password = "")) })
        // v1 fields next to a content key.
        val (plain, _) = v2.create(NewSend("P", "open", null, null, null, 5000, false))
        val planted = v2.get(plain.id).copy(ownerContentKey = full.ownerContentKey)
        assertNull(v2.nameOf(planted))
        assertEquals(SendActions.UNREADABLE, refused { v2.textOf(planted) })
        assertEquals(SendActions.UNREADABLE, refused { v2.update(planted, SendEdit(name = "y")) })
        assertTrue(server.calls.drop(before).none { it.first == "PUT" })
        // Settings that touch no field still go through (turn it off, delete it).
        v2.update(stripped, SendEdit(disabled = true))
        assertEquals(setOf("disabled"), server.last().keys)
    }

    @Test
    fun createsEncryptsAndEditsOnlyWhatChanged() = runBlocking {
        val crypto = Crypto()
        val calls = mutableListOf<Triple<String, String, JsonElement?>>()
        var stored: JsonObject? = null
        val transport = SecurityTransport { path, body, method, _, _ ->
            calls += Triple(method, path, body)
            when (method) {
                "POST" -> {
                    stored = JsonObject((body as JsonObject) + mapOf("id" to JsonPrimitive(id), "delete_at" to body["delete_at"]!!))
                    stored!!
                }
                "PUT" -> JsonObject(stored!! + (body as JsonObject))
                else -> JsonNull
            }
        }
        val actions = SendActions(transport) { crypto }
        val (send, sendKey) = actions.create(NewSend("Wi-Fi", "hunter2", null, 3, null, 5000, true))
        val body = calls[0].third as JsonObject
        assertEquals("text", (body["kind"] as JsonPrimitive).content)
        assertEquals("wrapped:$sendKey", (body["owner_key"] as JsonPrimitive).content)
        assertFalse("access_salt" in body || "access_verifier" in body)
        assertEquals(JsonNull, body["expires_at"])
        assertEquals(JsonPrimitive(3), body["max_views"])
        // The server gets ciphertext only; the owner reads it back with the wrapped key.
        assertFalse(body.toString().contains("hunter2"))
        assertEquals("Wi-Fi", actions.nameOf(send))
        assertEquals("hunter2", actions.textOf(send.copy(data = (body["data"] as JsonPrimitive).content)))
        // A change sends only what changed, encrypted with the same key (the link has it).
        actions.update(send, SendEdit(text = "new text", password = "", disabled = true))
        val change = calls[1].third as JsonObject
        assertEquals(setOf("data", "access_verifier", "disabled"), change.keys)
        assertEquals(JsonNull, change["access_verifier"])
        assertEquals("new text", io.passauth.core.sendDecrypt(sendKey, "data", (change["data"] as JsonPrimitive).content))
        assertEquals("PUT", calls[1].first)
        assertEquals("/sends/$id", calls[1].second)
    }

    @Test
    fun aSendMadeWithAnotherAccountKeyHasNoName() {
        val actions = SendActions({ _, _, _, _, _ -> JsonNull }) { Crypto() }
        val s = OwnedSend(id, "not-a-ciphertext", "wrapped:" + io.passauth.core.sendNewKey(), deleteAt = 1)
        assertNull(actions.nameOf(s))
    }

    @Test
    fun anAlreadyDeletedSendCountsAsDeleted() = runBlocking {
        val actions = SendActions({ _, _, _, _, _ -> throw ApiException(404, "not_found", "gone") }) { Crypto() }
        actions.delete(id)
    }
}
