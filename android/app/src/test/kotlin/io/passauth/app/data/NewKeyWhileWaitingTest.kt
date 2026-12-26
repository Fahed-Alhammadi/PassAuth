package io.passauth.app.data

import io.passauth.core.Account
import io.passauth.core.newId
import java.io.IOException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * A vault gets a new key while changes wait on this phone or a form is open: every item is encrypted again under another
 * revision, by this phone or another one. That isn't a change anyone made, so nothing is asked and nothing gets lost.
 * Also: a screen that shows an older state than the list or the copy, without a connection.
 */
class NewKeyWhileWaitingTest {
    private val server = FakeVaultServer()
    private val phone = TestPhone(server)
    private lateinit var alex: ServerAccount
    private lateinit var keys: Account

    @After
    fun stop() = phone.stop()

    private enum class Kind { New, NewArrived, Edit, EditArrived, EditedAgain, Trash, EditAndTrash }

    /** How the key replacement ends for this phone, or who made it. */
    private enum class NewKey { Fine, FailedButArrived, Lost, NeverArrived, Elsewhere }

    private suspend fun TestPhone.start() {
        val (a, k, _) = server.addAccount("alex@example.com", PASSWORD)
        alex = a
        keys = k
        signIn(server, "alex@example.com", PASSWORD)
        until("the vault") { repo.vault.value?.offline == false }
    }

    private fun vault() = alex.vaults.first().str("id")
    private fun keyId() = alex.vaults.first().let { v -> keys.openVaultKey(v.str("id"), v.str("wrapped_key"), "account", v.long("key_epoch").toULong(), true).use { it.keyId(v.str("id")) } }

    /** Another device of the account replaces the key of the only vault. */
    private fun rekeyElsewhere() = synchronized(server) {
        val row = alex.vaults.first()
        val id = row.str("id")
        val old = keys.openVaultKey(id, row.str("wrapped_key"), "account", row.long("key_epoch").toULong(), true)
        val made = keys.newVaultKey(id)
        for ((itemId, r) in alex.items.toMap()) {
            val e = made.key.encryptItem(old.decryptItem(io.passauth.core.EncryptedItem(itemId, id, r.str("item_key"), r.str("data"))), itemId, id)
            alex.items[itemId] = JsonObject(r + mapOf("item_key" to JsonPrimitive(e.key), "data" to JsonPrimitive(e.data), "revision" to JsonPrimitive(r.long("revision") + 1)))
        }
        alex.vaults[0] = JsonObject(row + mapOf("wrapped_key" to JsonPrimitive(made.key.wrapFor(keys, id)), "key_epoch" to JsonPrimitive(row.long("key_epoch") + 1), "meta" to JsonPrimitive(made.key.encryptMeta(id, old.decryptMeta(id, row.str("meta"))))))
        alex.revision++
        alex.seq++
    }

    private suspend fun TestPhone.newKey(how: NewKey) {
        val route = "/vaults/${vault()}/rotate"
        val epoch = alex.vaults.first().long("key_epoch")
        when (how) {
            NewKey.FailedButArrived -> server.refuseAfter = { if (it == route) Refusal(500, "internal") else null }
            NewKey.Lost -> server.after = { _, p -> if (p == route) throw IOException("lost") }
            NewKey.NeverArrived -> server.on = { _, p -> if (p == route) throw IOException("gone") }
            else -> Unit
        }
        if (how == NewKey.Elsewhere) rekeyElsewhere()
        else {
            val done = runCatching { repo.rotateVaultKeys(listOf(vault())) }
            assertEquals("$how: ${done.exceptionOrNull()}", how == NewKey.Fine, done.isSuccess)
        }
        assertEquals(epoch + if (how == NewKey.NeverArrived) 0 else 1, alex.vaults.first().long("key_epoch"))
        server.refuseAfter = { null }
        server.after = { _, _ -> }
        server.on = { _, _ -> }
    }

    private fun edited(e: Entry, password: String) = e.item.copy(login = e.item.login!!.copy(password = password))

    @Test
    fun whatWaitsIsSentWithoutAQuestion() = phone.run {
        start()
        val wrong = mutableListOf<String>()
        for (kind in Kind.entries) for (how in NewKey.entries) for (twice in listOf(false, true)) {
            val what = "$kind, $how, twice $twice"
            val id = newId()
            val new = kind == Kind.New || kind == Kind.NewArrived
            if (!new) {
                server.elsewhere(alex, keys, id, login("Item", "old"))
                repo.sync()
            }
            val shown = repo.vault.value!!.get(id)
            val arrives = kind == Kind.NewArrived || kind == Kind.EditArrived || kind == Kind.EditedAgain
            if (arrives) server.after = { m, p -> if (m != "GET" && p.startsWith("/items")) throw IOException("lost") }
            else repo.networkAvailable = { false }
            if (new) repo.createItem(login("Item", "mine"), null, id)
            else if (kind != Kind.Trash) repo.updateItem(shown!!, edited(shown, "mine"))
            server.after = { _, _ -> }
            repo.networkAvailable = { false }
            if (kind == Kind.EditedAgain || kind == Kind.NewArrived) repo.vault.value!!.get(id)!!.let { repo.updateItem(it, edited(it, "mine again")) }
            if (kind == Kind.Trash || kind == Kind.EditAndTrash) repo.trashItem(repo.vault.value!!.get(id)!!)
            assertNotNull(what, repo.vault.value!!.changes.of(id))
            repo.networkAvailable = { true }
            repeat(if (twice) 2 else 1) { newKey(how) }
            repo.sync()
            until("$what: sent or asked") { repo.vault.value!!.changes.changes.none { it.state == ChangeState.Waiting } }
            val at = server.item(alex, keys, id)
            val inTrash = alex.items[id]?.get("deleted_at").let { it != null && it != JsonNull }
            val password = when (kind) {
                Kind.Trash -> "old"
                Kind.EditedAgain, Kind.NewArrived -> "mine again"
                else -> "mine"
            }
            val left = repo.vault.value!!.changes.of(id)
            // Its answer got lost and another device replaced the key before this phone saw it: that it arrived can't be told, so it asks.
            if (how == NewKey.Elsewhere && (kind == Kind.NewArrived || kind == Kind.EditedAgain)) {
                if (left?.state != ChangeState.Conflict || left.item?.let(ItemCodec::decodeJson)?.login?.password != password) wrong += "$what: no question"
            } else if (left != null) wrong += "$what: ${left.kind} ${left.state} ${left.reason}"
            else if (at?.login?.password != password) wrong += "$what: ${at?.login?.password}"
            else if (inTrash != (kind == Kind.Trash || kind == Kind.EditAndTrash)) wrong += "$what: trash $inTrash"
            else if (!new && kind != Kind.Trash && at.passwordHistory.none { it.password == "old" }) wrong += "$what: the old password is gone"
            if (alex.items.size != 1) wrong += "$what: ${alex.items.size} items"
            synchronized(server) { alex.items.clear(); alex.revision++; alex.seq++ }
            if (left != null) repo.discardChange(id)
            repo.sync()
        }
        assertTrue("${wrong.size}:\n" + wrong.joinToString("\n"), wrong.isEmpty())
    }

    /** Another device's edit still asks, also when a new key came with it, and so does a trash that another device undid. */
    @Test
    fun aRealChangeStillAsks() = phone.run {
        start()
        for (edit in listOf(true, false)) for (before in listOf(true, false)) {
            val id = newId()
            server.elsewhere(alex, keys, id, login("Item", "old"))
            repo.sync()
            val shown = repo.vault.value!!.get(id)!!
            if (edit) {
                repo.networkAvailable = { false }
                repo.updateItem(shown, edited(shown, "mine"))
                if (before) server.elsewhere(alex, keys, id, login("Item", "theirs"))
                rekeyElsewhere()
                if (!before) {
                    // The new key was seen here first; the edit comes after it.
                    server.refuse = { if (it.startsWith("/items")) Refusal(503, "busy") else null }
                    repo.networkAvailable = { true }
                    repo.sync()
                    server.refuse = { null }
                    val row = alex.items.getValue(id)
                    val v = alex.vaults.first()
                    val key = keys.openVaultKey(v.str("id"), v.str("wrapped_key"), "account", v.long("key_epoch").toULong(), true)
                    val e = key.encryptItem(ItemCodec.encode(login("Item", "theirs")), id, v.str("id"))
                    synchronized(server) {
                        alex.items[id] = JsonObject(row + mapOf("item_key" to JsonPrimitive(e.key), "data" to JsonPrimitive(e.data), "revision" to JsonPrimitive(row.long("revision") + 1)))
                        alex.revision++
                        alex.seq++
                    }
                }
            } else {
                // The trash arrived without an answer; restored elsewhere, then a new key.
                server.after = { m, _ -> if (m == "DELETE") throw IOException("lost") }
                repo.trashItem(shown)
                server.after = { _, _ -> }
                server.elsewhere(alex, keys, id, trashed = false)
                if (before) rekeyElsewhere()
            }
            repo.networkAvailable = { true }
            repo.sync()
            until("asked") { repo.vault.value!!.changes.of(id)?.state == ChangeState.Conflict }
            assertEquals(if (edit) "theirs" else "old", server.item(alex, keys, id)!!.login!!.password)
            repo.resolveConflict(id, VaultRepository.ConflictChoice.Other)
        }
    }

    /** Asked again after an answer that got lost: another key each time, never the one that may be out there. */
    @Test
    fun everyKeyReplacementMakesItsOwnKey() = phone.run {
        start()
        val seen = mutableListOf(keyId())
        for (how in listOf(NewKey.Lost, NewKey.FailedButArrived, NewKey.Fine, NewKey.Lost)) {
            newKey(how)
            seen += keyId()
        }
        // One that a server refused for a change meanwhile is made again within the same tap.
        var once = true
        server.refuse = { p -> if (p.endsWith("/rotate") && once) Refusal(409, "revision_conflict").also { once = false } else null }
        newKey(NewKey.Fine)
        seen += keyId()
        assertEquals(seen.size, seen.toSet().size)
        assertEquals(5, alex.rotations.size)
        assertEquals(emptyList<String>(), repo.sharing.value.refused.map { it.name })
    }

    /** A form opened before the new key: saved over it, also when the save itself meets the new key at the server. */
    @Test
    fun aFormThatIsOpenIsSavedOverANewKey() = phone.run {
        start()
        for (synced in listOf(true, false)) for (failedBefore in listOf(false, true)) {
            val id = newId()
            server.elsewhere(alex, keys, id, login("Item", "old"))
            repo.sync()
            val form = repo.vault.value!!.get(id)!!
            if (failedBefore) {
                // Told that it failed, but it arrived.
                server.refuseAfter = { if (it.startsWith("/items")) Refusal(500, "internal") else null }
                try {
                    repo.updateItem(form, edited(form, "mine"))
                    fail()
                } catch (_: ApiException) {
                }
                server.refuseAfter = { null }
                repo.sync()
            }
            rekeyElsewhere()
            if (synced) repo.sync()
            repo.updateItem(form, edited(form, "mine again"))
            val at = server.item(alex, keys, id)!!
            assertEquals("synced $synced, failed before $failedBefore", "mine again", at.login!!.password)
            assertTrue(at.passwordHistory.any { it.password == "old" })
            assertNull(repo.vault.value!!.changes.of(id))
        }
    }

    /** Shown while a change waited, which was sent since; without a connection again, the next change starts from what was sent. */
    @Test
    fun aScreenFromBeforeTheChangeWasSentIsNoQuestion() = phone.run {
        start()
        for (new in listOf(true, false)) for (second in listOf("edit", "star", "trash", "keep mine")) for (lost in listOf(false, true)) {
            if (lost && second != "trash") continue
            val what = "new $new, $second, lost $lost"
            val id = newId()
            if (!new) {
                server.elsewhere(alex, keys, id, login("Item", "old"))
                repo.sync()
            }
            repo.networkAvailable = { false }
            if (new) repo.createItem(login("Item", "mine"), null, id) else repo.vault.value!!.get(id)!!.let { repo.updateItem(it, edited(it, "mine")) }
            val shown = repo.vault.value!!.get(id)!!
            repo.networkAvailable = { true }
            repo.sync()
            until("$what: sent") { repo.vault.value!!.changes.changes.isEmpty() }
            repo.networkAvailable = { lost }
            // Or the request itself gets no answer and never arrived.
            if (lost) server.on = { m, _ -> if (m == "DELETE") throw IOException("gone") }
            when (second) {
                "edit" -> repo.updateItem(shown, edited(shown, "mine again"))
                "star" -> repo.setFavorite(shown, true)
                "trash" -> repo.trashItem(shown)
                else -> assertTrue(repo.overwriteItem(id, edited(shown, "mine again")))
            }
            server.on = { _, _ -> }
            assertEquals(what, 1, repo.vault.value!!.changes.changes.size)
            repo.networkAvailable = { true }
            repo.sync()
            until("$what: sent or asked") { repo.vault.value!!.changes.changes.none { it.state == ChangeState.Waiting } }
            assertNull(what, repo.vault.value!!.changes.of(id))
            val at = server.item(alex, keys, id)!!
            assertEquals(what, if (second == "edit" || second == "keep mine") "mine again" else "mine", at.login!!.password)
            assertEquals(what, second == "star", at.favorite)
            assertEquals(what, second == "trash", alex.items.getValue(id)["deleted_at"] != JsonNull)
        }
    }

    /** Autofill saved a password while the form was open: one question, and "Keep my version" is the answer to it. */
    @Test
    fun keepingAFormOverWhatAutofillSavedAsksOnce() = phone.run {
        start()
        // The server may answer although the phone says there is no network (a VPN, a server on this device).
        for (reachable in listOf(true, false)) repeat(3) { n ->
            val id = newId()
            server.elsewhere(alex, keys, id, login("Item", "old"))
            repo.sync()
            repo.networkAvailable = { false }
            if (!reachable) server.on = { _, _ -> throw IOException("offline") }
            val form = repo.vault.value!!.get(id)!!
            repo.updateItem(form, edited(form, "autofill"))
            try {
                repo.updateItem(form, edited(form, "mine"))
                fail("asks")
            } catch (_: ConflictException) {
            }
            assertTrue(repo.overwriteItem(id, edited(form, "mine")))
            // Another sync at once, as live sync makes them.
            if (n > 0) repeat(n) { runCatching { repo.sync() } }
            server.on = { _, _ -> }
            repo.networkAvailable = { true }
            repo.sync()
            until("sent or asked") { repo.vault.value!!.changes.changes.none { it.state == ChangeState.Waiting } }
            assertNull("reachable $reachable, $n", repo.vault.value!!.changes.of(id))
            val at = server.item(alex, keys, id)!!
            assertEquals("mine", at.login!!.password)
            assertEquals(listOf("autofill", "old"), at.passwordHistory.map { it.password })
        }
    }

    /** Another version that this phone has seen already is asked about at once, also without a connection, and never saved over later. */
    @Test
    fun aFormOverAVersionSeenSinceAsksAtOnceOffline() = phone.run {
        start()
        for (byAutofill in listOf(true, false)) for (trash in listOf(false, true)) {
            val id = newId()
            server.elsewhere(alex, keys, id, login("Item", "old"))
            repo.sync()
            val form = repo.vault.value!!.get(id)!!
            if (byAutofill) repo.updateItem(form, edited(form, "other")) else server.elsewhere(alex, keys, id, login("Item", "other"))
            repo.sync()
            repo.networkAvailable = { false }
            try {
                if (trash) repo.trashItem(form) else repo.updateItem(form, edited(form, "mine"))
                fail("asks")
            } catch (_: ConflictException) {
            }
            assertNull(repo.vault.value!!.changes.of(id))
            if (!trash) assertTrue(repo.overwriteItem(id, edited(form, "mine")))
            repo.networkAvailable = { true }
            repo.sync()
            until("sent or asked") { repo.vault.value!!.changes.changes.none { it.state == ChangeState.Waiting } }
            assertNull(repo.vault.value!!.changes.of(id))
            val at = server.item(alex, keys, id)!!
            assertEquals(if (trash) "other" else "mine", at.login!!.password)
            if (!trash) assertEquals("other", at.passwordHistory.first().password)
        }
    }

    private companion object {
        const val PASSWORD = "correct horse battery"
    }
}
