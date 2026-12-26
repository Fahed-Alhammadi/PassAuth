package io.passauth.app.data

import io.passauth.core.Account
import io.passauth.core.newId
import java.io.IOException
import kotlinx.coroutines.launch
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
        for ((itemId, r) in alex.items.filterValues { it.str("vault_id") == id }) {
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
            // Without its answer, or told that it failed, a sync shows that the server has the key all the same.
            assertEquals("$how: ${done.exceptionOrNull()}", how != NewKey.NeverArrived, done.isSuccess)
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

    /** What another device does while a change waits here. */
    private enum class Event { Key, Edit, Move, Trash, Restore }

    /**
     * Every order of up to three things that happen elsewhere, each seen here at once or only at the end, with a restart in
     * between or not: another device's change is never saved over without a question, what was typed here is never gone,
     * and new keys alone ask nothing.
     */
    @Test
    fun anyOrderOfNewKeysAndRealChanges() = phone.run {
        start()
        server.addVault(alex, keys, "Other")
        repo.sync()
        val runs = Event.entries.flatMap { a -> listOf(listOf(a)) + Event.entries.flatMap { b -> listOf(listOf(a, b)) + Event.entries.map { c -> listOf(a, b, c) } } }
        val wrong = mutableListOf<String>()
        var n = 0
        for (kind in listOf(Kind.Edit, Kind.Trash, Kind.EditAndTrash)) for (events in runs) for (seen in 0 until (1 shl (events.size - 1))) {
            if (events.size == 3 && n++ % 3 != 0) continue
            val what = "$kind, $events, seen $seen"
            val id = newId()
            server.elsewhere(alex, keys, id, login("Item", "old"))
            repo.sync()
            repo.networkAvailable = { false }
            val shown = repo.vault.value!!.get(id)!!
            if (kind != Kind.Trash) repo.updateItem(shown, edited(shown, "mine"))
            if (kind != Kind.Edit) repo.trashItem(repo.vault.value!!.get(id)!!)
            var theirs = false
            // Seen in the trash while the trash waited here: nothing was left to do, whatever came after it.
            var done = false
            var moved = false
            for ((i, e) in events.withIndex()) {
                val row = alex.items.getValue(id)
                val inTrash = row["deleted_at"] != JsonNull
                when (e) {
                    Event.Key -> rekeyElsewhere()
                    Event.Edit -> if (!inTrash) server.item(alex, keys, id)!!.let { at -> server.elsewhere(alex, keys, id, edited(shown, "theirs $i").copy(passwordHistory = listOf(PasswordChange(at.login!!.password, 1)) + at.passwordHistory)); theirs = true }
                    Event.Move -> if (!inTrash) { server.elsewhere(alex, keys, id, server.item(alex, keys, id), to = alex.vaults.map { it.str("id") }.first { it != row.str("vault_id") }); moved = true }
                    Event.Trash -> if (!inTrash) server.elsewhere(alex, keys, id, trashed = true)
                    Event.Restore -> if (inTrash) server.elsewhere(alex, keys, id, trashed = false)
                }
                if (seen and (1 shl i) != 0) {
                    // Seen, and nothing can be sent yet.
                    server.refuse = { if (it.startsWith("/items")) Refusal(503, "busy") else null }
                    repo.networkAvailable = { true }
                    repo.sync()
                    until("$what: tried") { repo.vault.value!!.offline || repo.vault.value!!.changes.changes.none { it.state == ChangeState.Waiting } }
                    if (repo.vault.value!!.changes.of(id) == null) done = true
                    repo.networkAvailable = { false }
                    server.refuse = { null }
                }
            }
            val other = server.item(alex, keys, id)!!.login!!.password
            val wasInTrash = alex.items.getValue(id)["deleted_at"] != JsonNull
            repo.networkAvailable = { true }
            repo.sync()
            until("$what: sent or asked") { !repo.vault.value!!.offline && repo.vault.value!!.changes.changes.none { it.state == ChangeState.Waiting } }
            val left = repo.vault.value!!.changes.of(id)
            val at = server.item(alex, keys, id)!!
            val mine = left?.item?.let(ItemCodec::decodeJson)?.login?.password
            if (theirs && at.login!!.password != other) wrong += "$what: saved over the other device's change"
            if (theirs && left == null && !done && !(kind == Kind.Trash && wasInTrash)) wrong += "$what: nothing asked"
            if (kind != Kind.Trash && at.login!!.password != "mine" && mine != "mine") wrong += "$what: what was typed is gone"
            if (left != null && left.state != ChangeState.Conflict) wrong += "$what: ${left.state} ${left.reason}"
            // A trash that went out may have arrived, and another device may have restored the item since: that is asked.
            if (events.all { it == Event.Key } && left != null && !(kind == Kind.Trash && seen != 0)) wrong += "$what: asked for a new key"
            if (!wasInTrash && !theirs && !moved && !done && left == null && kind != Kind.Edit && alex.items.getValue(id)["deleted_at"] == JsonNull) wrong += "$what: not in the trash"
            if (alex.items.size != 1) wrong += "$what: ${alex.items.size} items"
            if (left != null) repo.discardChange(id)
            synchronized(server) { alex.items.clear(); alex.revision++; alex.seq++ }
            repo.sync()
        }
        assertTrue("${wrong.size}:\n" + wrong.take(40).joinToString("\n"), wrong.isEmpty())
    }

    /**
     * The app is ended at any moment while it takes in a new key: what was typed is never gone, and from the moment the
     * list knows the new key nothing is asked after the next start.
     */
    @Test
    fun endedWhileANewKeyIsTakenIn() = phone.run {
        start()
        val id = newId()
        server.elsewhere(alex, keys, id, login("Item", "old"))
        repo.sync()
        repo.networkAvailable = { false }
        repo.updateItem(repo.vault.value!!.get(id)!!, edited(repo.vault.value!!.get(id)!!, "mine"))
        rekeyElsewhere()
        server.refuse = { if (it.startsWith("/items")) Refusal(503, "busy") else null }
        val stops = mutableListOf<java.io.File>()
        fun copy() = java.nio.file.Files.createTempDirectory("passauth-ended").toFile().also { dir.copyRecursively(it, overwrite = true); stops += it }
        onWrite = { copy() }
        repo.networkAvailable = { true }
        repo.sync()
        until("tried") { repo.vault.value!!.offline }
        onWrite = {}
        copy()
        server.refuse = { null }
        val row = alex.items.getValue(id)
        val (revision, seq) = alex.revision to alex.seq
        fun list(at: java.io.File) = at.walkTopDown().first { it.isFile && it.name.endsWith(".offline") }.readText()
        val known = stops.indexOfFirst { list(it) != list(stops[0]) }
        assertTrue("$known of ${stops.size}", known > 0 && stops.size > known + 1)
        // The list goes first: a copy with the new key beside a list that doesn't know it would ask.
        fun stored(at: java.io.File) = at.walkTopDown().first { it.isFile && Regex("[0-9a-f-]{36}\\.bin").matches(it.name) }.readText()
        for (n in 0 until known) assertEquals("$n of ${stops.size}", stored(stops[0]), stored(stops[n]))
        for ((n, at) in stops.withIndex()) {
            synchronized(server) { alex.items[id] = row; alex.revision = revision; alex.seq = seq }
            val next = TestPhone(server, dir = at)
            try {
                next.repo.unlock(PASSWORD, null)
                next.repo.sync()
                next.until("sent or asked") { next.repo.vault.value?.let { v -> !v.offline && v.changes.changes.none { it.state == ChangeState.Waiting } } == true }
                val left = next.repo.vault.value!!.changes.of(id)
                if (n >= known) assertNull("$n of ${stops.size}, the list knows from $known on", left)
                val typed = left?.item?.let(ItemCodec::decodeJson) ?: server.item(alex, keys, id)
                assertEquals("$n of ${stops.size}", "mine", typed!!.login!!.password)
            } finally {
                next.stop()
                at.deleteRecursively()
            }
        }
    }

    /** An online save meets the new key at the server, is sent again with it, and that request gets no answer and never arrived. */
    @Test
    fun aSaveThatMetTheNewKeyAndThenGotNoAnswer() = phone.run {
        start()
        val id = newId()
        server.elsewhere(alex, keys, id, login("Item", "old"))
        repo.sync()
        val form = repo.vault.value!!.get(id)!!
        rekeyElsewhere()
        var sent = 0
        server.on = { m, p -> if (m == "PUT" && p.startsWith("/items") && ++sent == 2) throw IOException("gone") }
        repo.updateItem(form, edited(form, "mine"))
        assertEquals(2, sent)
        assertEquals(1, repo.vault.value!!.changes.changes.size)
        server.on = { _, _ -> }
        repo.sync()
        until("sent or asked") { repo.vault.value!!.changes.changes.none { it.state == ChangeState.Waiting } }
        assertNull(repo.vault.value!!.changes.of(id))
        assertEquals("mine", server.item(alex, keys, id)!!.login!!.password)
    }

    /** Autofill and a form save while the sync that brings the new key is on its way. */
    @Test
    fun savesWhileANewKeyArrives() = phone.run {
        start()
        repeat(12) { n ->
            val (a, b) = newId() to newId()
            for (id in listOf(a, b)) server.elsewhere(alex, keys, id, login("Item", "old"))
            repo.sync()
            repo.networkAvailable = { false }
            for (id in listOf(a, b)) repo.vault.value!!.get(id)!!.let { repo.updateItem(it, edited(it, "first")) }
            rekeyElsewhere()
            repo.networkAvailable = { true }
            kotlinx.coroutines.coroutineScope {
                launch { runCatching { repo.sync() } }
                launch { kotlinx.coroutines.delay(n * 5L); repo.vault.value!!.get(a)!!.let { repo.updateItem(it, edited(it, "autofill")) } }
                launch { kotlinx.coroutines.delay(n * 3L); repo.vault.value!!.get(b)!!.let { repo.trashItem(it) } }
            }
            repo.sync()
            until("sent or asked, $n") { !repo.vault.value!!.offline && repo.vault.value!!.changes.changes.none { it.state == ChangeState.Waiting } }
            assertEquals("$n", emptyList<OfflineChange>(), repo.vault.value!!.changes.changes)
            assertEquals("$n", "autofill", server.item(alex, keys, a)!!.login!!.password)
            assertEquals("$n", "first", server.item(alex, keys, b)!!.login!!.password)
            assertTrue("$n", alex.items.getValue(b)["deleted_at"] != JsonNull)
        }
    }

    /** A list as Android 0.17.1 stored it: without `earlier` and `trash_sent`. */
    @Test
    fun aListFromAnOlderVersion() {
        val (edit, trash) = newId() to newId()
        phone.run { waitingAsOlder(edit, trash) }
        val next = phone.restarted(server)
        try {
            next.run {
                repo.unlock(PASSWORD, null)
                repo.sync()
                until("sent") { !repo.vault.value!!.offline && repo.vault.value!!.changes.changes.isEmpty() }
            }
        } finally {
            next.stop()
        }
        assertEquals("mine", server.item(alex, keys, edit)!!.login!!.password)
        assertTrue(alex.items.getValue(trash)["deleted_at"] != JsonNull)
    }

    private suspend fun TestPhone.waitingAsOlder(edit: String, trash: String) {
        start()
        for (id in listOf(edit, trash)) server.elsewhere(alex, keys, id, login("Item", "old"))
        repo.sync()
        repo.networkAvailable = { false }
        repo.vault.value!!.get(edit)!!.let { repo.updateItem(it, edited(it, "mine")) }
        repo.trashItem(repo.vault.value!!.get(trash)!!)
        val stored = AppJson.encodeToString(OfflineList.serializer(), repo.vault.value!!.changes)
        assertTrue(stored, "earlier" !in stored && "trash_sent" !in stored)
        assertEquals(repo.vault.value!!.changes, AppJson.decodeFromString(OfflineList.serializer(), stored))
        repeat(2) { rekeyElsewhere() }
    }

    /** The item was moved to the trash elsewhere and the vault got a new key while the change was on its way: the question about it, not an error. */
    @Test
    fun trashedElsewhereWithANewKeyWhileAChangeIsSent() = phone.run {
        start()
        val id = newId()
        server.elsewhere(alex, keys, id, login("Item", "old"))
        repo.sync()
        repo.networkAvailable = { false }
        repo.vault.value!!.get(id)!!.let { repo.updateItem(it, edited(it, "mine")) }
        var once = true
        server.on = { m, p ->
            if (once && m == "PUT" && p.startsWith("/items")) {
                once = false
                server.elsewhere(alex, keys, id, trashed = true)
                rekeyElsewhere()
            }
        }
        repo.networkAvailable = { true }
        repo.sync()
        until("sent or asked") { repo.vault.value!!.changes.changes.none { it.state == ChangeState.Waiting } }
        val left = repo.vault.value!!.changes.of(id)!!
        assertEquals(ChangeState.Conflict to OfflineChanges.DELETED, left.state to left.reason)
        assertEquals("mine", ItemCodec.decodeJson(left.item!!).login!!.password)
    }

    /** The answer to a key replacement gets lost, and so does the sync after it: it can't be told, until the server answers again. */
    @Test
    fun aKeyReplacementNobodyAnswersIsUnclearNotFailed() = phone.run {
        start()
        val before = keyId()
        var out = false
        server.on = { _, _ -> if (out) throw IOException("offline") }
        server.after = { _, p -> if (p.endsWith("/rotate")) { out = true; throw IOException("lost") } }
        val e = runCatching { repo.rotateVaultKeys(listOf(vault())) }.exceptionOrNull()
        assertTrue("$e", e is KeyUnclearException)
        assertTrue(keyId() != before)
        out = false
        server.after = { _, _ -> }
        repo.sync()
        assertEquals(false, repo.vault.value!!.vaults.single().rotationPending)
        // One that never arrived, with the server there again: it failed, and is said to have.
        server.on = { _, p -> if (p.endsWith("/rotate")) throw IOException("gone") }
        assertTrue(runCatching { repo.rotateVaultKeys(listOf(vault())) }.exceptionOrNull() is UnreachableException)
    }

    private companion object {
        const val PASSWORD = "correct horse battery"
    }
}
