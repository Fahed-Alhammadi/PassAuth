package io.passauth.app.data

import io.passauth.core.Account
import io.passauth.core.newId
import java.io.IOException
import java.util.concurrent.CountDownLatch
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private const val MAIL = "alex@example.com"
private const val PASSWORD = "correct horse battery"

/** The server takes a change and its answer gets lost: the phone never adds the item twice and never meets its own change as another device's. */
class LostAnswerTest {
    private val server = FakeVaultServer()
    private val phones = mutableListOf<TestPhone>()

    private fun phone() = TestPhone(server).also { phones += it }

    @After
    fun stop() = phones.forEach { it.stop() }

    /** The next request of [method] to `/items` arrives, and its answer doesn't. */
    private fun loseAnswer(method: String) {
        server.after = { m, p -> if (m == method && p.startsWith("/items")) { server.after = { _, _ -> }; throw IOException("lost") } }
    }

    /** The next request of [method] to `/items` never arrives. */
    private fun loseRequest(method: String) {
        server.on = { m, p -> if (m == method && p.startsWith("/items")) { server.on = { _, _ -> }; throw IOException("gone") } }
    }

    private suspend fun TestPhone.signedIn(vararg names: String): Triple<ServerAccount, Account, List<String>> {
        val (a, account, _) = server.addAccount(MAIL, PASSWORD)
        val ids = names.map { n -> newId().also { server.elsewhere(a, account, it, login(n, "old")) } }
        signIn(server, MAIL, PASSWORD)
        until("the vault") { repo.vault.value?.offline == false }
        return Triple(a, account, ids)
    }

    /** What a form that shows [e] saves with another password. */
    private fun typed(e: Entry, password: String) = e.item.copy(login = e.item.login!!.copy(password = password))

    private suspend fun TestPhone.edit(id: String, password: String) = repo.vault.value!!.get(id)!!.let { repo.updateItem(it, typed(it, password)) }

    private suspend fun TestPhone.settled() = until("nothing waits") { repo.vault.value!!.changes.changes.isEmpty() && !repo.vault.value!!.offline }

    @Test
    fun aNewItemIsThereOnce() = phone().run {
        val (a, account, _) = signedIn()
        loseAnswer("POST")
        val id = repo.createItem(login("Shop"), null)
        assertEquals(1, repo.vault.value!!.changes.waiting)
        repo.sync()
        settled()
        assertEquals(setOf(id), a.items.keys)
        assertEquals("Shop", server.item(a, account, id)!!.name)
        assertEquals("not sent again", 1, server.count("POST /items"))
        assertEquals(1, repo.vault.value!!.entries.size)
    }

    /** The first try arrived; the edit typed after it doesn't: the item on the server is still the phone's own. */
    @Test
    fun aNewItemEditedAfterwardsIsThereOnceAlsoWhenTheEditGetsLost() = phone().run {
        val (a, account, _) = signedIn()
        loseAnswer("POST")
        val id = repo.createItem(login("Shop", "one"), null)
        edit(id, "two")
        loseRequest("PUT")
        repo.sync()
        until("the edit was tried") { server.count("PUT /items/$id") == 1 && repo.vault.value!!.offline }
        repo.sync()
        settled()
        assertEquals(setOf(id), a.items.keys)
        assertEquals("two", server.item(a, account, id)!!.login!!.password)
    }

    @Test
    fun anEditIsNoConflictWithItself() = phone().run {
        val (a, account, ids) = signedIn("Mail")
        val id = ids.single()
        loseAnswer("PUT")
        edit(id, "one")
        edit(id, "two")
        loseRequest("PUT")
        repo.sync()
        until("the second edit was tried") { server.count("PUT /items/$id") == 2 && repo.vault.value!!.offline }
        repo.sync()
        settled()
        val item = server.item(a, account, id)!!
        assertEquals("two", item.login!!.password)
        assertEquals("both replaced passwords stay known", setOf("one", "old"), item.passwordHistory.map { it.password }.toSet())
    }

    /** A sync asked before the change was made, whose answer comes after the change's own got lost, says nothing about it. */
    @Test
    fun anAnswerFromBeforeTheChangeSendsNothingAgain() = phone().run {
        val (a, account, ids) = signedIn("Mail")
        val id = ids.single()
        val held = CountDownLatch(1)
        server.after = { m, p ->
            if (m == "GET" && p.startsWith("/sync?")) {
                loseAnswer("PUT")
                held.await()
            }
        }
        coroutineScope {
            val asked = server.log.size
            val sync = launch { runCatching { repo.sync() } }
            until("asked") { server.log.size > asked }
            launch { delay(300); held.countDown() }
            edit(id, "new")
            sync.join()
        }
        settled()
        assertEquals("new", server.item(a, account, id)!!.login!!.password)
        assertEquals("sent once", 1, server.count("PUT /items/$id"))
        assertEquals(0, repo.vault.value!!.changes.conflicts)
    }

    @Test
    fun aTrashedItemIsTrashedOnce() = phone().run {
        val (a, _, ids) = signedIn("Mail")
        val id = ids.single()
        loseAnswer("DELETE")
        repo.trashItem(repo.vault.value!!.get(id)!!)
        repo.sync()
        settled()
        assertEquals(1, server.log.count { it.startsWith("DELETE /items/$id") })
        assertEquals(1_700_000_000, a.items.getValue(id).long("deleted_at"))
        assertTrue(repo.vault.value!!.entries.isEmpty())
        assertEquals(listOf(id), repo.vault.value!!.trash.map { it.id })
    }

    /** The save was told to have failed (a 500 from a proxy) and the form stays open: its next save goes on top of its own first one. */
    @Test
    fun savingAgainAfterAFailureThatWasNone() = phone().run {
        val (a, account, ids) = signedIn("Mail")
        val id = ids.single()
        var opened = repo.vault.value!!.get(id)!!
        server.refuseAfter = { p -> if (p.startsWith("/items/")) Refusal(500, "internal") else null }
        assertTrue(runCatching { repo.updateItem(opened, typed(opened, "one")) }.exceptionOrNull() is ApiException)
        server.refuseAfter = { null }
        for (synced in listOf(false, true)) {
            if (synced) repo.sync()
            val password = if (synced) "three" else "two"
            repo.updateItem(opened, typed(opened, password))
            assertEquals(password, server.item(a, account, id)!!.login!!.password)
            if (synced) break
            opened = repo.vault.value!!.get(id)!!
            // Once more, this time with the server's answer to the sync seen first.
            server.refuseAfter = { p -> if (p.startsWith("/items/")) Refusal(500, "internal") else null }
            runCatching { edit(id, "between") }
            server.refuseAfter = { null }
        }
        assertEquals(setOf("old", "one", "two", "between"), server.item(a, account, id)!!.passwordHistory.map { it.password }.toSet())
        // Another device's change in between is still a conflict.
        val again = repo.vault.value!!.get(id)!!
        server.elsewhere(a, account, id, login("Mail", "elsewhere"))
        assertTrue(runCatching { repo.updateItem(again, typed(again, "mine")) }.exceptionOrNull() is ConflictException)
        assertEquals("elsewhere", server.item(a, account, id)!!.login!!.password)
    }

    /** The same password again with a note typed since: the one its first save replaced stays in the history. */
    @Test
    fun savingAgainWithTheSamePasswordKeepsTheReplacedOne() = phone().run {
        val (a, account, ids) = signedIn("Mail")
        val opened = repo.vault.value!!.get(ids.single())!!
        refuseAnswers(true)
        assertTrue(runCatching { repo.updateItem(opened, typed(opened, "new")) }.isFailure)
        refuseAnswers(false)
        repo.updateItem(opened, typed(opened, "new").copy(notes = "a note"))
        val item = server.item(a, account, opened.id)!!
        assertEquals("a note", item.notes)
        assertEquals(listOf("old"), item.passwordHistory.map { it.password })
    }

    /** A save was told to have failed although it arrived; then the phone is offline and the form is saved again. */
    @Test
    fun savingAgainOfflineAfterAFailureThatWasNone() = phone().run {
        val (a, account, ids) = signedIn("Mail", "Old")
        val (mail, old) = ids
        fun failing(on: Boolean) {
            server.refuseAfter = { p -> if (on && p.startsWith("/items")) Refusal(500, "internal") else null }
        }
        val new = newId()
        val opened = repo.vault.value!!.get(mail)!!
        val gone = repo.vault.value!!.get(old)!!
        failing(true)
        assertTrue(runCatching { repo.createItem(login("Shop", "one"), null, new) }.isFailure)
        assertTrue(runCatching { repo.updateItem(opened, typed(opened, "one")) }.isFailure)
        assertTrue(runCatching { repo.updateItem(gone, typed(gone, "one")) }.isFailure)
        failing(false)
        repo.networkAvailable = { false }
        repo.createItem(login("Shop", "two"), null, new)
        repo.updateItem(opened, typed(opened, "two"))
        repo.trashItem(gone)
        assertEquals(3, repo.vault.value!!.changes.waiting)
        repo.networkAvailable = { true }
        repo.sync()
        settled()
        assertEquals("nothing twice", setOf(mail, old, new), a.items.keys)
        assertEquals("two", server.item(a, account, new)!!.login!!.password)
        assertEquals("two", server.item(a, account, mail)!!.login!!.password)
        assertEquals(1_700_000_000, a.items.getValue(old).long("deleted_at"))
    }

    /**
     * The save told to have failed set a new password, and it arrived. A star or a note put on the item as the phone still
     * shows it must not bring the old password back, online or offline: it is a question.
     */
    @Test
    fun aPasswordThatArrivedIsNotTakenBack() = phone().run {
        val ways = listOf(false, true).flatMap { offline -> listOf(false, true).map { offline to it } }
        val (a, account, ids) = signedIn(*Array(ways.size) { "Mail $it" })
        var asked = 0
        for ((id, way) in ids.zip(ways)) {
            val (offline, star) = way
            val what = "offline $offline, star $star"
            val shown = repo.vault.value!!.get(id)!!
            refuseAnswers(true)
            assertTrue(what, runCatching { repo.updateItem(shown, typed(shown, "new")) }.isFailure)
            refuseAnswers(false)
            if (offline) repo.networkAvailable = { false }
            val saved = runCatching { if (star) repo.setFavorite(shown, true) else repo.updateItem(shown, shown.item.copy(notes = "a note")) }
            if (offline) askedAfterSync(++asked, what) else assertTrue(what, saved.exceptionOrNull() is ConflictException)
            assertEquals(what, "new", server.item(a, account, id)!!.login!!.password)
        }
    }

    /**
     * A passkey, a website or a custom field was saved, the save seemed to have failed, and it arrived. Another one added to
     * the item as the phone still shows it must not push the first one out: it is a question, or both are kept.
     */
    @Test
    fun aSecondEntryDoesNotPushOutTheFirst() = phone().run {
        val adds = mapOf<String, (Item, String) -> Item>(
            "passkey" to { i, n -> i.copy(login = i.login!!.copy(passkeys = i.login!!.passkeys + Passkey(credentialId = n, rpId = "example.com", privateKey = "k$n"))) },
            "website" to { i, n -> i.copy(login = i.login!!.copy(urls = i.login!!.urls + LoginUrl("https://$n.example.com"))) },
            "field" to { i, n -> i.copy(fields = i.fields + Field(n, "value")) },
            "field of the same name" to { i, n -> i.copy(fields = i.fields + Field("PIN", n)) },
        )
        val cases = adds.keys.flatMap { a -> listOf(false, true).flatMap { empty -> listOf("online", "seen", "offline", "no answer").map { Triple(a, empty, it) } } }
        val (a, account, ids) = signedIn(*Array(cases.size) { "Mail $it" })
        var asked = 0
        for ((id, case) in ids.zip(cases)) {
            val (kind, empty, how) = case
            val add = adds.getValue(kind)
            if (!empty) {
                server.elsewhere(a, account, id, add(login("Mail", "old"), "zero"))
                repo.sync()
            }
            val shown = repo.vault.value!!.get(id)!!
            refuseAnswers(true)
            assertTrue("$case", runCatching { repo.updateItem(shown, add(shown.item, "one")) }.isFailure)
            refuseAnswers(false)
            if (how == "seen") repo.sync()
            if (how == "offline") repo.networkAvailable = { false }
            if (how == "no answer") loseRequest("PUT")
            val saved = runCatching { repo.updateItem(shown, add(shown.item, "two")) }
            if (how == "online" || how == "seen") assertTrue("$case", saved.exceptionOrNull() is ConflictException)
            else {
                askedAfterSync(++asked, "$case")
                // The question shows that they aren't the same.
                val view = repo.conflictView(id)!!
                assertTrue("$case", OfflineChanges.differences(view.mine!!, view.theirs!!).any { it.differs })
            }
            assertEquals("$case", add(shown.item, "one").let { it.login!!.passkeys to it.login!!.urls to it.fields }, server.item(a, account, id)!!.let { it.login!!.passkeys to it.login!!.urls to it.fields })
            // On top of what arrived there is nothing to ask.
            if (how == "seen") {
                val now = repo.vault.value!!.get(id)!!
                repo.updateItem(now, add(now.item, "two"))
                assertEquals("$case", add(add(shown.item, "one"), "two").let { it.login!!.passkeys to it.login!!.urls to it.fields }, server.item(a, account, id)!!.let { it.login!!.passkeys to it.login!!.urls to it.fields })
            }
        }
    }

    /** The form that was told its save failed adds another entry to what it has: its own first save is no question. */
    @Test
    fun aFormThatAddsMoreAfterAFailureIsNotAsked() = phone().run {
        val (a, account, ids) = signedIn("Mail")
        val shown = repo.vault.value!!.get(ids.single())!!
        val one = shown.item.copy(login = shown.item.login!!.copy(urls = listOf(LoginUrl("https://one.example.com"))), fields = listOf(Field("PIN", "1")))
        refuseAnswers(true)
        assertTrue(runCatching { repo.updateItem(shown, one) }.isFailure)
        refuseAnswers(false)
        repo.updateItem(shown, one.copy(login = one.login!!.copy(urls = one.login!!.urls + LoginUrl("https://two.example.com")), fields = one.fields + Field("PIN", "2")))
        val at = server.item(a, account, shown.id)!!
        assertEquals(2 to listOf("1", "2"), at.login!!.urls.size to at.fields.map { it.value })
    }

    /** A form opened before another device's change came; that change was starred here and the star seemed to fail. The form never saw the change. */
    @Test
    fun anOwnTryOverAnotherDevicesChangeDoesNotHideIt() = phone().run {
        val (a, account, ids) = signedIn("One", "Two")
        for ((id, offline) in ids.zip(listOf(false, true))) {
            val what = "offline $offline"
            val opened = repo.vault.value!!.get(id)!!
            server.elsewhere(a, account, id, login("Theirs", "elsewhere"))
            repo.sync()
            refuseAnswers(true)
            assertTrue(what, runCatching { repo.setFavorite(repo.vault.value!!.get(id)!!, true) }.isFailure)
            refuseAnswers(false)
            if (offline) repo.networkAvailable = { false }
            val saved = runCatching { repo.updateItem(opened, typed(opened, "mine").copy(favorite = true)) }
            // This phone has seen the other version, so it asks at once, also without a connection.
            assertTrue(what, saved.exceptionOrNull() is ConflictException)
            assertNull(what, repo.vault.value!!.changes.of(id))
            assertEquals(what, "Theirs", server.item(a, account, id)!!.name)
        }
    }

    /** Changes of items arrive, and their answer is a 500 from a proxy. */
    private fun refuseAnswers(on: Boolean) {
        server.refuseAfter = { p -> if (on && p.startsWith("/items/")) Refusal(500, "internal") else null }
    }

    private suspend fun TestPhone.askedAfterSync(conflicts: Int, what: String) {
        repo.networkAvailable = { true }
        repo.sync()
        until("asked: $what") { repo.vault.value!!.changes.conflicts == conflicts }
    }

    /**
     * A new item arrived although its save seemed to have failed, another device changed it, and the form that is still
     * open is saved again: a question, as for an edit; "Keep mine" keeps the other password in the history.
     */
    @Test
    fun aNewItemThatArrivedAndWasChangedElsewhereAsks() = phone().run {
        val (a, account, _) = signedIn()
        fun failing(on: Boolean) {
            server.refuseAfter = { p -> if (on && p.startsWith("/items")) Refusal(500, "internal") else null }
        }
        var asked = 0
        for ((offline, synced) in listOf(false to false, false to true, true to false, true to true)) {
            val what = "offline $offline, synced $synced"
            val id = newId()
            failing(true)
            assertTrue(what, runCatching { repo.createItem(login("Shop", "one"), null, id) }.isFailure)
            failing(false)
            server.elsewhere(a, account, id, login("Shop", "theirs"))
            if (synced) repo.sync()
            if (offline) {
                repo.networkAvailable = { false }
                repo.createItem(login("Shop", "two"), null, id)
                askedAfterSync(1, what)
                assertEquals(what, "theirs", repo.conflictView(id)!!.theirs!!.login!!.password)
                assertEquals(what, "theirs", server.item(a, account, id)!!.login!!.password)
                repo.resolveConflict(id, VaultRepository.ConflictChoice.Mine)
                settled()
            } else {
                assertTrue(what, runCatching { repo.createItem(login("Shop", "two"), null, id) }.exceptionOrNull() is ConflictException)
                assertEquals(what, "theirs", server.item(a, account, id)!!.login!!.password)
                // "Keep my version" seems to fail too, and Save is tapped again: its own by now.
                failing(true)
                assertTrue(what, runCatching { repo.overwriteItem(id, login("Shop", "two")) }.isFailure)
                failing(false)
                repo.createItem(login("Shop", "two"), null, id)
            }
            val item = server.item(a, account, id)!!
            assertEquals(what, "two", item.login!!.password)
            assertEquals(what, listOf("theirs"), item.passwordHistory.map { it.password })
            assertEquals("no second item: $what", ++asked, a.items.size)
        }
    }

    /** "Keep mine" on a change made offline: the other device's password and the ones it replaced stay in the history. */
    @Test
    fun keepMineKeepsTheOtherPasswords() = phone().run {
        val (a, account, ids) = signedIn("Mail")
        val id = ids.single()
        repo.networkAvailable = { false }
        repo.updateItem(repo.vault.value!!.get(id)!!, repo.vault.value!!.get(id)!!.item.copy(notes = "mine"))
        server.elsewhere(a, account, id, login("Mail", "theirs").copy(passwordHistory = listOf(PasswordChange("between", 5), PasswordChange("old", 4))))
        askedAfterSync(1, "keep mine")
        repo.resolveConflict(id, VaultRepository.ConflictChoice.Mine)
        settled()
        val item = server.item(a, account, id)!!
        assertEquals("mine" to "old", item.notes to item.login!!.password)
        assertEquals(listOf("theirs", "between", "old"), item.passwordHistory.map { it.password })
    }

    /** The same when the other device moved it to the trash: nothing to save over, so the form's version is an item of its own. */
    @Test
    fun aNewItemThatArrivedAndWasTrashedElsewhereAsks() = phone().run {
        val (a, account, _) = signedIn()
        val id = newId()
        server.refuseAfter = { p -> if (p.startsWith("/items")) Refusal(500, "internal") else null }
        assertTrue(runCatching { repo.createItem(login("Shop", "one"), null, id) }.isFailure)
        server.refuseAfter = { null }
        server.elsewhere(a, account, id, trashed = true)
        assertTrue(runCatching { repo.createItem(login("Shop", "two"), null, id) }.exceptionOrNull() is ConflictException)
        assertEquals(false, repo.overwriteItem(id, login("Shop", "two")))
        assertEquals("one", server.item(a, account, id)!!.login!!.password)
    }

    /** The trash was told to have failed although it arrived: the phone looks and is done, so a later edit has nothing to meet. */
    @Test
    fun aTrashThatArrivedIsNoFailure() = phone().run {
        val (_, _, ids) = signedIn("Mail")
        val id = ids.single()
        refuseAnswers(true)
        repo.trashItem(repo.vault.value!!.get(id)!!)
        refuseAnswers(false)
        assertEquals(null, repo.vault.value!!.get(id))
        assertEquals(listOf(id), repo.vault.value!!.trash.map { it.id })
    }

    /** The same for a new item that is thrown away again: what may have arrived goes to the trash. */
    @Test
    fun aNewItemThatMayHaveArrivedIsTrashedThere() = phone().run {
        val (a, _, _) = signedIn()
        val id = newId()
        server.refuseAfter = { p -> if (p == "/items") Refusal(500, "internal") else null }
        assertTrue(runCatching { repo.createItem(login("Shop"), null, id) }.isFailure)
        server.refuseAfter = { null }
        repo.networkAvailable = { false }
        repo.createItem(login("Shop"), null, id)
        repo.trashItem(repo.vault.value!!.get(id)!!)
        repo.networkAvailable = { true }
        repo.sync()
        settled()
        assertEquals(1_700_000_000, a.items.getValue(id).long("deleted_at"))
    }

    /** The change arrived and the connection broke in the middle of its answer: it waits, like one without any answer. */
    @Test
    fun anAnswerCutInTheMiddleIsNoAnswer() = phone().run {
        val (a, account, ids) = signedIn("Mail")
        val id = ids.single()
        server.cut = { m, p -> (m == "PUT" && p.startsWith("/items")).also { if (it) server.cut = { _, _ -> false } } }
        edit(id, "new")
        assertEquals(1, repo.vault.value!!.changes.waiting)
        repo.sync()
        settled()
        assertEquals("new", server.item(a, account, id)!!.login!!.password)
        assertEquals("not sent again", 1, server.count("PUT /items/$id"))
    }

    /** The connection broke and the same request went out twice: the second one is refused because of the first. */
    @Test
    fun aRequestThatArrivedTwiceIsNoConflict() = phone().run {
        val (a, account, ids) = signedIn("Mail")
        val id = ids.single()
        server.refuseAfter = { p -> if (p.startsWith("/items/")) { server.refuseAfter = { null }; Refusal(409, "revision_conflict") } else null }
        edit(id, "new")
        assertEquals("new", server.item(a, account, id)!!.login!!.password)
        assertEquals("new", repo.vault.value!!.get(id)!!.item.login!!.password)
        assertEquals(1, server.count("PUT /items/$id"))
    }

    /** The new item arrived and another device moved it to the trash; what was typed here since is asked about, not dropped. */
    @Test
    fun aNewItemTrashedElsewhereKeepsWhatWasTypedSince() = phone().run {
        val (a, account, _) = signedIn()
        loseAnswer("POST")
        val id = repo.createItem(login("Shop", "one"), null)
        edit(id, "two")
        server.elsewhere(a, account, id, trashed = true)
        repo.sync()
        until("asked") { repo.vault.value!!.changes.conflicts == 1 }
        assertEquals("two", repo.conflictView(id)!!.mine!!.login!!.password)
        repo.resolveConflict(id, VaultRepository.ConflictChoice.Both)
        until("saved as a new item") { a.items.size == 2 }
        settled()
        assertEquals("two", server.item(a, account, a.items.keys.first { it != id })!!.login!!.password)
    }

    // ------------------------------------------------------------ attachments

    private val att = Attachment("11111111-1111-4111-8111-111111111111", "scan.pdf", 10, "k")

    @Test
    fun aFileIsListedOnce() = phone().run {
        val (a, account, ids) = signedIn("Passport")
        val id = ids.single()
        loseAnswer("PUT")
        val listing = FileListing(repo) {}
        listing.add(id, att)
        assertEquals(1, server.count("PUT /items/$id"))
        assertEquals(1, (server.item(a, account, id)!!.extra["attachments"] as kotlinx.serialization.json.JsonArray).size)
        assertTrue(!listing.unsure)
    }

    /** Nobody knows whether the item lists the file: it must not be deleted on the server. */
    @Test
    fun aFileThatMayBeListedIsNotDeleted() = phone().run {
        val (a, account, ids) = signedIn("Passport")
        val id = ids.single()
        server.after = { m, p -> if (m == "PUT" && p.startsWith("/items")) { server.on = { _, _ -> throw IOException("gone") }; throw IOException("lost") } }
        val listing = FileListing(repo) {}
        assertTrue(runCatching { listing.add(id, att) }.isFailure)
        assertTrue(listing.unsure)
        assertEquals(1, Attachments.read(server.item(a, account, id)!!).size)
    }

    /** A form opened before the file was added, whose listing lost its answer: saving it leaves the file in the list. */
    @Test
    fun aFormSavedOnTopOfAListingKeepsTheFile() = phone().run {
        val (a, account, ids) = signedIn("Passport")
        val id = ids.single()
        val opened = repo.vault.value!!.get(id)!!
        loseAnswer("PUT")
        assertTrue(runCatching { repo.updateItem(opened, Attachments.add(opened.item, listOf(att)), queueable = false) }.isFailure)
        repo.updateItem(opened, typed(opened, "new"))
        val item = server.item(a, account, id)!!
        assertEquals("new", item.login!!.password)
        assertEquals(listOf(att.id), Attachments.read(item).map { it.id })
    }

    @Test
    fun aRefusedListingIsCertain() = phone().run {
        val (a, account, ids) = signedIn("Passport")
        server.refuse = { p -> if (p.startsWith("/items/")) Refusal(507, "storage_full") else null }
        val listing = FileListing(repo) {}
        assertTrue(runCatching { listing.add(ids.single(), att) }.isFailure)
        assertTrue("a sync showed that it isn't listed", !listing.unsure)
        assertTrue(Attachments.read(server.item(a, account, ids.single())!!).isEmpty())
    }
}
