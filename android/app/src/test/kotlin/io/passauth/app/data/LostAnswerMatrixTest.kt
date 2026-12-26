package io.passauth.app.data

import io.passauth.core.Account
import io.passauth.core.newId
import java.io.IOException
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Every pair of changes on this phone, with every way an answer can go missing and every change another device can make in
 * between. Whatever happens, nothing disappears without a question or an error: no password, no file and no change of
 * the other device, and no item is there twice.
 */
class LostAnswerMatrixTest {
    private enum class Op { Nothing, Create, Edit, SameForm, Star, Trash, Restore, Purge, File, Move }

    /** How a request of this phone ends. */
    private enum class Answer { Fine, FailedButArrived, Lost, NeverArrived, Offline }

    private enum class Other { Nothing, Edit, File, Trash, Restore, Delete, RestoreAndEdit, Move }

    private val server = FakeVaultServer()
    private val phone = TestPhone(server)
    private lateinit var account: ServerAccount
    private lateinit var keys: Account
    private val wrong = mutableListOf<String>()
    private var cases = 0

    @After
    fun stop() = phone.stop()

    private fun run(block: suspend TestPhone.() -> Unit) = runBlocking {
        withContext(phone.main) {
            withTimeout(500_000) {
                val (a, k, _) = server.addAccount("alex@example.com", "correct horse battery")
                account = a
                keys = k
                server.addVault(a, k, "Other")
                phone.signIn(server, "alex@example.com", "correct horse battery")
                phone.until("the vault") { phone.repo.vault.value?.offline == false }
                phone.block()
            }
        }
        assertTrue("${wrong.size} of $cases:\n" + wrong.take(60).joinToString("\n"), wrong.isEmpty())
    }

    private fun answer(how: Answer) {
        fun write(m: String, p: String) = m != "GET" && p.startsWith("/items")
        server.on = { m, p -> if (how == Answer.NeverArrived && write(m, p)) throw IOException("gone") }
        server.after = { m, p -> if (how == Answer.Lost && write(m, p)) throw IOException("lost") }
        server.refuseAfter = { p -> if (how == Answer.FailedButArrived && p.startsWith("/items")) Refusal(500, "internal") else null }
        phone.repo.networkAvailable = { how != Answer.Offline }
    }

    private fun file(name: String) = Attachment(java.util.UUID.nameUUIDFromBytes(name.toByteArray()).toString(), name, 10, "k")
    private fun files(i: Item?) = Attachments.read(i).map { it.name }.toSet()
    private fun passwords(i: Item?): Set<String> = i?.let { it.passwordHistory.map { p -> p.password }.toSet() + it.login!!.password }.orEmpty()

    /** One item's life: what was typed or added where, and what must be found at the end. */
    private inner class Story(val what: String, val new: Boolean) {
        var id = newId()
        var opened: Entry? = null
        val typed = mutableSetOf<String>()
        val added = mutableSetOf<String>()

        /** The other device's note: gone means its change was overwritten. */
        var note: String? = null
        var starred = false
        var asked = false

        /** The new item's form is still open: its save failed. */
        var formOpen = false
        var n = 0
        var items = 1

        /** The item was deleted for good, by whom it may. */
        var deleted = false
        var trashedHere: Boolean? = null

        fun there() = server.item(account, keys, id)
        fun row() = account.items[id]
        fun otherVault(now: String) = account.vaults.map { it.str("id") }.first { it != now }
        fun inTrash() = row()?.get("deleted_at")?.let { it.toString() != "null" }

        suspend fun act(op: Op, how: Answer) {
            answer(how)
            val v = phone.repo.vault.value!!
            val shown = v.get(id)
            val binned = v.trashed(id)
            val password = "$op-${n++}"
            var may = ""
            val before = passwords(there())
            val failed = runCatching {
                when (op) {
                    Op.Nothing -> Unit
                    Op.Create, Op.SameForm -> if (op == Op.Create || opened != null || formOpen) {
                        may = password
                        val from = opened
                        if (from == null) phone.repo.createItem(login("Item", password), null, id)
                        else phone.repo.updateItem(from, from.item.copy(login = from.item.login!!.copy(password = password)))
                    }
                    Op.Edit -> shown?.let {
                        may = password
                        opened = it
                        phone.repo.updateItem(it, it.item.copy(login = it.item.login!!.copy(password = password)))
                    }
                    Op.Star -> shown?.let { phone.repo.setFavorite(it, true); starred = true }
                    Op.Trash -> shown?.let { phone.repo.trashItem(it); trashedHere = true }
                    Op.Restore -> binned?.let { phone.repo.restoreItem(it); trashedHere = false }
                    Op.Purge -> binned?.let { e ->
                        phone.repo.purgeItem(e)
                        // What the user saw may go.
                        typed -= passwords(e.item)
                        added -= files(e.item)
                        if (note != null && e.item.notes == note) note = null
                        deleted = there() == null
                    }
                    Op.Move -> shown?.let { phone.repo.moveItem(it, otherVault(it.vaultId)) }
                    Op.File -> shown?.let {
                        FileListing(phone.repo) {}.add(id, file(password))
                        added += password
                    }
                }
            }.exceptionOrNull()
            if (failed == null && may.isNotEmpty()) typed += may
            if (opened == null) formOpen = failed != null && (op == Op.Create || op == Op.SameForm)
            if (failed is ConflictException || failed?.message == ItemWrites.DELETED_ELSEWHERE) asked = true
            check(failed == null || failed is UserException || failed is ApiException) { "$what: $failed" }
            // A purge the user was told had failed may have arrived.
            if (failed != null && op == Op.Purge && there() == null && binned != null) {
                typed -= passwords(binned.item)
                added -= files(binned.item)
                if (binned.item.notes == note) note = null
                deleted = true
            }
            check(before.isEmpty() || op != Op.Nothing || passwords(there()) == before)
        }

        fun elsewhere(o: Other) {
            val now = there()
            val row = row()
            if (o == Other.Nothing || now == null || row == null) return
            when (o) {
                Other.Edit, Other.RestoreAndEdit -> {
                    if (inTrash() == (o == Other.Edit)) return
                    val p = "theirs-${n++}"
                    server.elsewhere(account, keys, id, now.copy(notes = "note $p", login = now.login!!.copy(password = p), passwordHistory = listOf(PasswordChange(now.login!!.password, 1)) + now.passwordHistory))
                    typed += p
                }
                Other.File -> if (inTrash() == false) {
                    val f = "theirs-${n++}"
                    server.elsewhere(account, keys, id, Attachments.add(now, listOf(file(f))))
                    added += f
                }
                Other.Trash -> if (inTrash() == false) { server.elsewhere(account, keys, id, trashed = true); trashedHere = null }
                Other.Restore -> if (inTrash() == true) { server.elsewhere(account, keys, id, trashed = false); trashedHere = null }
                Other.Delete -> {
                    typed -= passwords(now)
                    added -= files(now)
                    note = null
                    deleted = true
                    synchronized(server) { account.items.remove(id); account.revision++; account.seq++ }
                }
                Other.Move -> if (inTrash() == false) server.elsewhere(account, keys, id, now, to = otherVault(row.str("vault_id")))
                Other.Nothing -> Unit
            }
        }

        suspend fun settle() {
            answer(Answer.Fine)
            repeat(2) {
                phone.repo.sync()
                phone.until("sent: $what") { phone.repo.vault.value!!.let { v -> !v.offline && v.changes.changes.none { c -> c.state == ChangeState.Waiting } } }
            }
        }

        fun change() = phone.repo.vault.value!!.changes.of(id)

        /** Everything there is of the item: on the server and waiting here. */
        fun check() {
            cases++
            val at = there()
            val c = change()
            val mine = c?.item?.let { ItemCodec.decodeJson(it) }
            val question = asked || c != null
            fun bad(why: String) { wrong += "$what: $why (server ${at?.let { passwords(it) }}, trash ${inTrash()}, waits ${c?.kind} ${c?.state})" }
            val all = account.items.keys.map { server.item(account, keys, it) }.flatMap { passwords(it) }
            for (p in typed) if (p !in all && p !in passwords(mine)) bad("password $p is gone")
            for (f in added) if (f !in files(at) && f !in files(mine)) bad("file $f is gone")
            if (note != null && at?.notes != note) bad("the other device's note is gone")
            if (starred && !question && !deleted && at?.favorite != true) bad("the star is gone")
            if (trashedHere == false && !question && inTrash() == true) bad("restored, and in the trash")
            if (account.items.size > items) bad("${account.items.size} items")
            if (deleted && !new && !question && at != null) bad("deleted for good and there again")
        }

        /** The user's answer to the question that is open. */
        suspend fun decide(choice: VaultRepository.ConflictChoice, how: Answer): Boolean {
            val view = phone.repo.conflictView(id) ?: return false
            val gone = view.theirs == null || view.change.reason == OfflineChanges.DELETED
            val trash = view.change.kind == ChangeKind.Trash && !(gone && view.change.item != null)
            val may = when {
                trash -> choice != VaultRepository.ConflictChoice.Both
                gone -> choice != VaultRepository.ConflictChoice.Mine
                else -> true
            }
            if (!may) return false
            when (choice) {
                VaultRepository.ConflictChoice.Mine -> if (!trash) note = null
                VaultRepository.ConflictChoice.Other -> {
                    typed -= passwords(view.change.item?.let { ItemCodec.decodeJson(it) }) - passwords(there())
                    starred = false
                }
                VaultRepository.ConflictChoice.Both -> { items = 2; starred = false }
            }
            answer(how)
            phone.repo.resolveConflict(id, choice)
            phone.until("decided: $what") { phone.repo.vault.value!!.let { v -> v.offline || v.changes.changes.none { c -> c.state == ChangeState.Waiting } } }
            return true
        }

        /** A sync that sends what waits; the sender's requests end like [how]. */
        suspend fun sending(how: Answer) {
            answer(if (how == Answer.Offline) Answer.Fine else how)
            if (how == Answer.Offline) return
            runCatching { phone.repo.sync() }
            phone.until("sent or held: $what") { phone.repo.vault.value!!.let { v -> v.offline || v.changes.changes.none { c -> c.state == ChangeState.Waiting } } }
        }

        suspend fun clear() {
            answer(Answer.Fine)
            if (change() != null) phone.repo.discardChange(id)
            synchronized(server) { account.items.clear(); account.revision++; account.seq++ }
            phone.repo.sync()
        }
    }

    /**
     * All of them take a quarter of an hour, so a run takes every [STEP]th (a prime, so every kind comes up);
     * `PASSAUTH_ALL_CASES=1` in the environment tells all. Run them all after a change to the offline list.
     */
    private var told = 0
    private val step = if (System.getenv("PASSAUTH_ALL_CASES") == "1") 1 else STEP

    private suspend fun story(what: String, new: Boolean, trashed: Boolean = false, body: suspend Story.() -> Unit) {
        if (told++ % step != 0) return
        val s = Story(what, new)
        if (!new) {
            server.elsewhere(account, keys, s.id, login("Item", "old"))
            if (trashed) server.elsewhere(account, keys, s.id, trashed = true)
            phone.repo.sync()
            s.opened = phone.repo.vault.value!!.get(s.id)
            s.typed += "old"
        }
        try {
            s.body()
            s.settle()
            s.check()
        } catch (e: Throwable) {
            wrong += "$what: $e"
        }
        s.clear()
    }

    private companion object { const val STEP = 41 }

    private val answers = Answer.entries
    private fun starts(op: Op) = listOf(op == Op.Restore || op == Op.Purge)

    /** Two changes here, the other device's in between, seen before the second one or not. */
    private suspend fun pairs(firsts: List<Op>) {
        for (first in firsts) for (trashed in starts(first)) for (h1 in answers) for (other in Other.entries) for (synced in listOf(false, true)) for (second in Op.entries) for (h2 in answers) {
            if (second == Op.Create || (second == Op.Nothing && h2 != Answer.Fine)) continue
            if (synced && h1 == Answer.Offline && other == Other.Nothing) continue
            story("$first/$h1, other $other, synced $synced, $second/$h2", first == Op.Create, trashed) {
                act(first, h1)
                elsewhere(other)
                if (synced) { answer(Answer.Fine); phone.repo.sync() }
                act(second, h2)
            }
        }
    }

    /**
     * Three changes: the first waits here, the sender's request for it ends in every way, and the form that was opened
     * before or after it is saved.
     */
    private suspend fun sent(firsts: List<Op>) {
        val seconds = listOf(Op.Nothing, Op.Edit, Op.SameForm, Op.Star, Op.Trash, Op.File, Op.Move)
        for (first in firsts) for (h1 in answers) for (second in seconds) for (h2 in listOf(Answer.Fine, Answer.Offline)) for (other in Other.entries) for (third in seconds + Op.Restore) for (late in listOf(false, true)) {
            if (second == Op.Nothing && h2 != Answer.Fine) continue
            story("$first/Offline, sent $h1, $second/$h2, other $other, synced $late, $third", first == Op.Create) {
                act(first, Answer.Offline)
                if (first == Op.Create) opened = phone.repo.vault.value!!.get(id)
                if (!late) elsewhere(other)
                sending(h1)
                act(second, h2)
                if (late) { elsewhere(other); sending(Answer.Fine) }
                act(third, Answer.Fine)
            }
        }
    }

    /** A question, every answer to it, every end of that answer's request, and another change of the other device before or after. */
    @Test fun everyAnswerToAQuestion() = run {
        val here = listOf(listOf(Op.Create), listOf(Op.Edit), listOf(Op.Star), listOf(Op.Trash), listOf(Op.Edit, Op.Trash), listOf(Op.Create, Op.Edit, Op.Trash), listOf(Op.Star, Op.Edit))
        val again = listOf(Other.Nothing, Other.Edit, Other.File, Other.Trash, Other.Delete)
        for (ops in here) for (o1 in listOf(listOf(Other.Edit), listOf(Other.File), listOf(Other.Edit, Other.File), listOf(Other.Trash), listOf(Other.Edit, Other.Trash), listOf(Other.Delete)))
            for (choice in VaultRepository.ConflictChoice.entries) for (how in answers - Answer.Offline) for (o2 in again) for (before in listOf(false, true)) {
                story("$ops, other $o1, $choice/$how, then $o2, before $before", ops[0] == Op.Create) {
                    // A new item arrived without an answer.
                    act(ops[0], if (ops[0] == Op.Create) Answer.Lost else Answer.Offline)
                    for (op in ops.drop(1)) act(op, Answer.Offline)
                    o1.forEach(::elsewhere)
                    settle()
                    if (before) elsewhere(o2)
                    if (!decide(choice, how)) return@story
                    if (!before) elsewhere(o2)
                    settle()
                    // Asked once more: the same answer, this time without trouble.
                    decide(choice, Answer.Fine)
                }
            }
    }

    @Test fun aNewItemSentLater() = run { sent(listOf(Op.Create)) }
    @Test fun anEditSentLater() = run { sent(listOf(Op.Edit)) }
    @Test fun aStarSentLater() = run { sent(listOf(Op.Star)) }
    @Test fun aTrashSentLater() = run { sent(listOf(Op.Trash)) }

    @Test fun aNewItemThenAnything() = run { pairs(listOf(Op.Create)) }
    @Test fun anEditThenAnything() = run { pairs(listOf(Op.Edit)) }
    @Test fun aStarThenAnything() = run { pairs(listOf(Op.Star)) }
    @Test fun aTrashThenAnything() = run { pairs(listOf(Op.Trash)) }
    @Test fun aRestoreThenAnything() = run { pairs(listOf(Op.Restore)) }
    @Test fun aPurgeThenAnything() = run { pairs(listOf(Op.Purge)) }
    @Test fun aFileThenAnything() = run { pairs(listOf(Op.File)) }
    @Test fun aMoveThenAnything() = run { pairs(listOf(Op.Move)) }
}
