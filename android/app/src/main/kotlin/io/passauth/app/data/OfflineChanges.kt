package io.passauth.app.data

import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/*
 * Offline changes (ARCHITECTURE "Offline changes (waiting to sync)"): an item created, edited or
 * moved to the trash while the server can't be reached waits on this phone, sealed with the account
 * key, and is sent later. Everything here is pure (JVM-tested in OfflineChangesTest); the
 * repository does the requests and the storage.
 */

/** The exact body of the last attempt of a change that may have reached the server. */
@Serializable
data class SentBody(
    val key: String,
    val data: String,
    @SerialName("key_epoch") val keyEpoch: Long? = null,
) {
    /** The hash of [data], for telling later whether the server has it. */
    val hash: String get() = hashOf(data)

    companion object {
        fun hashOf(data: String): String =
            java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(data.encodeToByteArray()))
    }
}

@Serializable
enum class ChangeKind {
    @SerialName("create") Create,
    @SerialName("edit") Edit,
    @SerialName("trash") Trash,
}

@Serializable
enum class ChangeState {
    @SerialName("waiting") Waiting,
    @SerialName("held") Held,
    @SerialName("conflict") Conflict,
}

/**
 * One waiting change (one per item). [item]: the decrypted item as the editor saved it (create/edit); of a trash what
 * was typed here before it and isn't on the server yet (null: nothing): it is sent first, so the trash holds it.
 */
@Serializable
data class OfflineChange(
    val id: String,
    val kind: ChangeKind,
    @SerialName("vault_id") val vaultId: String,
    @SerialName("item_id") val itemId: String,
    @SerialName("base_revision") val baseRevision: Long? = null,
    val item: JsonObject? = null,
    val sent: SentBody? = null,
    @SerialName("created_at") val createdAt: Long,
    val state: ChangeState = ChangeState.Waiting,
    val reason: String? = null,
    /** The hashes ([SentBody.hash]) of attempts before [sent]: any of them may have reached the server, also late. */
    @OptIn(ExperimentalSerializationApi::class) @EncodeDefault(EncodeDefault.Mode.NEVER) val earlier: Set<String> = emptySet(),
    /** A trash: its request went out over [baseRevision], so it may have arrived. */
    @SerialName("trash_sent") @OptIn(ExperimentalSerializationApi::class) @EncodeDefault(EncodeDefault.Mode.NEVER) val trashSent: Boolean = false,
) {
    /** Whether the server's [data] is what this phone sent for the change, in any attempt. */
    fun hasSent(data: String): Boolean = data == sent?.data || (earlier.isNotEmpty() && SentBody.hashOf(data) in earlier)
}

/** The list of one account, as sealed: `{"version": 1, "changes": [...]}`. */
@Serializable
data class OfflineList(
    val version: Int = 1,
    val changes: List<OfflineChange> = emptyList(),
) {
    fun of(itemId: String): OfflineChange? = changes.firstOrNull { it.itemId == itemId }

    val waiting: Int get() = changes.count { it.state != ChangeState.Conflict }
    val conflicts: Int get() = changes.count { it.state == ChangeState.Conflict }
}

/** How the server holds an item now, as far as sending a change needs to know ([vaultId]: the vault it is in now). */
data class ServerRow(val revision: Long?, val data: String?, val trashed: Boolean, val vaultId: String? = null)

/** A change from this phone's point of view against [ServerRow]: what to do next. */
sealed interface SendDecision {
    /** The server already has it (or nothing is left to do): the change goes. */
    data object Done : SendDecision

    /** Send the request now. */
    data object Send : SendDecision

    /**
     * An earlier attempt landed but the change's item is newer than what it sent (a later save was
     * merged into the change): send the item as an edit over the server's current row.
     */
    data object EditOver : SendDecision

    /** A trash whose item was changed here before and never sent: that goes first, then the trash. */
    data object ItemFirst : SendDecision

    /** A create that never went out, whose id the server holds: send under a new id. */
    data object NewId : SendDecision

    /** The user decides; [deleted]: the item is gone from the server (or in its trash). */
    data class Conflict(val deleted: Boolean) : SendDecision
}

/** After a failed send. */
sealed interface SendFailure {
    /** No answer from the server: stop and try again later (the change stays waiting). */
    data object Stop : SendFailure

    /** Sync and decide again. */
    data object Again : SendFailure

    /** Not sent; said with [reason] until things change. */
    data class Held(val reason: String) : SendFailure

    /** Changed on another device: the user decides. */
    data object Conflict : SendFailure
}

/** A field shown in the conflict sheet: this phone's value and the server's, marked when they differ. */
data class FieldDiff(val label: String, val mine: String, val theirs: String, val secret: Boolean = false) {
    val differs: Boolean get() = mine != theirs
}

object OfflineChanges {
    /** At most this many changes wait per account. */
    const val MAX = 500

    /** Retries of a send that met `revision_conflict` (then a conflict) or a manifest/key change (then held). */
    const val ATTEMPTS = 3

    private const val MAX_ATTEMPTS_KNOWN = 100

    const val TOO_MANY = "Too many changes are waiting. Connect to the internet before making more."
    const val NEEDS_CONNECTION = "You're offline. This needs a connection."
    const val HAS_WAITING_CHANGE = "This item has a change waiting to sync. Try again once it's sent."
    const val TRASHED_OFFLINE = "This item is in the trash. Restoring it needs a connection."
    const val UNREADABLE = "PassAuth couldn't read the changes waiting on this device. Try again once you're online."
    const val SIGN_IN_STOPPED = "You weren't signed in. The waiting changes are still on this phone."
    const val FILES_STAY = "The attached files stay with the original item. The new item doesn't have them."
    const val FILES_GONE = "The attached files were deleted with the item. The new item doesn't have them."
    const val WAITING = "Waiting to sync"
    const val CONFLICT = "Changed on another device"
    const val DISCARD = "Discard this change"
    const val DISCARD_CONFIRM = "Your change to this item will be lost."
    const val COPY_SUFFIX = " (offline copy)"

    const val DELETED = "Deleted on another device."
    const val CHANGED_ELSEWHERE = "The item changed on the server. Try again."
    const val UNREADABLE_CHANGE = "This change can't be read."
    const val CANT_OPEN = "This item can't be opened on this device."
    const val VAULT_GONE = "This vault is no longer available."
    const val READ_ONLY = "You can no longer change items in this vault."
    const val VAULT_WARNING = "This vault's record of changes needs your review first."

    fun marker(c: OfflineChange): String = when (c.state) {
        ChangeState.Waiting -> WAITING
        ChangeState.Held -> "Not sent: ${c.reason ?: "Try again later."}"
        ChangeState.Conflict -> CONFLICT
    }

    /** The sync status line ("3 changes waiting to sync"), decisions first; null with nothing waiting. */
    fun status(list: OfflineList): String? = when {
        list.conflicts > 0 -> if (list.conflicts == 1) "1 change needs your decision" else "${list.conflicts} changes need your decision"
        list.waiting > 0 -> if (list.waiting == 1) "1 change waiting to sync" else "${list.waiting} changes waiting to sync"
        else -> null
    }

    /** The warning before Log out, Change server, removing or deleting the account; null when nothing waits. */
    fun lostWarning(count: Int): String? = when {
        count <= 0 -> null
        count == 1 -> "1 change hasn't been sent and will be lost."
        else -> "$count changes haven't been sent and will be lost."
    }

    /** Change server on the sign-in page: nothing is deleted yet, and the same account finds its changes again. */
    fun changeServerWarning(count: Int): String? = when {
        count <= 0 -> null
        count == 1 -> "1 change hasn't been sent. It's kept only if you sign in to the same account again."
        else -> "$count changes haven't been sent. They're kept only if you sign in to the same account again."
    }

    /** Whose the changes are that signing in to another account would delete. */
    fun othersChanges(count: Int): String =
        if (count == 1) "It belongs to another account that was signed in on this phone. To send it, sign in to that account instead."
        else "They belong to another account that was signed in on this phone. To send them, sign in to that account instead."

    /**
     * Does a write that failed with [e] wait in the list? Only when the server didn't answer (no
     * network, DNS, refused or reset connection, TLS, timeout: [UnreachableException]) or answered
     * 502/503/504 (a proxy in front of it). Never for any other answer.
     */
    fun shouldWait(e: Throwable): Boolean = e is UnreachableException || (e is ApiException && e.status in 502..504)

    /**
     * [next] merged into [list] (one change per item, rules of the contract). Throws [UserException]
     * ([TOO_MANY]) for a new change beyond [MAX], ([TRASHED_OFFLINE]) for an edit of an item trashed offline.
     */
    fun add(list: OfflineList, next: OfflineChange, max: Int = MAX): OfflineList {
        val at = list.changes.indexOfFirst { it.itemId == next.itemId }
        if (at < 0) {
            if (list.changes.size >= max) throw UserException(TOO_MANY)
            return list.copy(changes = list.changes + next)
        }
        val old = list.changes[at]
        val one = when (old.kind) {
            ChangeKind.Create -> when (next.kind) {
                ChangeKind.Create, ChangeKind.Edit -> old.copy(item = next.item, state = ChangeState.Waiting, reason = null)
                // What was typed goes along: the item can be restored from the trash with it.
                ChangeKind.Trash -> old.copy(kind = ChangeKind.Trash, baseRevision = null, state = ChangeState.Waiting, reason = null)
            }
            ChangeKind.Edit -> when (next.kind) {
                // A decision that stands stays to be made; anything else is decided again.
                ChangeKind.Create, ChangeKind.Edit -> old.copy(item = next.item, state = if (old.state == ChangeState.Conflict) ChangeState.Conflict else ChangeState.Waiting, reason = old.reason.takeIf { old.state == ChangeState.Conflict })
                ChangeKind.Trash -> old.copy(kind = ChangeKind.Trash, state = ChangeState.Waiting, reason = null)
            }
            ChangeKind.Trash -> when (next.kind) {
                ChangeKind.Trash -> old
                else -> throw UserException(TRASHED_OFFLINE)
            }
        }
        // Tries sent before either of them stay known.
        val merged = one.copy(earlier = one.earlier + next.earlier)
        return list.copy(changes = list.changes.mapIndexed { i, c -> if (i == at) merged else c })
    }

    /** [list] without the change of [itemId]. */
    fun remove(list: OfflineList, itemId: String): OfflineList = list.copy(changes = list.changes.filter { it.itemId != itemId })

    /** [list] with [c] in place of the change of the same item (added at the end when there is none). */
    fun put(list: OfflineList, c: OfflineChange): OfflineList =
        if (list.changes.any { it.itemId == c.itemId }) list.copy(changes = list.changes.map { if (it.itemId == c.itemId) c else it })
        else list.copy(changes = list.changes + c)

    /**
     * What to do with [c] against the server's row of its item ([row] null: the server has no such
     * item). [same]: the change's item equals the server's decrypted item (ignoring `rev` and
     * `format`, see [sameContent]), so there is nothing left to send, whoever encrypted it (a new vault
     * key encrypts everything again). A row that holds what any attempt sent ([OfflineChange.hasSent]) is
     * this phone's own: a later save merged into the change goes on top of it.
     */
    fun decide(c: OfflineChange, row: ServerRow?, same: Boolean = false): SendDecision {
        val landed = row?.data != null && c.hasSent(row.data)
        return when (c.kind) {
            ChangeKind.Create -> when {
                row == null -> SendDecision.Send
                same -> SendDecision.Done
                // It arrived, and another device moved it to the trash; what was typed here since isn't lost without asking.
                landed && row.trashed -> SendDecision.Conflict(deleted = true)
                landed -> SendDecision.EditOver
                // It went out before, so the item is this one: it arrived, and another device changed it since.
                c.sent != null || c.earlier.isNotEmpty() -> SendDecision.Conflict(deleted = row.trashed)
                else -> SendDecision.NewId
            }
            ChangeKind.Edit -> when {
                // Deleted for good on another device; one in the trash is treated alike (this app has no trash to edit in).
                row == null || row.trashed -> SendDecision.Conflict(deleted = true)
                same -> SendDecision.Done
                landed -> SendDecision.EditOver
                row.revision != null && row.revision == c.baseRevision -> SendDecision.Send
                else -> SendDecision.Conflict(deleted = false)
            }
            ChangeKind.Trash -> {
                // What was typed here before the trash and isn't there yet: it goes first.
                val unsent = c.item != null && !same
                val unchanged = row?.revision != null && row.revision == c.baseRevision
                when {
                    // A new item goes first; what was typed into one that another device deleted for good is asked about.
                    row == null -> if (!unsent) SendDecision.Done else if (c.baseRevision == null) SendDecision.ItemFirst else SendDecision.Conflict(deleted = true)
                    // Another device trashed it as it was: what was typed here can't be saved into the trash.
                    row.trashed -> if (unsent) SendDecision.Conflict(deleted = true) else SendDecision.Done
                    // The trash went out over another revision: it may have arrived, and another device restored the item since.
                    !unchanged && (c.trashSent || !landed) -> SendDecision.Conflict(deleted = false)
                    unsent -> SendDecision.ItemFirst
                    else -> SendDecision.Send
                }
            }
        }
    }

    /**
     * The same item content, ignoring what a send stamps on its own: the edit counter (`rev`, counted
     * up by the core), `format` (stamped by the core) and the times (stamped again at each attempt).
     */
    fun sameContent(a: Item, b: Item): Boolean {
        fun plain(i: Item) = i.copy(format = null, createdAt = 0, updatedAt = 0, extra = JsonObject(i.extra - "rev"))
        return plain(a) == plain(b)
    }

    /** [now] is [was] encrypted again under another revision (the vault got a new key): nobody changed the item. */
    fun encryptedAgain(was: Entry, now: Entry): Boolean =
        now.vaultId == was.vaultId && now.revision != was.revision && now.enc.data != was.enc.data && sameContent(now.item, was.item)

    /**
     * [c] after its item was only encrypted again ([encryptedAgain]): it started from [now] as much as from [was], and a try
     * that is [was] is [now] too. Not a trash that went out: another device may have restored the item since.
     */
    fun afterNewKey(c: OfflineChange, was: Entry, now: Entry): OfflineChange = if (c.state == ChangeState.Conflict || c.trashSent) c else c.copy(
        baseRevision = if (c.baseRevision == was.revision) now.revision else c.baseRevision,
        earlier = if (c.hasSent(was.enc.data)) c.earlier + SentBody.hashOf(now.enc.data) else c.earlier,
    )

    /**
     * A change is held, not sent, when its vault is gone, the user can no longer write to it, or the
     * vault didn't pass this sync's checks ([ManifestState.Unresolved] / [ManifestState.Unchecked];
     * vaults refused by signed sharing are not in [vault] at all). Null: it may be sent.
     */
    fun holdReason(vault: VaultInfo?): String? = when {
        vault == null -> VAULT_GONE
        vault.role == Role.Read -> READ_ONLY
        vault.manifest == ManifestState.Unresolved -> VAULT_WARNING
        vault.manifest == ManifestState.Unchecked -> Manifests.UNCHECKED
        else -> null
    }

    /**
     * After a send failed with [e] on its [attempt]th try (1-based): no answer → stop; the item
     * changed meanwhile → decide again (then a conflict); a manifest or key change → again (then
     * held); anything else → held, in the app's words ([words]).
     */
    fun afterFailure(e: Throwable, attempt: Int, words: (Throwable) -> String): SendFailure {
        if (shouldWait(e)) return SendFailure.Stop
        val revision = e is ConflictException || (e is ApiException && e.status == 409 && e.hasCode("revision_conflict"))
        if (revision) return if (attempt < ATTEMPTS) SendFailure.Again else SendFailure.Conflict
        val stale = e is ItemWrites.StaleCopy || Manifests.isConflict(e) || ItemWrites.vaultKeyChanged(e) || e.message == Manifests.CHANGED_ELSEWHERE ||
            // Gone or in the trash since, found out while it was sent: that is asked about.
            e.message == ItemWrites.DELETED_ELSEWHERE
        if (stale && attempt < ATTEMPTS) return SendFailure.Again
        return SendFailure.Held(words(e))
    }

    /**
     * "Keep both" / "Save mine as a new item": this phone's version as a new item in the same vault, without the
     * attached files: they are encrypted for the original item, and removing one from a copy would delete it there.
     */
    fun asNew(c: OfflineChange, newItemId: String, newChangeId: String, rename: (JsonObject) -> JsonObject): OfflineChange = c.copy(
        id = newChangeId, kind = ChangeKind.Create, itemId = newItemId, baseRevision = null,
        item = c.item?.let { JsonObject(rename(it) - "attachments") }, sent = null, earlier = emptySet(), trashSent = false, state = ChangeState.Waiting, reason = null,
    )

    /**
     * A write this phone was told had failed, which may be stored all the same: [hash] of what was sent, the item it was
     * made from and the item it saved ([from] null: a new item's).
     */
    class OwnTry(val hash: String, val from: Item?, val to: Item)

    /**
     * The hashes of [tries] a later change may be saved over without a question: it started from the item [start] and
     * saves [next] (null: moves it to the trash). A new item's tries always; an edit's only when
     * - it was made from what [start] shows, or from such a try: else it holds another device's change that the later one
     *   never saw;
     * - [next] takes nothing of it back without knowing it: a star set on the item as it was before must not bring its old
     *   password back, and a second passkey must not push out the first.
     */
    fun covered(tries: List<OwnTry>, start: Item, next: Item?): Set<String> {
        val known = mutableListOf(start)
        val out = mutableSetOf<String>()
        for (t in tries) {
            if (t.from != null) {
                if (known.none { sameContent(it, t.from) }) continue
                known += t.to
                if (next != null && undoes(start, t.to, next)) continue
            }
            out += t.hash
        }
        return out
    }

    /** Something [tried] changed in [start] is in [next] as it was in [start]. */
    private fun undoes(start: Item, tried: Item, next: Item): Boolean {
        fun lost(s: JsonElement, t: JsonElement, n: JsonElement): Boolean {
            if (t == s || n == t) return false
            if (n == s) return true
            // Websites, passkeys, custom fields, tags: each on its own, so another one added here doesn't push out the one that was saved.
            if (t is JsonArray || (t is JsonNull && s is JsonArray)) {
                val (was, tried, now) = listOf(byName(s), byName(t), byName(n))
                // One that was new in [tried] must be there as it was saved: another one can have the same name.
                return (was.keys + tried.keys).any { if (it in was) lost(was.getValue(it), tried[it] ?: JsonNull, now[it] ?: JsonNull) else now[it] != tried[it] }
            }
            if (t !is JsonObject || n !is JsonObject || (s !is JsonObject && s !is JsonNull)) return false
            val was = s as? JsonObject ?: JsonObject(emptyMap())
            return (was.keys + t.keys).any { lost(was[it] ?: JsonNull, t[it] ?: JsonNull, n[it] ?: JsonNull) }
        }
        // Set by saving; replaced passwords and the file list are joined when the save goes over the other.
        fun content(i: Item) = JsonObject(ItemCodec.encodeJson(i) - setOf("rev", "format", "created_at", "updated_at", "password_history", "attachments"))
        return lost(content(start), content(tried), content(next))
    }

    /** The entries of a list by what tells them apart (a passkey's id, a website's address, a field's name; else the entry itself), the same one twice counted. */
    private fun byName(list: JsonElement): JsonObject {
        val out = mutableMapOf<String, JsonElement>()
        for (e in list as? JsonArray ?: return JsonObject(out)) {
            val name = (e as? JsonObject)?.let { it["credential_id"] ?: it["url"] ?: it["name"] } ?: e
            out[generateSequence(0) { it + 1 }.map { "$name $it" }.first { it !in out }] = e
        }
        return JsonObject(out)
    }

    /** [c] about to be sent as [body]; the attempts before it stay known (the newest [MAX_ATTEMPTS_KNOWN]). */
    fun sending(c: OfflineChange, body: SentBody): OfflineChange =
        c.copy(sent = body, earlier = (c.earlier + listOfNotNull(c.sent?.hash)).toList().takeLast(MAX_ATTEMPTS_KNOWN).toSet())

    /**
     * [c] with the file list of the server's item as it is now ([server] null: not there, or it can't be read): files are
     * added and removed only online, so an offline change never has a newer list than the server's.
     */
    fun withServerFiles(c: OfflineChange, server: Item?): OfflineChange {
        val item = c.item ?: return c
        server ?: return c
        val files = server.extra["attachments"]
        if (files == item["attachments"]) return c
        return c.copy(item = JsonObject(if (files == null) item - "attachments" else item + ("attachments" to files)))
    }

    /**
     * The list kept on a signed-out record ([moved]) joined to [list] when the same account signs in on another one. An
     * item changed in both keeps the change of [list]; the other one becomes a new item (ids from [newIds]: item, change).
     */
    fun joined(list: OfflineList, moved: List<OfflineChange>, newIds: (OfflineChange) -> Pair<String, String>): OfflineList {
        var out = list
        for (c in moved) {
            // Moved already: the app was ended before the old record went.
            if (out.changes.any { it.id == c.id }) continue
            val both = out.of(c.itemId) != null
            if (both && c.item == null) continue
            val (item, change) = newIds(c)
            out = out.copy(changes = out.changes + if (!both) c else asNew(c, item, change) { o -> JsonObject(o + ("name" to JsonPrimitive(name(o) + COPY_SUFFIX))) })
        }
        return out
    }

    /** The item's name in its JSON ("" when it has none). */
    fun name(item: JsonObject): String = (item["name"] as? JsonPrimitive)?.contentOrNull.orEmpty()

    /**
     * [mine] going over [theirs]: no password of either is lost. The one replaced now ([at]) comes first in the history,
     * then the other version's history, then this one's, each once (the iPhone app's `Item.replacing`).
     */
    fun keepingPasswords(mine: Item, theirs: Item, at: Long): Item {
        val old = theirs.login?.password.orEmpty()
        val replaced = if (mine.login == null || old.isEmpty() || old == mine.login.password) emptyList() else listOf(PasswordChange(old, at))
        return mine.copy(passwordHistory = (replaced + theirs.passwordHistory + mine.passwordHistory).distinctBy { it.password }.take(20))
    }

    /** "Keep mine" / "Move to trash anyway": the change again, now over the server's [revision] (a new item that arrived is an edit from here). */
    fun over(c: OfflineChange, revision: Long?): OfflineChange =
        c.copy(kind = if (c.kind == ChangeKind.Create) ChangeKind.Edit else c.kind, baseRevision = revision, trashSent = false, sent = null, earlier = c.earlier + listOfNotNull(c.sent?.hash), state = ChangeState.Waiting, reason = null)

    /**
     * "Move to trash anyway" over [theirs]: their version goes to the trash as it is, with the password that was typed here
     * ([mine]) in its history. Null: it has everything already.
     */
    fun trashedOver(theirs: Item, mine: Item, at: Long): Item? = keepingPasswords(theirs, mine, at).takeIf { !sameContent(it, theirs) }

    /** The conflict sheet's rows: every field either version has, in the editor's order. */
    fun differences(mine: Item, theirs: Item): List<FieldDiff> {
        val rows = mutableListOf<FieldDiff>()
        fun add(label: String, a: String, b: String, secret: Boolean = false) {
            if (a.isNotEmpty() || b.isNotEmpty()) rows += FieldDiff(label, a, b, secret)
        }
        add("Name", mine.name, theirs.name)
        add("Folder", mine.folder.orEmpty(), theirs.folder.orEmpty())
        val ml = mine.login
        val tl = theirs.login
        if (ml != null || tl != null) {
            add("Username", ml?.username.orEmpty(), tl?.username.orEmpty())
            add("Password", ml?.password.orEmpty(), tl?.password.orEmpty(), secret = true)
            add("Websites", ml?.urls.orEmpty().joinToString("\n") { it.url }, tl?.urls.orEmpty().joinToString("\n") { it.url })
            add("Setup key", ml?.totp.orEmpty(), tl?.totp.orEmpty(), secret = true)
            val mp = ml?.passkeys.orEmpty().size
            val tp = tl?.passkeys.orEmpty().size
            fun ids(l: Login?) = l?.passkeys.orEmpty().map { it.credentialId }.toSet()
            if (mp + tp > 0) add("Passkeys", mp.toString(), if (mp == tp && ids(ml) != ids(tl)) "$tp (not the same)" else tp.toString())
        }
        val mc = mine.card
        val tc = theirs.card
        if (mc != null || tc != null) {
            add("Cardholder", mc?.cardholderName.orEmpty(), tc?.cardholderName.orEmpty())
            add("Card number", mc?.number.orEmpty(), tc?.number.orEmpty(), secret = true)
            add("Expires", listOfNotNull(mc?.expMonth?.ifEmpty { null }, mc?.expYear?.ifEmpty { null }).joinToString("/"), listOfNotNull(tc?.expMonth?.ifEmpty { null }, tc?.expYear?.ifEmpty { null }).joinToString("/"))
            add("Security code", mc?.code.orEmpty(), tc?.code.orEmpty(), secret = true)
        }
        if (mine.identity != null || theirs.identity != null) {
            fun text(i: Identity?) = i?.let {
                listOf(
                    listOf(it.title, it.firstName, it.middleName, it.lastName).filter(String::isNotEmpty).joinToString(" "),
                    it.company, it.email, it.phone, it.address1, it.address2,
                    listOf(it.postalCode, it.city, it.state).filter(String::isNotEmpty).joinToString(" "), it.country, it.username,
                ).filter(String::isNotEmpty).joinToString("\n")
            }.orEmpty()
            fun ids(i: Identity?) = i?.let { listOf(it.ssn, it.passportNumber, it.licenseNumber).filter(String::isNotEmpty).joinToString("\n") }.orEmpty()
            add("Personal details", text(mine.identity), text(theirs.identity))
            add("ID numbers", ids(mine.identity), ids(theirs.identity), secret = true)
        }
        if (mine.sshKey != null || theirs.sshKey != null) {
            add("SSH key", mine.sshKey?.fingerprint.orEmpty(), theirs.sshKey?.fingerprint.orEmpty())
        }
        val mf = mine.fields.joinToString("\n") { "${it.name}: ${if (it.type == FieldType.Hidden) "••••" else it.value}" }
        val tf = theirs.fields.joinToString("\n") { "${it.name}: ${if (it.type == FieldType.Hidden) "••••" else it.value}" }
        add("Custom fields", mf, tf)
        add("Notes", mine.notes, theirs.notes)
        add("Favorite", if (mine.favorite) "Yes" else "", if (theirs.favorite) "Yes" else "")
        return rows
    }

    /**
     * The entries shown: [base] (the checked offline copy) with [list] on top. Created items appear
     * ([make] with no base entry), edits show the new content, items moved to the trash leave the
     * list, except while the trash waits for the user's decision, or the server refused what was typed
     * before it (the item is still there). [decode]
     * reads a change's item; one that can't be read leaves the entry as it is.
     */
    fun <E> overlay(base: List<E>, list: OfflineList, idOf: (E) -> String, make: (OfflineChange, Item, E?) -> E, decode: (JsonObject) -> Item?): List<E> {
        if (list.changes.isEmpty()) return base
        fun refused(c: OfflineChange) = c.state == ChangeState.Held && c.item != null
        val byItem = list.changes.associateBy { it.itemId }
        val out = ArrayList<E>(base.size + list.changes.size)
        val seen = HashSet<String>()
        for (e in base) {
            val id = idOf(e)
            seen += id
            val c = byItem[id]
            when {
                c == null -> out += e
                c.kind == ChangeKind.Trash && c.state == ChangeState.Conflict -> out += e
                c.kind == ChangeKind.Trash && !refused(c) -> Unit
                else -> out += (c.item?.let(decode)?.let { make(c, it, e) } ?: e)
            }
        }
        for (c in list.changes) {
            if (c.itemId in seen || (c.kind == ChangeKind.Trash && c.state != ChangeState.Conflict && !refused(c))) continue
            val item = c.item?.let(decode) ?: continue
            out += make(c, item, null)
        }
        return out
    }
}

/** No answer from the server (network, DNS, connection, TLS, timeout); [reason]: which of them, as far as it is known. */
class UnreachableException(val reason: Unreachable = Unreachable.Other) : UserException(UNREACHABLE)
