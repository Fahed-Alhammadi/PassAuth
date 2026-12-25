package io.passauth.app.data

import kotlinx.coroutines.delay

/** Saves the item with a file that is on the server already added to its list ([Attachments]); one object per file. */
internal class FileListing(private val repo: VaultRepository, private val pause: suspend (Long) -> Unit = { delay(it) }) {
    /**
     * A save got no answer, and no sync since then showed whether it arrived: the item may list the file, so the file must
     * not be deleted. If it isn't listed after all, the item's page offers to clean it up ([Attachments.leftovers]).
     */
    var unsure = false
        private set

    /** Up to three tries, each starting from the item as last synced. A try that arrived although its answer got lost is enough. */
    suspend fun add(itemId: String, att: Attachment) {
        var attempt = 1
        while (true) {
            val entry = current(repo, itemId)
            if (listed(entry, att)) {
                unsure = false
                return
            }
            try {
                repo.updateItem(entry, Attachments.add(entry.item, listOf(att)), queueable = false)
                unsure = false
                return
            } catch (e: Exception) {
                if (e is UnreachableException || (e is ApiException && e.status >= 500)) unsure = true
                val last = attempt >= 3 || !again(e)
                if ((last && !unsure) || repo.vault.value == null) throw e
                if (!last) pause(1500L * attempt)
                val synced = runCatching { repo.sync() }
                synced.exceptionOrNull()?.let { if (it is kotlinx.coroutines.CancellationException) throw it }
                if (synced.isSuccess && repo.vault.value?.offline == false) unsure = false
                if (last) {
                    if (!unsure && repo.vault.value?.get(itemId)?.let { listed(it, att) } == true) return
                    throw e
                }
            }
            attempt++
        }
    }

    private fun listed(entry: Entry, att: Attachment) = Attachments.read(entry.item).any { it.id.equals(att.id, true) }

    /** Worth trying the save again after a sync: not an answer that will stay the same (a full storage, a gone item). */
    private fun again(e: Exception) = when {
        // A vault held back for its manifest warning stays held until the user resolves it.
        e is UserException && (e.message == Manifests.HELD || e.message == Manifests.UNCHECKED) -> false
        else -> e !is ApiException || e.status == 409 || e.status == 429 || (e.status >= 500 && e.status != 507)
    }

    companion object {
        /** The item as last synced, or why it can't be changed. */
        fun current(repo: VaultRepository, itemId: String): Entry {
            val v = repo.vault.value ?: throw UserException("The vault is locked. Unlock it and try again.")
            return v.get(itemId) ?: throw UserException("This item is no longer in your vault. It may have been deleted on another device.")
        }
    }
}
