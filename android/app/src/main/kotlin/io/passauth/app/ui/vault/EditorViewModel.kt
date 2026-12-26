package io.passauth.app.ui.vault

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import io.passauth.app.data.Entry
import io.passauth.app.data.Item
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch
import java.util.UUID

/**
 * What is being typed in the item editor. [entry]: the item as it was when editing started (null: a
 * new one); its revision goes with the save, so a newer version from another device is a conflict.
 */
class EditorDraft(val entry: Entry?, private val original: Item, private val startVault: String) {
    var item by mutableStateOf(original)
    var vaultId by mutableStateOf(startVault)

    /**
     * A new item's id, the same for every Save of this editor: if an earlier Save reached the
     * server but its answer didn't come back, the next one doesn't add the item twice.
     */
    var newItemId: String = UUID.randomUUID().toString()
        private set

    /** The item with [newItemId] arrived and is in the trash now: what is typed here becomes an item of its own. */
    fun asAnotherItem() {
        newItemId = UUID.randomUUID().toString()
    }

    val changed: Boolean get() = item != original || vaultId != startVault
}

/**
 * Keeps the editor's draft, for one item at a time, in memory only: a ViewModel outlives the
 * activity being recreated, and a decrypted item never reaches the saved instance state, which
 * Android keeps outside the app and could hand to another item's editor. The draft goes when the
 * editor is left, when another item is opened and when the vault closes ([vault] turns null); it is
 * lost with the process.
 */
class EditorViewModel(
    vault: Flow<Any?>,
    scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate),
) : ViewModel(scope) {
    private var key: String? = null
    private var draft: EditorDraft? = null

    init {
        scope.launch { vault.collect { if (it == null) clear() } }
    }

    /** The draft of [key] (an item id, or a new item's kind); [make] starts one, also when another item's was kept. */
    fun draft(key: String, make: () -> EditorDraft): EditorDraft =
        draft?.takeIf { this.key == key } ?: make().also { this.key = key; draft = it }

    /** The draft of [key] when something was typed in it. */
    fun typed(key: String): EditorDraft? = draft?.takeIf { this.key == key && it.changed }

    fun clear() {
        key = null
        draft = null
    }
}
