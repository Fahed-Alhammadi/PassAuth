package io.passauth.app.ui.vault

import io.passauth.app.data.Item
import io.passauth.app.data.ItemKind
import io.passauth.app.data.Login
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** The item editor's draft: never another item's, never in the saved instance state, gone with the vault. */
class EditorDraftTest {
    private val vault = MutableStateFlow<Any?>("open")
    private val editor = EditorViewModel(vault, CoroutineScope(Dispatchers.Unconfined))
    private fun login(name: String, password: String) = Item(name = name, login = Login(password = password))
    private fun open(id: String, item: Item) = editor.draft(id) { EditorDraft(null, item, "v") }

    @Test
    fun aDraftNeverReachesAnotherItem() {
        val a = open("a", login("A", "secret-a"))
        a.item = a.item.copy(name = "A changed")
        val b = open("b", login("B", "secret-b"))
        assertEquals("B", b.item.name)
        assertEquals("secret-b", b.item.login!!.password)
        // And A's is gone, not waiting for the next editor.
        assertEquals("A", open("a", login("A", "secret-a")).item.name)
    }

    @Test
    fun theSameEditorGoesOnAfterTheActivityIsRecreated() {
        val a = open("new:Login", Item.empty(ItemKind.Login))
        a.item = a.item.copy(name = "Half typed")
        val again = open("new:Login", Item.empty(ItemKind.Login))
        assertSame(a, again)
        assertEquals(a.newItemId, again.newItemId)
    }

    @Test
    fun aNewItemAfterAnotherGetsItsOwnId() {
        val first = open("new:Login", Item.empty(ItemKind.Login))
        editor.clear()
        val second = open("new:Login", Item.empty(ItemKind.Login))
        assertNotSame(first, second)
        assertNotEquals(first.newItemId, second.newItemId)
    }

    @Test
    fun lockingDropsTheDraft() {
        open("a", login("A", "secret")).apply { item = item.copy(name = "typed") }
        vault.value = null
        vault.value = "open again"
        assertEquals("A", open("a", login("A", "secret")).item.name)
    }

    @Test
    fun changedOnlyWhenSomethingDiffers() {
        val d = open("a", login("A", "p"))
        assertFalse(d.changed)
        d.item = d.item.copy(name = "B")
        assertTrue(d.changed)
        d.item = d.item.copy(name = "A")
        assertFalse(d.changed)
        d.vaultId = "other"
        assertTrue(d.changed)
    }

    /**
     * rememberSaveable writes to the activity's instance state, which Android keeps outside the app and
     * gives back to whatever is composed at the same place: no form with secrets may use it.
     */
    @Test
    fun formsWithSecretsUseNoSavedState() {
        for (f in listOf("ui/vault/EditScreen.kt", "ui/GeneratorScreen.kt", "ui/components/Components.kt", "ui/vault/PasswordHistoryScreen.kt")) {
            val text = File("src/main/kotlin/io/passauth/app/$f").readText()
            assertFalse("$f uses saved state", text.contains("rememberSaveable"))
        }
    }
}
