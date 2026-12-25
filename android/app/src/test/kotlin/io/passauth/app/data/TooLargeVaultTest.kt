package io.passauth.app.data

import io.passauth.core.Account
import io.passauth.core.newId
import java.io.IOException
import kotlinx.coroutines.delay
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

private const val MAIL = "alex@example.com"
private const val PASSWORD = "correct horse battery"

/** A vault that doesn't fit in the app's memory ([MemoryRoom]): said, with nothing lost, stored or marked as synced. */
class TooLargeVaultTest {
    private val server = FakeVaultServer()
    private val phones = mutableListOf<TestPhone>()
    private val real = MemoryRoom.free

    @After
    fun stop() {
        MemoryRoom.free = real
        phones.forEach { it.stop() }
    }

    private fun phone() = TestPhone(server).also { phones += it }

    private fun full() {
        MemoryRoom.free = { 0 }
    }

    /** More than one [MemoryRoom.STEP] of items. */
    private fun fill(a: ServerAccount, account: Account) = repeat(40) { server.elsewhere(a, account, newId(), login("Large $it").copy(notes = "x".repeat(120_000))) }

    private fun syncs() = server.log.count { it.startsWith("GET /sync") && !it.startsWith("GET /sync/revision") }

    @Test
    fun theFirstSyncSaysSoAndTheAppStaysOpen() = phone().run {
        val (a, account, _) = server.addAccount(MAIL, PASSWORD)
        fill(a, account)
        full()
        assertEquals(LoginResult.Done, signIn(server, MAIL, PASSWORD))
        until("unlocked") { repo.state.value.status == Status.Unlocked }
        val v = repo.vault.value!!
        assertEquals(VaultTooLargeException.TEXT, v.syncProblem)
        assertTrue(v.offline)
        assertTrue(v.entries.isEmpty())
        assertNull("nothing half read is kept", store.readCache(repo.state.value.activeId))
        assertEquals("not marked as synced", 0, store.get().active!!.lastSync)

        // Not fetched again and again by itself.
        val asked = syncs()
        repeat(3) { repo.refreshIfStale() }
        assertEquals(asked, syncs())
        // Something changed on the server: worth a try. The user can always ask.
        a.revision++
        runCatching { repo.refreshIfStale() }
        assertEquals(asked + 1, syncs())
        assertTrue(runCatching { repo.sync() }.exceptionOrNull() is VaultTooLargeException)
        assertEquals(VaultTooLargeException.TEXT, repo.vault.value!!.syncProblem)

        // The next start and unlock say the same, and nothing on the server changed.
        repo.lock()
        repo.unlock(PASSWORD, null)
        assertEquals(VaultTooLargeException.TEXT, repo.vault.value!!.syncProblem)
        assertEquals(40, a.items.size)

        MemoryRoom.free = real
        repo.sync()
        assertEquals(40, repo.vault.value!!.entries.size)
        assertFalse(repo.vault.value!!.offline)
        assertNull(repo.vault.value!!.syncProblem)
    }

    @Test
    fun theCopyOnThePhoneStaysWhenTheVaultGrows() = phone().run {
        val (a, account, _) = server.addAccount(MAIL, PASSWORD)
        val mail = newId()
        server.elsewhere(a, account, mail, login("Mail"))
        signIn(server, MAIL, PASSWORD)
        repo.sync()
        val id = repo.state.value.activeId
        val copy = store.readCache(id)
        val synced = store.get().active!!.lastSync
        fill(a, account)
        full()
        delay(5)
        assertTrue(runCatching { repo.sync() }.exceptionOrNull() is VaultTooLargeException)
        val v = repo.vault.value!!
        assertEquals(listOf("Mail"), v.entries.map { it.item.name })
        assertEquals(VaultTooLargeException.TEXT, v.syncProblem)
        assertEquals(copy, store.readCache(id))
        assertEquals(synced, store.get().active!!.lastSync)
        // A change made now waits on the phone and goes out once the vault fits.
        repo.updateItem(v.get(mail)!!, login("Mail").copy(notes = "typed"))
        assertEquals(1, repo.state.value.pendingChanges.coerceAtLeast(repo.vault.value!!.changes.waiting))
        // A background refresh while locked keeps the copy too, and doesn't ask to be run again at once.
        repo.lock()
        assertEquals(0, repo.refreshAllCaches().networkFailures)
        assertEquals(copy, store.readCache(id))
        MemoryRoom.free = real
        repo.unlock(PASSWORD, null)
        until("sent") { server.item(a, account, mail)!!.notes == "typed" }
        until("everything is there") { repo.vault.value!!.entries.size == 41 }
    }

    /** The copy was stored while there was more room: the app doesn't fetch everything on top of it. */
    @Test
    fun aCopyThatDoesNotFitAnyMoreIsSaidToo() = phone().run {
        val (a, account, _) = server.addAccount(MAIL, PASSWORD)
        fill(a, account)
        signIn(server, MAIL, PASSWORD)
        repo.sync()
        repo.lock()
        val id = repo.state.value.activeId
        val copy = store.readCache(id)
        full()
        val asked = syncs()
        repo.unlock(PASSWORD, null)
        assertEquals(Status.Unlocked, repo.state.value.status)
        assertEquals(VaultTooLargeException.TEXT, repo.vault.value!!.syncProblem)
        repo.refreshIfStale()
        assertEquals(asked, syncs())
        assertEquals(copy, store.readCache(id))
        MemoryRoom.free = real
        repo.sync()
        assertEquals(40, repo.vault.value!!.entries.size)
    }

    /** A new key needs every item twice. */
    @Test
    fun aNewKeyThatDoesNotFitNamesTheVault() = phone().run {
        val (a, account, _) = server.addAccount(MAIL, PASSWORD)
        fill(a, account)
        signIn(server, MAIL, PASSWORD)
        repo.sync()
        val vault = repo.vault.value!!.vaults.single()
        full()
        val report = repo.rotateVaultKeys(listOf(vault.id))
        assertEquals(listOf("Personal"), report.tooLarge)
        assertTrue(a.rotations.isEmpty())
    }

    @Test
    fun runningOutOfMemoryAfterAllIsTheSame() {
        assertThrows(VaultTooLargeException::class.java) { MemoryRoom.fitting { throw OutOfMemoryError() } }
        assertThrows(IOException::class.java) { MemoryRoom.fitting { throw IOException() } }
        assertEquals(16L * 1024 * 1024, MemoryRoom.reserve(192L * 1024 * 1024))
        assertEquals(48L * 1024 * 1024, MemoryRoom.reserve(576L * 1024 * 1024))
    }
}
