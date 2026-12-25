package io.passauth.app.data

import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private const val MAIL = "alex@example.com"
private const val PASSWORD = "correct horse battery"

/** Signing out keeps the Secret Key on this phone, unless the user says otherwise in the question ([Stored.forgetKey]). */
class ForgetSecretKeyTest {
    private val server = FakeVaultServer()
    private val phones = mutableListOf<TestPhone>()
    private val home = server.url
    private val work = "https://work.example.com"

    private fun phone() = TestPhone(server).also { phones += it }

    @After
    fun stop() = phones.forEach { it.stop() }

    private val one = Stored(activeId = "1", accounts = mapOf("1" to AccountData(server = home, email = "Alex@example.com")))

    @Test
    fun itIsOfferedOnlyForAKeyOfThisServerAndEmail() {
        assertEquals(ForgetKey.None, one.forgetKey("1"))
        assertEquals(ForgetKey.None, one.withSecretKey(work, MAIL, "WORK").withSecretKey(home, "b@example.com", "B").forgetKey("1"))
        assertEquals(ForgetKey.None, one.forgetKey("gone"))
        val s = one.withSecretKey(home, MAIL, "KEY").withSecretKey(work, MAIL, "WORK")
        assertEquals(ForgetKey.Offered, s.forgetKey("1"))
        assertEquals(mapOf("$work|$MAIL" to "WORK"), s.forgettingSecretKey("1").secretKeys)
        // Kept by the email alone (up to 0.17.1): it goes as well, or signing in would still find it.
        assertNull(one.copy(secretKeys = mapOf(MAIL to "KEY")).forgettingSecretKey("1").secretKey(home, MAIL))
        val elsewhere = one.copy(accounts = one.accounts + ("2" to AccountData(server = work, email = MAIL)), secretKeys = mapOf("$home|$MAIL" to "KEY", MAIL to "KEY"))
        assertEquals("KEY", elsewhere.forgettingSecretKey("1").secretKey(work, MAIL))
    }

    @Test
    fun aNewKeyNobodySavedStays() {
        val s = one.withSecretKey(home, MAIL, "NEW").addingPendingKey(home, MAIL, PendingSecretKey("NEW", "w", 1))
        assertEquals(ForgetKey.Unsaved, s.forgetKey("1"))
        assertEquals(s, s.forgettingSecretKey("1"))
        // Confirmed as saved: it can be forgotten, and nothing of it is left.
        val saved = s.droppingPendingKey("NEW")
        assertEquals(ForgetKey.Offered, saved.forgetKey("1"))
        assertTrue(saved.forgettingSecretKey("1").let { it.secretKeys.isEmpty() && it.pendingSecretKeys.isEmpty() })
    }

    @Test
    fun anotherRecordOfTheSameServerAndEmailKeepsItsKey() {
        val s = one.copy(accounts = one.accounts + ("2" to AccountData(server = home, email = MAIL))).withSecretKey(home, MAIL, "KEY")
        assertEquals(ForgetKey.None, s.forgetKey("1"))
        assertEquals("KEY", s.forgettingSecretKey("1").secretKey(home, MAIL))
    }

    @Test
    fun signingOutKeepsTheKeyUnlessChosen() = phone().run {
        val (_, _, key) = server.addAccount(MAIL, PASSWORD, secretKey = true)
        signIn(server, MAIL, PASSWORD, key)
        until("offered") { repo.state.value.forgetKey == ForgetKey.Offered }
        repo.logout()
        assertEquals(key, store.get().secretKey(home, MAIL))
        assertEquals(LoginResult.Done, repo.login(MAIL, PASSWORD, null))

        repo.logout(forgetSecretKey = true)
        assertNull(store.get().secretKey(home, MAIL))
        until("nothing to forget") { repo.state.value.forgetKey == ForgetKey.None }
        try {
            repo.login(MAIL, PASSWORD, null)
            throw AssertionError("signed in without the Secret Key")
        } catch (e: UserException) {
            assertEquals(VaultRepository.SECRET_KEY_REQUIRED, e.message)
        }
        assertEquals(LoginResult.Done, repo.login(MAIL, PASSWORD, key))
        // "When time is up: Sign out" asks nobody: the key stays.
        repo.logoutAll()
        assertEquals(key, store.get().secretKey(home, MAIL))
    }

    /** The key was turned on here and not confirmed as saved: signing out never loses the only copy. */
    @Test
    fun signingOutNeverLosesAKeyThatWasNotSaved() = phone().run {
        server.addAccount(MAIL, PASSWORD)
        signIn(server, MAIL, PASSWORD)
        val made = repo.changeMasterPassword(PASSWORD, PASSWORD, SecretKeyChoice.TurnOn, null)!!
        until("said so") { repo.state.value.forgetKey == ForgetKey.Unsaved }
        repo.logout(forgetSecretKey = true)
        assertEquals(made, store.get().secretKey(home, MAIL))
        assertEquals(LoginResult.Done, repo.login(MAIL, PASSWORD, null))
        repo.secretKeySaved(made)
        until("saved") { repo.state.value.forgetKey == ForgetKey.Offered }
        repo.logout(forgetSecretKey = true)
        assertTrue(store.get().secretKeys.isEmpty())
    }

    /** An unlock with a typed key that ends while the user signs out must not bring the key back. */
    @Test
    fun anUnlockOnItsWayDoesNotBringTheKeyBack() = phone().run {
        val (_, _, key) = server.addAccount(MAIL, PASSWORD, secretKey = true)
        signIn(server, MAIL, PASSWORD, key)
        repo.lock()
        // The kept key is an old one: the one typed takes its place once it opened the vault.
        store.update { it.withSecretKey(home, MAIL, "OLD") }
        coroutineScope {
            val unlock = launch { runCatching { repo.unlock(PASSWORD, key) } }
            until("unlocking") { repo.unlocking }
            repo.logout(forgetSecretKey = true)
            unlock.join()
        }
        assertNull(store.get().secretKey(home, MAIL))
    }

    @Test
    fun theWords() {
        assertEquals("Also forget the Secret Key on this phone", ForgetKeyText.choice(false))
        assertEquals("Also forget the Secret Key on this tablet", ForgetKeyText.choice(true))
        assertEquals("You'll need your Emergency Kit to sign in here again.", ForgetKeyText.HELP)
        assertTrue(ForgetKeyText.unsaved(false).contains("stays on this phone"))
        assertTrue(isTablet(600) && !isTablet(599))
    }
}
