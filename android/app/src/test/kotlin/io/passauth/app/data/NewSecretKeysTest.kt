package io.passauth.app.data

import io.passauth.app.ui.auth.SecretKeyAsk
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Which Secret Keys this phone keeps, tries and drops ([Stored], [tryingSecretKeys], [NewSecretKeys]). */
class NewSecretKeysTest {
    private val home = "https://home.example.com"
    private val work = "https://work.example.com"
    private val mail = "alex@example.com"
    private fun bundle(wrapped: String) = """{"account_id":"u","secret_key_enabled":true,"wrapped_account_key":"$wrapped"}"""

    /** Versions up to 0.17.1 kept one key per email: every record with it gets a copy, one without a record stays as a fallback. */
    @Test
    fun keysKeptByEmailMoveToTheirRecordsOnce() {
        val old = Stored(
            accounts = mapOf(
                "1" to AccountData(server = home, email = "Alex@Example.com"),
                "2" to AccountData(server = work, email = mail),
                "3" to AccountData(server = "", email = ""),
            ),
            secretKeys = mapOf(mail to "KEY", "gone@example.com" to "OTHER"),
        )
        // As it is on the disk of the installed app: nothing of it is lost by reading it with the new fields.
        val json = AppJson.encodeToString(Stored.serializer(), old).replace(",\"pendingSecretKeys\":{}", "")
        val s = AppJson.decodeFromString(Stored.serializer(), json).migrated()
        assertEquals("KEY", s.secretKey(home, mail))
        assertEquals("KEY", s.secretKey(work, mail))
        // The entry itself stays until the key opened an account: it may be the only copy for a server without a record here.
        assertEquals("KEY", s.secretKeys[mail])
        assertEquals("the migration is done once", s, s.migrated())
        assertFalse(mail in s.withSecretKey(home, mail, "KEY").secretKeys)
        // Another key typed for one server replaces only that server's copy.
        val typed = s.withSecretKey(home, mail, "HOME")
        assertEquals(listOf("HOME", "KEY", "KEY"), listOf(typed.secretKey(home, mail), typed.secretKey(work, mail), typed.secretKey("https://third.example.com", mail)))
        assertEquals("OTHER", s.secretKey(work, "gone@example.com"))
        // Again: a key turned off since then doesn't come back, one replaced stays replaced.
        // (Turning it off proves the key first, as every sensitive change does; an entry nobody proved stays, see below.)
        val later = s.withSecretKey(home, mail, "KEY").withoutSecretKey(home, mail).withSecretKey(work, mail, "NEW").migrated()
        assertNull(later.secretKey(home, mail))
        assertEquals("NEW", later.secretKey(work, mail))
        // The account here has no Secret Key of its own: changing its password or deleting it leaves the key, which is another server's.
        val changed = s.afterKeyChange("1", KeyChange(bundle("new"), secretKey = null, secretKeyEnabled = false))
        assertEquals("KEY", changed.secretKeys[mail])
        assertEquals("KEY", s.withoutSecretKey(home, mail).secretKeys[mail])
        // "Also forget the Secret Key" means the key, however it is kept.
        s.forgettingSecretKey("1").secretKeys.let { assertEquals(setOf("$work|$mail", "gone@example.com"), it.keys) }
        // A kept fallback that worked is kept for that server only.
        assertEquals(mapOf("$work|gone@example.com" to "OTHER"), Stored(secretKeys = mapOf("gone@example.com" to "OTHER")).withSecretKey(work, "gone@example.com", "OTHER").secretKeys)
    }

    @Test
    fun aPendingKeyIsSettledByTheServersBundle() {
        val at = 1_000_000L
        val s = Stored(accounts = mapOf("1" to AccountData(server = home, email = mail, bundle = bundle("old"))))
            .withSecretKey(home, mail, "OLD")
            .addingPendingKey(home, mail, PendingSecretKey("NEW", "new", at))
        assertEquals(listOf("NEW", "OLD"), s.secretKeysToTry(home, mail))
        assertEquals(listOf<String>(), s.secretKeysToTry(work, mail))
        // Another bundle: the request may still land, so the key stays for a while and then goes.
        assertNull(s.unsavedKey("1"))
        assertEquals(s, s.settlingPendingKey("1", at + 60_000))
        val dropped = s.settlingPendingKey("1", at + Stored.PENDING_KEY_GRACE_MS)
        assertTrue(dropped.pendingSecretKeys.isEmpty())
        assertEquals("OLD", dropped.secretKey(home, mail))
        // Its bundle, however late: the key is the account's, and shown until it is saved.
        val landed = s.copy(accounts = mapOf("1" to s.accounts["1"]!!.copy(bundle = bundle("new")))).settlingPendingKey("1", at + 10 * Stored.PENDING_KEY_GRACE_MS)
        assertEquals("NEW", landed.secretKey(home, mail))
        assertEquals("NEW", landed.unsavedKey("1")!!.key)
        val saved = landed.droppingPendingKey("NEW")
        assertNull(saved.unsavedKey("1"))
        assertEquals("NEW", saved.secretKey(home, mail))
    }

    @Test
    fun whatProvesThatNothingChanged() {
        assertTrue(NewSecretKeys.refused(ApiException(400, "kdf_too_weak", "")))
        assertTrue(NewSecretKeys.signUpRefused(ApiException(409, "account_exists", "")))
        for (e in listOf(UnreachableException(), ApiException(502, "error", ""), ApiException(408, "error", ""), ApiException(429, "rate_limited", ""), ApiException(404, "not_passauth", ""), ApiException(200, "not_passauth", ""))) {
            assertFalse("$e", NewSecretKeys.refused(e))
        }
        assertFalse(NewSecretKeys.signUpRefused(ApiException(400, "expired", "")))
    }

    @Test
    fun keptKeysAreTriedInTurnAndATypedOneAlone() = runBlocking {
        val tried = mutableListOf<String>()
        suspend fun attempt(typed: String?, kept: List<String>, right: String?) = tryingSecretKeys(typed, kept) { k ->
            tried += k
            if (k != right) throw WrongCredentialsException("Wrong.") else "ok"
        }
        assertEquals("ok" to "B", attempt(null, listOf("A", "B"), "B"))
        assertEquals(listOf("A", "B"), tried)
        tried.clear()
        assertEquals("ok" to "T", attempt(" T ", listOf("A"), "T"))
        assertEquals(listOf("T"), tried)
        try {
            attempt(null, listOf("A"), null)
            fail("expected a refusal")
        } catch (e: StoredSecretKeyException) {
            assertEquals(SecretKeyAsk.Changed, SecretKeyAsk.after(e, SecretKeyAsk.No))
        }
        try {
            attempt("T", listOf("A"), null)
            fail("expected a refusal")
        } catch (e: WrongCredentialsException) {
            assertFalse(e is StoredSecretKeyException)
            assertEquals(SecretKeyAsk.Changed, SecretKeyAsk.after(e, SecretKeyAsk.Changed))
        }
        // No connection isn't a wrong key: nothing else is tried.
        tried.clear()
        try {
            tryingSecretKeys(null, listOf("A", "B")) { tried += it; throw UnreachableException() }
            fail("expected no answer")
        } catch (_: UnreachableException) {
        }
        assertEquals(listOf("A"), tried)
        try {
            attempt(null, emptyList(), null)
            fail("expected the question")
        } catch (e: UserException) {
            assertEquals(SecretKeyAsk.Needed, SecretKeyAsk.after(e, SecretKeyAsk.No))
        }
    }
}
