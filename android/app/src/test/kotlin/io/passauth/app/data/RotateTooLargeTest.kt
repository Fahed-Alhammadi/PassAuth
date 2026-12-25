package io.passauth.app.data

import io.passauth.core.newId
import kotlinx.serialization.json.JsonPrimitive
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private const val MAIL = "alex@example.com"
private const val PASSWORD = "correct horse battery"

/** A vault too large to get a new key on a phone: it is refused with where to do it, and the others still get theirs. */
class RotateTooLargeTest {
    private val server = FakeVaultServer()
    private val phones = mutableListOf<TestPhone>()

    @After
    fun stop() = phones.forEach { it.stop() }

    private val family =
        "\"Family\" is too large to get a new key on this phone. Open the web vault or the desktop app, go to Settings, then Vaults, and choose Replace vault key."

    @Test
    fun theSizeCountsKeysDataAndAHeadForEachRow() {
        val mib = "x".repeat(1024 * 1024)
        fun row(data: String?, key: String? = "") = SyncItem(newId(), "v", key, data)
        assertEquals(62_914_560L, RotationRules.MAX_UPLOAD_BYTES)
        // 60 rows of 1 MiB with their 200 bytes: just above. Exactly the limit still goes.
        val full = List(60) { row(mib) }
        assertTrue(RotationRules.tooLarge(full))
        val exact = List(59) { row(mib) } + row(mib.dropLast(60 * 200))
        assertFalse(RotationRules.tooLarge(exact))
        assertTrue(RotationRules.tooLarge(exact.dropLast(1) + row(mib.dropLast(60 * 200), key = "k")))
        assertTrue(RotationRules.tooLarge(List(2) { row(null, null) }, 399))
    }

    @Test
    fun theWords() {
        assertEquals(family, RotationReport.tooLargeText(listOf("Family"), tablet = false))
        assertTrue(RotationReport.tooLargeText(listOf("Family"), tablet = true).contains("on this tablet."))
        assertTrue(RotationReport.tooLargeText(listOf("A", "B"), tablet = false).startsWith("\"A\" and \"B\" are too large to get new keys on this phone. "))
        assertEquals(family, RotationReport(0, tooLarge = listOf("Family")).leftover)
        // Said together with the members to check, not lost behind them.
        val review = MemberReview("v", "Team", 1, true, emptyList(), emptyList(), "d")
        assertEquals("Vault keys replaced. $family", RotationReport(1, reviews = listOf(review), tooLarge = listOf("Family")).besidesReviews)
        assertNull(RotationReport(0, reviews = listOf(review)).besidesReviews)
        // The members checked: the end of it still names the vault that was left.
        val asked = RotationReport(0, reviews = listOf(review), tooLarge = listOf("Family"))
        assertEquals("Vault keys replaced. $family", RotationReport(1).after(asked).result)
        assertEquals(family, RotationReport(0).after(asked).result)
        assertEquals("Vault keys replaced.", RotationReport(1).after(RotationReport(0, reviews = listOf(review))).result)
    }

    /** The account with "Family" (one item) and "Work", both waiting for a new key; [block] gets their ids. */
    private fun twoVaults(block: suspend TestPhone.(ServerAccount, String, String) -> Unit) {
        val phone = TestPhone(server).also { phones += it }
        phone.run {
            val (a, account, _) = server.addAccount(MAIL, PASSWORD)
            val large = server.addVault(a, account, "Family")
            val small = server.addVault(a, account, "Work")
            val v = a.vaults.first { it.str("id") == large }
            val key = account.openVaultKey(large, v.str("wrapped_key"), "account", 0u, true)
            val id = newId()
            val enc = key.encryptItem(ItemCodec.encode(login("Big", "x".repeat(4_000))), id, large)
            key.destroy()
            a.items[id] = kotlinx.serialization.json.JsonObject(
                mapOf(
                    "id" to JsonPrimitive(id), "vault_id" to JsonPrimitive(large), "item_key" to JsonPrimitive(enc.key), "data" to JsonPrimitive(enc.data),
                    "revision" to JsonPrimitive(1), "deleted_at" to kotlinx.serialization.json.JsonNull,
                ),
            )
            signIn(server, MAIL, PASSWORD)
            block(a, large, small)
        }
    }

    private fun pending(a: ServerAccount, id: String) = a.vaults.first { it.str("id") == id }.long("rotation_pending") != 0L

    @Test
    fun anOversizedVaultIsNotSentAndTheNextOneIsStillDone() = twoVaults { a, large, small ->
        repo.maxRotateBytes = 2_000
        val report = repo.rotateVaultKeys(listOf(large, small))
        assertEquals(1, report.rotated)
        assertEquals(listOf("Family"), report.tooLarge)
        assertEquals(family, report.leftover)
        assertEquals(0, server.count("POST /vaults/$large/rotate"))
        assertEquals(1, server.count("POST /vaults/$small/rotate"))
        // The server keeps asking for the large one only.
        assertTrue(pending(a, large))
        assertFalse(pending(a, small))
        assertEquals("Big", repo.vault.value!!.entries.single().item.name)
        // Under the limit it goes, and opens afterwards.
        repo.maxRotateBytes = RotationRules.MAX_UPLOAD_BYTES
        assertEquals(RotationReport(1), repo.rotateVaultKeys(listOf(large)))
        assertFalse(pending(a, large))
        assertEquals("Big", repo.vault.value!!.entries.single().item.name)
    }

    /** A server, or a proxy with an HTML page, that takes no upload of this size. */
    @Test
    fun a413SaysTheSameAndTheNextOneIsStillDone() {
        for (code in listOf("payload_too_large", "<html>Request Entity Too Large</html>")) twoVaults { a, large, small ->
            server.refuse = { p -> if (p == "/vaults/$large/rotate") Refusal(413, code) else null }
            val report = repo.rotateVaultKeys(listOf(large, small))
            assertEquals(RotationReport(1, tooLarge = listOf("Family")), report)
            assertEquals(family, report.leftover)
            assertTrue(pending(a, large))
            assertTrue(repo.vault.value!!.vaults.first { it.id == large }.rotationPending)
            assertFalse(pending(a, small))
            server.refuse = { null }
            server.accounts.clear()
        }
    }
}
