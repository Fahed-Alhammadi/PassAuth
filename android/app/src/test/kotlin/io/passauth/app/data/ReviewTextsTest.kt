package io.passauth.app.data

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** What the export page, the emergency texts and the offline list say and keep (review of 2026-12-22). */
class ReviewTextsTest {
    @Test
    fun theExportNamesWhatItLeavesOut() {
        val v = VaultData(
            unopenable = listOf(UnopenableItem("1", "v"), UnopenableItem("2", "v", trashed = true)),
            newer = listOf(NewerItem("3", "v"), NewerItem("4", "v")),
        )
        val sharing = SharingStatus(refused = listOf(RefusedVault("a", "Family", "")), checking = listOf(RefusedVault("b", "Work", "")))
        assertEquals(
            listOf(
                "1 item that can't be opened on this phone",
                "2 items saved by a newer version of PassAuth",
                "The vault \"Family\", which PassAuth doesn't use yet",
                "The vault \"Work\", which PassAuth doesn't use yet",
            ),
            VaultExport.missing(v, sharing),
        )
        assertTrue(VaultExport.missing(VaultData(), SharingStatus()).isEmpty())
        assertNull(VaultExport.conflictNote(VaultData()))
        val note = VaultExport.csvNote(listOf(login("a"), Item(name = "n", notes = "x"), Item(name = "c", card = Card())))
        assertTrue(note, note.startsWith("CSV holds your 1 login and 1 secure note."))
        assertTrue(note, "passkeys, custom fields, tags and password history" in note)
    }

    @Test
    fun anExportWithAConflictSaysWhichVersionGoesIn() {
        val c = OfflineChange("c", ChangeKind.Edit, "v", "i", createdAt = 1, state = ChangeState.Conflict)
        assertEquals("1 item was also changed on another device. The file gets this phone's version.", VaultExport.conflictNote(VaultData(changes = OfflineList(changes = listOf(c)))))
    }

    private val files = JsonArray(listOf(buildJsonObject { put("id", "f") }))
    private fun edit(itemId: String, name: String, vararg extra: Pair<String, JsonArray>) =
        OfflineChange("c-$itemId", ChangeKind.Edit, "v", itemId, 3, JsonObject(mapOf("name" to JsonPrimitive(name)) + extra), createdAt = 1)

    @Test
    fun aCopyListsNoFilesAndTheServersListWins() {
        assertFalse("attachments" in OfflineChanges.asNew(edit("i", "A", "attachments" to files), "n", "m") { it }.item!!)
        val server = Item(extra = JsonObject(mapOf("attachments" to files)))
        assertEquals(files, OfflineChanges.withServerFiles(edit("i", "A"), server).item!!["attachments"])
        assertFalse("attachments" in OfflineChanges.withServerFiles(edit("i", "A", "attachments" to files), Item()).item!!)
        // Not there, or it can't be read: as it was.
        assertEquals(files, OfflineChanges.withServerFiles(edit("i", "A", "attachments" to files), null).item!!["attachments"])
    }

    @Test
    fun aListFromAnotherRecordIsJoinedWithoutLosingAChange() {
        val mine = OfflineList(changes = listOf(edit("1", "Mine")))
        val out = OfflineChanges.joined(mine, listOf(edit("1", "Older").copy(id = "older"), edit("2", "Two").copy(id = "two"))) { "new-${it.itemId}" to "c-new" }
        assertEquals(listOf("1", "new-1", "2"), out.changes.map { it.itemId })
        assertEquals("Older" + OfflineChanges.COPY_SUFFIX, OfflineChanges.name(out.of("new-1")!!.item!!))
        assertEquals(ChangeKind.Create, out.of("new-1")!!.kind)
    }

    @Test
    fun placeWritesAlwaysNameTheRevision() {
        assertEquals("?revision=7", Manifests.placeQuery(null, 7))
        assertEquals("", Manifests.placeQuery(null, null))
        val m = ManifestEntry("v", 2, "p", "s", "l")
        assertEquals(Manifests.query(m, 7), Manifests.placeQuery(m, 7))
    }

    @Test
    fun emergencyWaitingFromFullAndDeltaAnswers() {
        fun answer(extra: String, delta: Boolean = false) =
            DeltaSync.parse("""{"revision":2,"cursor":"c","bundle":{},"vaults":[],"items":[],"delta":$delta$extra}""")!!
        val full = SyncMerge.apply(answer(""","emergency_waiting":2"""), null)!!
        assertEquals(2, full.emergencyWaiting)
        assertEquals("kept with the copy", 2, SyncSnapshot.decode(full.encode())!!.emergencyWaiting)
        assertEquals(0, SyncMerge.apply(answer(""","emergency_waiting":0""", delta = true), full)!!.emergencyWaiting)
        // Servers up to 0.22 don't send it; another shape doesn't make the answer unreadable.
        assertEquals(0, SyncMerge.apply(answer("", delta = true), full)!!.emergencyWaiting)
        assertEquals(0, SyncMerge.apply(answer(""","emergency_waiting":"3""""), null)!!.emergencyWaiting)
    }

    @Test
    fun emergencyTextsPromiseNoEmailTheServerCannotSend() {
        fun grant(emailed: String) = Emergency.readGrant(
            AppJson.parseToJsonElement(
                """{"id":"g","status":"requested","wait_days":7,"grantor":{"id":"u","email":"sam@example.com","name":"Sam"},"grantee":{"id":"m","email":"me@example.com"}$emailed}""",
            ),
        )!!
        assertTrue("gets an email" in Emergency.requestedText(grant(""","owner_emailed":true""")))
        assertTrue("doesn't send email" in Emergency.requestedText(grant(""","owner_emailed":false""")))
        assertFalse("email" in Emergency.requestedText(grant("")))
        assertNull(Emergency.waitingNotice(0))
        assertTrue(Emergency.waitingNotice(1)!!.startsWith("An emergency contact asked"))
        assertTrue(Emergency.waitingNotice(3)!!.startsWith("3 emergency contacts asked"))
        assertEquals(false, ServerConfig.parse(buildJsonObject { put("email_enabled", false) }).emailEnabled)
        assertNull(ServerConfig.parse(JsonObject(emptyMap())).emailEnabled)
    }
}
