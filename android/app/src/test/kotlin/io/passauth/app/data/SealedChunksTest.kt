package io.passauth.app.data

import java.io.File
import java.io.IOException
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** The offline copy written and read piece by piece ([SealedChunks]). */
class SealedChunksTest {
    private val dir: File = Files.createTempDirectory("passauth-chunks").toFile()

    @After
    fun clean() {
        dir.deleteRecursively()
    }

    private val seal = { b: ByteArray -> b.reversedArray() }
    private val sizes = mutableListOf<Int>()
    private val open = { b: ByteArray -> b.reversedArray().also { sizes += it.size } }
    private val text = ByteArray(SealedChunks.PIECE * 2 + 1234) { (it * 31 % 251).toByte() }

    private fun file(name: String) = File(dir, name)
    private fun save(name: String, bytes: ByteArray) = SealedChunks.save(file(name), seal) { out -> bytes.asList().chunked(300_000).forEach { out.write(it.toByteArray()) } }
    private fun read(name: String): ByteArray? = SealedChunks.open(file(name), open)?.use { it.readBytes() }

    /** The sealed pieces of a file, each with its length in front. */
    private fun pieces(name: String): List<ByteArray> {
        val b = java.nio.ByteBuffer.wrap(file(name).readBytes().drop(8).toByteArray())
        return buildList { while (b.hasRemaining()) add(b.int.let { n -> java.nio.ByteBuffer.allocate(4 + n).putInt(n).array().also { a -> b.get(a, 4, n) } }) }
    }

    private fun put(name: String, pieces: List<ByteArray>) = file(name).writeBytes(file("a").readBytes().copyOf(8) + pieces.fold(ByteArray(0)) { a, p -> a + p })

    @Test
    fun aLargeTextIsNeverSealedOrOpenedAsAWhole() {
        assertTrue(save("a", text))
        assertArrayEquals(text, read("a"))
        assertEquals(3, sizes.size)
        assertTrue(sizes.all { it <= SealedChunks.PIECE + 21 })
        for (size in listOf(0, 1, SealedChunks.PIECE, SealedChunks.PIECE + 1)) {
            save("b", text.copyOf(size))
            assertArrayEquals("$size", text.copyOf(size), read("b"))
        }
        assertEquals("nothing is left beside the files", setOf("a", "b"), dir.list()!!.toSet())
        assertNull(read("none"))
    }

    /** Files of versions up to 0.17.1: one sealed blob. */
    @Test
    fun aFileOfAnEarlierVersionStillOpens() {
        val json = """{"revision":1,"vaults":[],"items":[]}"""
        file("old").writeBytes(seal(json.encodeToByteArray()))
        assertEquals(json, read("old")!!.decodeToString())
        // One that doesn't open is no copy, whatever its shape.
        assertNull(SealedChunks.open(file("old")) { throw java.security.GeneralSecurityException() })
        save("new", text)
        assertNull(SealedChunks.open(file("new")) { throw java.security.GeneralSecurityException() })
    }

    @Test
    fun piecesThatWereMovedCutOffOrTakenFromAnotherFileDoNotRead() {
        save("a", text)
        save("b", text)
        val a = pieces("a")
        val b = pieces("b")
        assertEquals(3, a.size)
        val bad = mapOf(
            "swapped" to listOf(a[1], a[0], a[2]), "left out" to listOf(a[0], a[2]), "cut off" to a.take(2), "of another file" to listOf(a[0], b[1], a[2]),
            "twice" to listOf(a[0], a[0], a[1], a[2]), "added" to a + listOf(b[2]), "half" to listOf(a[0], a[1].copyOf(1000)), "empty" to emptyList(),
        )
        for ((what, list) in bad) {
            put("c", list)
            val whole = try {
                read("c")
            } catch (_: IOException) {
                null
            }
            assertNull(what, whole)
        }
        put("c", a)
        assertArrayEquals(text, read("c"))
    }

    @Test
    fun aFailedWriteLeavesTheFileAsItWas() {
        save("a", text)
        assertThrows(IOException::class.java) { SealedChunks.save(file("a"), seal) { it.write(1); throw IOException("full") } }
        assertArrayEquals(text, read("a"))
        assertEquals(listOf("a"), dir.list()!!.toList())
    }

    /** Asked for everything again, a row the phone already holds doesn't take its memory a second time. */
    @Test
    fun anAnswerSharesTheRowsThePhoneHolds() {
        fun answer(data: String) = """{"revision":2,"vaults":[{"id":"v"}],"items":[{"id":"a","vault_id":"v","item_key":"k","data":"$data","revision":7}]}"""
        val have = SyncSnapshot.decode(answer("data-a"))!!.items
        val same = DeltaSync.parse(answer("data-a").byteInputStream(), have)!!.items!!.single()
        assertEquals(have.single(), same)
        assertSame(have.single().data, same.data)
        assertEquals("data-b", DeltaSync.parse(answer("data-b").byteInputStream(), have)!!.items!!.single().data)
    }

    /** What the core counts is the same with the hash of the data as with the data. */
    @Test
    fun theManifestRowsCarryNoData() {
        val rows = AppJson.parseToJsonElement(Manifests.rows(listOf(SyncItem("a", "v", "k", "data-a"), SyncItem("b", "v", "k", "newer", servedSha256 = "served"))))
        val a = (rows as kotlinx.serialization.json.JsonArray)[0] as kotlinx.serialization.json.JsonObject
        assertNull(a["data"])
        assertEquals(io.passauth.core.manifestDataHash("data-a"), a.str("data_sha256"))
        assertEquals("served", (rows[1] as kotlinx.serialization.json.JsonObject).str("data_sha256"))
    }
}
