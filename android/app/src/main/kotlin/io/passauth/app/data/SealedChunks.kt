package io.passauth.app.data

import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom

/**
 * A sealed file written and read piece by piece, so a large offline copy is never in memory as a whole (its text, the
 * text's bytes and the sealed bytes used to be, all at once). After [MAGIC] come the pieces: a length and up to
 * [PIECE] bytes sealed with the store key. Inside each piece, so sealed too, stand the file's random number, the
 * piece's place and whether it is the last one: pieces that were moved, left out, cut off or taken from another file
 * don't read. Files of versions up to 0.17.1 are one sealed blob; they still open.
 */
object SealedChunks {
    /** A blob of before starts with a random IV: it never looks like this. */
    private val MAGIC = "PAchunk1".encodeToByteArray()
    internal const val PIECE = 1024 * 1024
    private const val HEAD = 16 + 4 + 1

    /** What [write] puts out, sealed into [file] (written beside it first). A failure leaves [file] as it was. */
    fun save(file: File, seal: (ByteArray) -> ByteArray, write: (OutputStream) -> Unit): Boolean {
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, "${file.name}.tmp")
        try {
            tmp.outputStream().use { out -> Writer(out, seal).also(write).finish() }
            if (tmp.renameTo(file)) return true
        } catch (e: Throwable) {
            tmp.delete()
            throw e
        }
        tmp.delete()
        return false
    }

    /** The text of [file] as it is opened, or null when there is none or it can't be opened. A piece that doesn't fit fails the reading ([IOException]). */
    fun open(file: File, open: (ByteArray) -> ByteArray): InputStream? {
        if (!file.exists()) return null
        val input = try {
            file.inputStream()
        } catch (_: IOException) {
            return null
        }
        return try {
            val start = input.readNBytes(MAGIC.size)
            if (start.contentEquals(MAGIC)) {
                Reader(input, open).also { it.first() }
            } else {
                input.close()
                ByteArrayInputStream(open(file.readBytes()))
            }
        } catch (_: Exception) {
            input.close()
            null
        }
    }

    private class Writer(private val out: OutputStream, private val seal: (ByteArray) -> ByteArray) : OutputStream() {
        private val id = ByteArray(16).also(SecureRandom()::nextBytes)
        private val buf = ByteArray(HEAD + PIECE)
        private var used = HEAD
        private var index = 0

        init {
            out.write(MAGIC)
        }

        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

        override fun write(b: ByteArray, off: Int, len: Int) {
            var at = off
            while (at < off + len) {
                if (used == buf.size) put(last = false)
                val n = minOf(off + len - at, buf.size - used)
                b.copyInto(buf, used, at, at + n)
                used += n
                at += n
            }
        }

        fun finish() {
            put(last = true)
            out.flush()
        }

        private fun put(last: Boolean) {
            ByteBuffer.wrap(buf).put(id).putInt(index++).put(if (last) 1 else 0)
            val sealed = seal(if (used == buf.size) buf else buf.copyOf(used))
            out.write(ByteBuffer.allocate(4).putInt(sealed.size).array())
            out.write(sealed)
            used = HEAD
        }
    }

    private class Reader(private val input: InputStream, private val open: (ByteArray) -> ByteArray) : InputStream() {
        private var id: ByteArray? = null
        private var piece = ByteArray(0)
        private var at = 0
        private var index = 0
        private var last = false

        /** Opens the first piece now, so a file that can't be opened at all is known before anything is read. */
        fun first() = next()

        private fun damaged(): Nothing = throw IOException("The sealed file is damaged.")

        private fun next() {
            val head = input.readNBytes(4)
            if (head.size != 4) damaged()
            val size = ByteBuffer.wrap(head).int
            if (size !in 1..PIECE + 4096) damaged()
            val sealed = input.readNBytes(size)
            if (sealed.size != size) damaged()
            val plain = try {
                open(sealed)
            } catch (e: Exception) {
                throw IOException("The sealed file can't be opened.", e)
            }
            if (plain.size < HEAD) damaged()
            val b = ByteBuffer.wrap(plain)
            val file = ByteArray(16).also { b.get(it) }
            if (!(id ?: file).contentEquals(file) || b.int != index++) damaged()
            id = file
            last = b.get() == 1.toByte()
            if (last && input.read() >= 0) damaged()
            piece = plain
            at = HEAD
        }

        override fun read(): Int = ByteArray(1).let { if (read(it, 0, 1) < 0) -1 else it[0].toInt() and 0xff }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            while (at == piece.size) {
                if (last) return -1
                next()
            }
            val n = minOf(len, piece.size - at)
            piece.copyInto(b, off, at, at + n)
            at += n
            return n
        }

        override fun close() = input.close()
    }
}
