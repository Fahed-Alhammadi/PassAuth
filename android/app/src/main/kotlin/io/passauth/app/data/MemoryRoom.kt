package io.passauth.app.data

/** The vault doesn't fit in the memory Android gives the app: said as it is, and nothing is taken, stored or marked as synced. */
class VaultTooLargeException : UserException(TEXT) {
    companion object {
        const val TEXT = "Your vault is too large for this device's memory, so PassAuth can't load it here. Nothing was lost. Use the web vault or the desktop app instead."
    }
}

/**
 * How much of a vault still fits. Android ends an app at the first request for memory above its limit, on whichever
 * thread makes it (the screen's too), so loading a vault stops while there is still some left ([check]).
 */
object MemoryRoom {
    private const val MIB = 1024L * 1024L

    /** Checked again each time this much more was read or opened. */
    const val STEP = 4 * MIB

    /** What must stay free for everything else: 16 MiB, or a twelfth of a larger limit. */
    internal fun reserve(max: Long): Long = maxOf(16 * MIB, max / 12)

    /** Free now, garbage counted as used (tests: a phone without room). */
    @Volatile internal var free: () -> Long = { Runtime.getRuntime().run { maxMemory() - (totalMemory() - freeMemory()) } }

    /** Throws [VaultTooLargeException] when there isn't enough left, also after the garbage was collected. */
    fun check() {
        val need = reserve(Runtime.getRuntime().maxMemory())
        if (free() >= need) return
        Runtime.getRuntime().gc()
        if (free() < need) throw VaultTooLargeException()
    }

    /** Counts what is loaded and [check]s every [STEP]. */
    class Meter {
        private var since = 0L

        fun add(size: Int) {
            since += size
            if (since < STEP) return
            since = 0
            check()
        }
    }

    /** [block], with running out of memory after all as the same [VaultTooLargeException]. */
    inline fun <T> fitting(block: () -> T): T = try {
        block()
    } catch (_: OutOfMemoryError) {
        throw VaultTooLargeException()
    }
}
