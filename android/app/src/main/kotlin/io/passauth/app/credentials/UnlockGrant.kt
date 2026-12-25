package io.passauth.app.credentials

import android.os.SystemClock

/**
 * "Unlock PassAuth" in Android's sign-in sheet, then a passkey picked from it: two steps for
 * Android, one for the user, who has just proven who they are. The unlock therefore counts as the
 * user check for one passkey sign-in, by the same caller in the same account and within a minute.
 * Another app's request in that minute still asks. In memory only, gone when PassAuth locks.
 */
class UnlockGrant(private val now: () -> Long = SystemClock::elapsedRealtime) {
    private data class Grant(val account: String, val caller: String, val at: Long)
    private var grant: Grant? = null

    /** The user unlocked [account] for [caller] ([callerKey]). */
    @Synchronized fun remember(account: String, caller: String) {
        grant = Grant(account, caller, now())
    }

    /** Did the user unlock [account] for [caller] just now? True once at most. */
    @Synchronized fun use(account: String, caller: String): Boolean {
        val g = grant ?: return false
        val fresh = now() - g.at in 0..VALID_MS
        if (!fresh) grant = null
        if (!fresh || g.account != account || g.caller != caller) return false
        grant = null
        return true
    }

    @Synchronized fun clear() {
        grant = null
    }

    companion object {
        const val VALID_MS = 60_000L

        /** Who is asking: the app with its signing certificates, and for a browser the website. */
        fun callerKey(packageName: String, certificates: List<String>, origin: String?): String =
            (listOf(packageName, origin.orEmpty()) + certificates.sorted()).joinToString("\n")
    }
}
