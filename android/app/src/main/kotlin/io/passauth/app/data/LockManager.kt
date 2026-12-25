package io.passauth.app.data

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.SystemClock
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch

/**
 * Vault timeout, like the extension: lock (or log out) every account after the
 * chosen minutes without use, as soon as the app leaves the screen
 * ("Immediately"), only when the app process restarts, or never.
 *
 * The coroutine timer uses a clock that stops while the device sleeps, so it is
 * only a convenience: [enforce] (elapsed real time, sleep included) is checked
 * whenever the vault is used (app start, autofill and passkey services) and when
 * the screen turns on.
 */
class LockManager(private val repo: VaultRepository, private val scope: CoroutineScope) : DefaultLifecycleObserver {
    private var lastActivity = SystemClock.elapsedRealtime()
    private var timer: Job? = null
    private val systemScreen = ScreenGrace()

    init {
        // Unlocking counts as activity (e.g. from an autofill unlock screen, long after the last touch).
        scope.launch {
            repo.state.map { it.status == Status.Unlocked }.distinctUntilChanged().collect { if (it) touch() }
        }
    }

    /** Check the timeout when the screen turns on (the device may have slept past it). */
    fun watchScreen(context: Context) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                scope.launch { enforce() }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
        }
        context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
    }

    /**
     * Lock (or log out) now if the vault timeout has passed, before the caller
     * reads the vault. Uses elapsed real time, which keeps counting in deep sleep.
     */
    suspend fun enforce(): Boolean {
        if (!expired()) return false
        timer?.cancel()
        lockNow()
        return true
    }

    /** Call on user interaction. */
    fun touch() {
        lastActivity = SystemClock.elapsedRealtime()
        schedule()
    }

    /**
     * The app is about to open a system screen it comes back from (e.g. the file
     * picker for an export), so leaving the screen shouldn't trigger "Immediately".
     * If the user doesn't come back within two minutes, the vault locks anyway.
     * Every other timeout goes on as if PassAuth was left in any other way ([lockAfterLeaving]).
     * [inFront] ends the time, also when the screen never opened.
     */
    fun expectSystemScreen() {
        systemScreen.expect(SYSTEM_SCREEN_GRACE_MS)
    }

    /**
     * PassAuth is in front of everything again (its activity resumed), or the system screen didn't open: the time for it is
     * over. The share sheet only pauses PassAuth, so closing it brings no [onStart].
     */
    fun inFront() = systemScreen.back()

    /** [start] opens a system screen, with the time for it ([expectSystemScreen]); when it can't be opened, the time goes again. */
    fun openSystemScreen(start: () -> Unit) {
        expectSystemScreen()
        try {
            start()
        } catch (e: Throwable) {
            inFront()
            throw e
        }
    }

    /**
     * PassAuth was unlocked for Android's sign-in list, which opens it again when an entry is
     * picked: "Immediately" waits [graceMs] for that. Every other timeout runs as usual.
     */
    fun expectEntryPick(graceMs: Long) {
        if (timeout() == VaultTimeout.Immediately) systemScreen.expect(graceMs)
    }

    override fun onStart(owner: LifecycleOwner) {
        val over = expired()
        systemScreen.back()
        if (over) fire() else schedule()
    }

    override fun onStop(owner: LifecycleOwner) {
        val wait = lockAfterLeaving(timeout(), systemScreen.leave()) ?: return schedule()
        if (wait == 0L) return fire()
        timer?.cancel()
        timer = scope.launch {
            delay(wait)
            fire()
        }
    }

    /** The vault timeout that applies: the setting, within the servers' longest one (it is lowered when a policy arrives). */
    private fun timeout(): VaultTimeout = repo.state.value.let { PolicyRules.clampTimeout(it.settings.vaultTimeout, it.timeoutLimit) }

    private fun minutes(): Int? = timeout().minutes?.takeIf { it > 0 }

    private fun expired(): Boolean {
        // The timer for this stands still while the phone sleeps.
        if (awayTooLong(timeout(), systemScreen)) return true
        val m = minutes() ?: return false
        return SystemClock.elapsedRealtime() - lastActivity >= m * 60_000L
    }

    private fun schedule() {
        timer?.cancel()
        val m = minutes() ?: return
        val wait = m * 60_000L - (SystemClock.elapsedRealtime() - lastActivity)
        timer = scope.launch {
            delay(wait.coerceAtLeast(0))
            fire()
        }
    }

    internal companion object {
        private const val SYSTEM_SCREEN_GRACE_MS = 2 * 60_000L

        /**
         * Milliseconds until the vault locks because PassAuth left the screen: only "Immediately" does
         * that, [grace] ms later when a system screen was expected. Null: the normal timer decides.
         */
        fun lockAfterLeaving(timeout: VaultTimeout, grace: Long): Long? =
            if (timeout == VaultTimeout.Immediately) grace.coerceAtLeast(0) else null

        /** The same question when it's asked later (the timer stands still while the phone sleeps): the [screen]'s time only counts for "Immediately". */
        fun awayTooLong(timeout: VaultTimeout, screen: ScreenGrace): Boolean =
            timeout == VaultTimeout.Immediately && screen.over()
    }

    private fun fire() {
        timer?.cancel()
        scope.launch { lockNow(duringUnlock = true) }
    }

    /**
     * [duringUnlock]: an unlock that hasn't finished is caught too, since it would open the vault after the app left the
     * screen. Not for [enforce], which looks back: an unlock under way is newer than the time that ran out.
     */
    private suspend fun lockNow(duringUnlock: Boolean = false) {
        val s = repo.state.value
        if (s.accounts.none { it.status == Status.Unlocked } && s.status != Status.Unlocked && !(duringUnlock && repo.unlocking)) return
        runCatching {
            if (s.settings.timeoutAction == TimeoutAction.Logout) repo.logoutAll() else repo.lockAll()
        }
    }
}

/**
 * The time PassAuth may be off the screen without locking, for a system screen it comes back from.
 * By a clock that counts in deep sleep, so a phone put away doesn't keep the vault open.
 */
class ScreenGrace(private val now: () -> Long = SystemClock::elapsedRealtime) {
    private var until = 0L
    private var left = false

    /** A system screen opens now; the user has [ms] to come back. */
    fun expect(ms: Long) {
        until = now() + ms
    }

    /** The app left the screen. How long it may stay away: 0 or less when no system screen was expected. */
    fun leave(): Long = (until - now()).also { left = it > 0 }

    /** The app is on the screen again. */
    fun back() {
        until = 0L
        left = false
    }

    /** The app is still away and its time is up. */
    fun over(): Boolean = left && now() >= until
}
