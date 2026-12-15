package io.passauth.app.data

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.PersistableBundle
import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Copies marked sensitive (hidden from clipboard previews) and cleared after the
 * user's delay, but only while the clipboard still holds PassAuth's copy (so a
 * clip the user copied meanwhile is left alone). An alarm repeats the clearing
 * in case the app's process is stopped before the delay ends.
 */
class ClipboardHelper(
    private val context: Context,
    private val scope: CoroutineScope,
    private val clearAfterSeconds: () -> Int,
) {
    private val cm = context.getSystemService(ClipboardManager::class.java)
    private var clearJob: Job? = null

    /** Returns the delay in seconds after which the clipboard clears (0 = never). */
    fun copy(text: String, label: String, sensitive: Boolean = true): Int {
        val clip = ClipData.newPlainText(label, text)
        clip.description.extras = PersistableBundle().apply {
            if (sensitive) putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            putBoolean(EXTRA_OURS, true)
        }
        cm.setPrimaryClip(clip)
        val stamp = runCatching { cm.primaryClipDescription?.timestamp }.getOrNull() ?: 0L
        clearJob?.cancel()
        val after = clearAfterSeconds()
        // An alarm from an earlier copy must not clear this one, above all when this one is kept (delay 0).
        cancelAlarm(context)
        if (after > 0) {
            schedule(context, after * 1000L, stamp)
            clearJob = scope.launch {
                delay(after * 1000L)
                clearIfOurs(context, stamp)
                cancelAlarm(context)
            }
        }
        return after
    }

    /** Backstop for the in-process timer: clears after the delay even if the process was stopped. */
    class ClearReceiver : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            clearIfOurs(context, intent.getLongExtra(EXTRA_STAMP, 0L))
        }
    }

    companion object {
        private const val EXTRA_OURS = "io.passauth.clip"
        private const val EXTRA_STAMP = "stamp"

        /** Who set the current clip, as far as PassAuth can tell. */
        internal enum class Owner { Ours, Other, Unknown }

        /**
         * [desc] null: the clip can't be read (Android lets only the app in front read it), so its owner is unknown.
         * Otherwise PassAuth's own copy made at [stamp] (0: any of PassAuth's copies) is [Owner.Ours].
         */
        internal fun owner(desc: ClipDescription?, stamp: Long): Owner {
            desc ?: return Owner.Unknown
            return owner(desc.extras?.getBoolean(EXTRA_OURS) == true, desc.timestamp, stamp)
        }

        internal fun owner(marked: Boolean, clipStamp: Long, stamp: Long): Owner =
            if (marked && (stamp == 0L || clipStamp == stamp)) Owner.Ours else Owner.Other

        /**
         * Our copy is cleared and another app's left alone. An unknown owner (PassAuth in the background) is cleared
         * too: leaving a password on the clipboard is worse than clearing a clip copied in another app since, and
         * the timer of an earlier PassAuth copy never reaches here (each copy cancels it). Clearing is still best
         * effort: the system may refuse it.
         */
        internal fun shouldClear(owner: Owner) = owner != Owner.Other

        private fun clearIfOurs(context: Context, stamp: Long) {
            val cm = context.getSystemService(ClipboardManager::class.java) ?: return
            val desc = runCatching { cm.primaryClipDescription }.getOrNull()
            if (shouldClear(owner(desc, stamp))) runCatching { cm.clearPrimaryClip() }
        }

        private fun pending(context: Context, stamp: Long = 0L): PendingIntent = PendingIntent.getBroadcast(
            context,
            0,
            Intent(context, ClearReceiver::class.java).putExtra(EXTRA_STAMP, stamp),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        private fun schedule(context: Context, delayMs: Long, stamp: Long) {
            val am = context.getSystemService(AlarmManager::class.java) ?: return
            runCatching { am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME, SystemClock.elapsedRealtime() + delayMs, pending(context, stamp)) }
        }

        private fun cancelAlarm(context: Context) {
            context.getSystemService(AlarmManager::class.java)?.cancel(pending(context))
        }
    }
}

fun secondsLabel(s: Int) = if (s < 60) "$s seconds" else "${s / 60} minute${if (s > 60) "s" else ""}"

fun copiedNote(label: String, clearAfter: Int) =
    "$label copied." + if (clearAfter > 0) " Clipboard clears in ${secondsLabel(clearAfter)}." else ""
