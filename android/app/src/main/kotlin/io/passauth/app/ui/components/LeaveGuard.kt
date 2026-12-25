package io.passauth.app.ui.components

import androidx.activity.compose.BackHandler
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * Unsaved text on the open page: whatever would take the page away (Back, Cancel, the tabs, a
 * screen opened from outside) goes through [leave], which asks first. While the form is being saved
 * it stays ([onBusy] says so): a save that fails would find its text gone. Only a lock never asks.
 */
class LeaveGuard(private val onBusy: () -> Unit = {}) {
    /** The open form differs from what it started with. */
    var changed by mutableStateOf(false)

    /** The open form is being saved. */
    var busy by mutableStateOf(false)

    /** What the user wanted to do when the question came up; null: no question. */
    var asking by mutableStateOf<(() -> Unit)?>(null)
        private set

    fun leave(action: () -> Unit) {
        when {
            busy -> onBusy()
            changed -> asking = action
            else -> action()
        }
    }

    fun keepEditing() {
        asking = null
    }

    fun discard() {
        val action = asking ?: return
        reset()
        action()
    }

    /** The form is gone (saved, left or locked). */
    fun reset() {
        changed = false
        busy = false
        asking = null
    }
}

/**
 * A form's side of the [guard]: tells it whether something is [changed] or being saved ([busy]), takes
 * system Back meanwhile ([back]: what Back does here) and shows the question. [what]: "this item", "this Send".
 */
@Composable
fun GuardChanges(guard: LeaveGuard, changed: Boolean, busy: Boolean, what: String, back: () -> Unit) {
    SideEffect {
        guard.changed = changed
        guard.busy = busy
    }
    DisposableEffect(guard) { onDispose { guard.reset() } }
    BackHandler(enabled = changed || busy) { guard.leave(back) }
    if (guard.asking != null) {
        DecisionSheet(
            onDismiss = guard::keepEditing,
            title = "Discard your changes?",
            actions = {
                PrimaryButton("Discard changes", guard::discard, danger = true)
                QuietActions { QuietButton("Keep editing", guard::keepEditing) }
            },
        ) { PromptText("What you typed in $what isn't saved yet.") }
    }
}
