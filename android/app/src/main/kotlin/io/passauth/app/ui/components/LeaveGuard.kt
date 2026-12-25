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
 * screen opened from outside) goes through [leave], which asks first. Only a lock never asks.
 */
class LeaveGuard {
    /** The open form differs from what it started with. */
    var changed by mutableStateOf(false)

    /** What the user wanted to do when the question came up; null: no question. */
    var asking by mutableStateOf<(() -> Unit)?>(null)
        private set

    fun leave(action: () -> Unit) {
        if (changed) asking = action else action()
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
        asking = null
    }
}

/**
 * A form's side of the [guard]: tells it whether something is [changed], takes system Back while it
 * is ([back]: what Back does here) and shows the question. [what]: "this item", "this Send".
 */
@Composable
fun GuardChanges(guard: LeaveGuard, changed: Boolean, what: String, back: () -> Unit) {
    SideEffect { guard.changed = changed }
    DisposableEffect(guard) { onDispose { guard.reset() } }
    BackHandler(enabled = changed) { guard.leave(back) }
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
