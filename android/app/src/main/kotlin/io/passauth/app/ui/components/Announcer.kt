package io.passauth.app.ui.components

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp

/**
 * What screen readers are told without a focus change (a form's error). A live region is only
 * announced when its text changes, not when it appears together with its text, so one node stays
 * in each window ([AnnouncerHost]) and the messages go through it.
 */
class Announcer {
    var text by mutableStateOf("")
        private set

    fun say(message: String) {
        text = message
    }

    /** [message] left the screen: the same words can be said again later. */
    fun clear(message: String) {
        if (text == message) text = ""
    }
}

val LocalAnnouncer = staticCompositionLocalOf<Announcer?> { null }

/** [content] with this window's [Announcer]; its node takes no room of its own in the content. */
@Composable
fun AnnouncerHost(content: @Composable () -> Unit) {
    val announcer = remember { Announcer() }
    CompositionLocalProvider(LocalAnnouncer provides announcer) {
        Box {
            content()
            // Without a message it has no description, so it's no stop of its own for a screen reader.
            Box(
                Modifier.size(1.dp).semantics {
                    liveRegion = LiveRegionMode.Polite
                    if (announcer.text.isNotEmpty()) contentDescription = announcer.text
                },
            )
        }
    }
}

/** Says [message] to screen readers when it appears or changes (null: nothing). */
@Composable
fun Announce(message: String?) {
    val announcer = LocalAnnouncer.current ?: return
    DisposableEffect(message) {
        if (message != null) announcer.say(message)
        onDispose { if (message != null) announcer.clear(message) }
    }
}
