package io.passauth.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.passauth.app.ui.theme.PassAuthTheme

/**
 * Every function is visible on every server. When the connected server doesn't offer one (an older
 * version, or the admin turned it off), its control stays on screen, turned off, with one of these
 * reasons. Same words as the iPhone app.
 */
object ServerFeatureText {
    private fun missing(what: String) = "This server doesn't offer $what. Its admin can turn it on or update the PassAuth server."

    val ATTACHMENTS = missing("attachments")
    val DEVICE_LOGIN = missing("sign-in with another device")
    val AVATAR = missing("profile pictures")
    val PUSH = missing("sign-in request notifications")
    const val UNKNOWN = "PassAuth couldn't read your server's settings, so some actions are off. Check your connection and try again."
    const val SECURITY_KEY_PAGE = "Your server doesn't have the page this app needs for security keys."
    const val VIEW_ONLY = "You can only view items in this vault."
    const val NO_PLAY_SERVICES = "This phone has no Google Play services, which these notifications need."

    /** Why a control is off: [offered] is what the server said (null: its settings couldn't be read); null when it isn't off. */
    fun reason(offered: Boolean?, missing: String): String? = when (offered) {
        true -> null
        false -> missing
        null -> UNKNOWN
    }

    /** Why "Add file" is off on an item's page, or null. */
    fun addFile(offered: Boolean?, canWrite: Boolean): String? = if (!canWrite) VIEW_ONLY else reason(offered, ATTACHMENTS)

    /** Under the security keys of an account: where they are added, and whether this app can use them here. */
    fun securityKeys(keyPage: Boolean?): String =
        "Add keys in the web vault." + if (keyPage == false) " $SECURITY_KEY_PAGE Keep another method on." else ""
}

/** The small grey line under a control that is off, with "Try again" ([retry]) where asking again can help. */
@Composable
fun FeatureNote(text: String, retry: (() -> Unit)? = null) {
    Column {
        Text(text, style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted)
        if (retry != null) TextButton(onClick = retry, modifier = Modifier.heightIn(min = 48.dp)) { Text("Try again") }
    }
}
