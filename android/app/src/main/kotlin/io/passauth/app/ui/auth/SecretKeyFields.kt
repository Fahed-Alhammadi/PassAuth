package io.passauth.app.ui.auth

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.text.input.ImeAction
import io.passauth.app.data.StoredSecretKeyException
import io.passauth.app.data.VaultRepository
import io.passauth.app.ui.components.TextInput
import io.passauth.app.ui.theme.PassAuthTheme

/** What a form that confirms the master password asks about the Secret Key. */
enum class SecretKeyAsk {
    /** The account has none, or this phone keeps it. */
    No,

    /** The account has one and this phone doesn't keep it. */
    Needed,

    /** The one this phone keeps didn't fit: it may have been changed on another device. Optional, since the password may be wrong instead. */
    Changed,
    ;

    companion object {
        /** [failed]: how the last try ended (null: none yet, or fine); [now]: what the form asks already. */
        fun after(failed: Throwable?, now: SecretKeyAsk): SecretKeyAsk = when {
            failed is StoredSecretKeyException -> Changed
            failed?.message == VaultRepository.SECRET_KEY_REQUIRED -> Needed
            else -> now
        }
    }
}

/** The Secret Key field of such a form; nothing while it isn't asked. [onDone]: what the keyboard's Done does (null: it closes the keyboard). */
@Composable
fun SecretKeyField(ask: SecretKeyAsk, value: String, onChange: (String) -> Unit, onDone: (() -> Unit)?) {
    if (ask == SecretKeyAsk.No) return
    val changed = ask == SecretKeyAsk.Changed
    TextInput(
        value, onChange, if (changed) "Secret Key (only if it changed)" else "Secret Key",
        mono = true, placeholder = "PA1-XXXXXX-…", imeAction = ImeAction.Done, onImeAction = onDone,
    )
    if (changed) Text(VaultRepository.CHANGED_SECRET_KEY, style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted)
}
