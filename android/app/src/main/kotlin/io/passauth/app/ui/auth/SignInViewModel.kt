package io.passauth.app.ui.auth

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.passauth.app.data.LoginResult
import io.passauth.app.data.Registered
import io.passauth.app.data.Status
import io.passauth.app.data.VaultRepository
import io.passauth.app.ui.errorMessage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

/**
 * What the sign-in and sign-up pages must not lose when Android makes the activity again (a changed font size or
 * language): the account just made with its Secret Key, and the two-step step of a sign-in. Memory only, never in the
 * saved-instance state. After a process end the new Secret Key is shown again once the user is signed in
 * ([VaultRepository.unsavedSecretKey]).
 */
class SignInViewModel(private val repo: VaultRepository) : ViewModel() {
    var challenge by mutableStateOf<LoginResult.TwoFactor?>(null)

    /** The account just made: [password] signs in to it from "Open my vault". */
    class Made(val email: String, val password: String, val account: Registered)

    var made by mutableStateOf<Made?>(null)
        private set
    var creating by mutableStateOf(false)
        private set
    var createError by mutableStateOf<String?>(null)

    init {
        // Signed in: nothing of the way there is kept.
        viewModelScope.launch { repo.state.collect { if (it.status == Status.Unlocked) clear() } }
    }

    fun create(email: String, name: String, password: String, withSecretKey: Boolean) {
        if (creating) return
        creating = true
        createError = null
        viewModelScope.launch {
            try {
                made = Made(email, password, repo.register(email, name, password, withSecretKey))
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                createError = errorMessage(e)
            } finally {
                creating = false
            }
        }
    }

    fun clear() {
        challenge = null
        made = null
        createError = null
    }
}
