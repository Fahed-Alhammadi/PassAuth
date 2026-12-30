package io.passauth.app.ui.auth

import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.runtime.mutableIntStateOf
import androidx.lifecycle.compose.LifecycleResumeEffect
import io.passauth.app.data.ForgetKeyText
import io.passauth.app.data.SecurityKeyHandoff
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Logout
import androidx.compose.material.icons.outlined.Devices
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Warning
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import io.passauth.app.ui.components.GroupCard
import io.passauth.app.ui.components.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import io.passauth.app.data.AccountSummary
import io.passauth.app.data.ApiException
import io.passauth.app.data.CodeCheck
import io.passauth.app.data.DeviceCodeRequest
import io.passauth.app.data.DeviceLogin
import io.passauth.app.data.Keystore
import io.passauth.app.data.LoginResult
import io.passauth.app.data.OfflineChanges
import io.passauth.app.data.PolicyRules
import io.passauth.app.data.ServerErrors
import io.passauth.app.data.Status
import io.passauth.app.data.UrlMatcher
import io.passauth.app.data.VaultRepository
import io.passauth.app.ui.FeatureNote
import io.passauth.app.ui.SecureWindow
import io.passauth.app.ui.ServerFeatureText
import io.passauth.app.ui.UiCtx
import io.passauth.app.ui.authenticate
import io.passauth.app.ui.biometricsAvailable
import io.passauth.app.ui.components.Alert
import io.passauth.app.ui.components.AlertKind
import io.passauth.app.ui.components.Avatar
import io.passauth.app.ui.components.CheckRow
import io.passauth.app.ui.components.DecisionSheet
import io.passauth.app.ui.components.PrimaryButton
import io.passauth.app.ui.components.PromptText
import io.passauth.app.ui.components.QuietActions
import io.passauth.app.ui.components.QuietButton
import io.passauth.app.ui.components.RadioRow
import io.passauth.app.ui.components.SecretKeySize
import io.passauth.app.ui.components.largeText
import io.passauth.app.ui.components.secretKeyLines
import io.passauth.app.ui.components.Tile
import io.passauth.app.ui.components.ErrorText
import io.passauth.app.ui.components.LogoMark
import io.passauth.app.ui.components.PasswordField
import io.passauth.app.ui.components.TextInput
import io.passauth.app.ui.components.initials
import io.passauth.app.ui.errorMessage
import io.passauth.app.ui.theme.PassAuthTheme
import io.passauth.app.ui.theme.Radius
import io.passauth.core.estimateBits
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** Centered, scrollable column for the sign-in screens: the logo and title, then one panel with the rest ([panel] false: it brings its own cards). */
@Composable
fun AuthFrame(title: String, subtitle: String? = null, panel: Boolean = true, content: @Composable ColumnScope.() -> Unit) {
    Box(
        Modifier.fillMaxSize().safeDrawingPadding().imePadding(),
        contentAlignment = Alignment.TopCenter,
    ) {
        Column(
            Modifier.widthIn(max = 480.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Spacer(Modifier.height(24.dp))
            LogoMark(56.dp)
            Text(title, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
            if (subtitle != null) {
                Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = PassAuthTheme.colors.muted, textAlign = TextAlign.Center)
            }
            if (!panel) content() else GroupCard {
                Column(
                    Modifier.fillMaxWidth().padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp), horizontalAlignment = Alignment.CenterHorizontally, content = content,
                )
            }
        }
    }
}

private fun host(server: String) = UrlMatcher.parse(server)?.host ?: server

// ------------------------------------------------------------------ setup

/**
 * "Connect": [set] takes the address (it throws when no supported PassAuth server answers there);
 * returns what to show on failure, null when connected. [onConnected] runs only then: "Change
 * server" on the sign-in screen closes with it, so the sign-in for the new server shows (opened
 * from there the screen is no longer left by the app's status, which stays "signed out").
 */
internal suspend fun connectServer(url: String, set: suspend (String) -> Unit, onConnected: (() -> Unit)?): String? {
    try {
        set(url)
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        return errorMessage(e)
    }
    onConnected?.invoke()
    return null
}

@Composable
fun SetupScreen(ctx: UiCtx, initial: String = "", warning: String? = null, onCancel: (() -> Unit)? = null, onConnected: (() -> Unit)? = null) {
    var url by rememberSaveable { mutableStateOf(initial) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    fun submit() {
        if (busy || url.isBlank()) return
        busy = true
        error = null
        ctx.scope.launch {
            error = connectServer(url, ctx.repo::setServer, onConnected)
            busy = false
        }
    }
    if (onCancel != null) BackHandler { if (!busy) onCancel() }
    AuthFrame("Connect to your PassAuth server") {
        TextInput(
            url, { url = it }, "Server address",
            placeholder = "https://vault.example.com", keyboardType = KeyboardType.Uri,
            imeAction = ImeAction.Go, onImeAction = ::submit,
        )
        Text(
            "PassAuth works with your own server. Enter its address, or ask the person who runs it." +
                if (io.passauth.app.BuildConfig.DEBUG) " (Debug build: the emulator reaches this computer at http://10.0.2.2.)" else "",
            style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted, modifier = Modifier.fillMaxWidth(),
        )
        warning?.let { io.passauth.app.ui.components.WarningNote(it) }
        ErrorText(error)
        PrimaryButton(if (busy) "Checking…" else "Connect", ::submit, enabled = url.isNotBlank(), busy = busy)
        QuietActions {
            QuietButton("How to get a server", { ctx.openUrl(io.passauth.app.ui.settings.AboutLinks.HELP) })
            if (onCancel != null) QuietButton("Cancel", onCancel)
        }
        OtherAccounts(ctx)
    }
}

// ------------------------------------------------------------------ login

@Composable
fun LoginScreen(ctx: UiCtx) {
    val state = ctx.state
    var changingServer by rememberSaveable { mutableStateOf(false) }
    var creating by rememberSaveable { mutableStateOf(false) }
    var withDevice by rememberSaveable { mutableStateOf(false) }
    var email by rememberSaveable { mutableStateOf(state.email) }
    var password by remember { mutableStateOf("") }
    var secretKey by remember { mutableStateOf("") }
    var askKey by rememberSaveable { mutableStateOf(SecretKeyAsk.No) }
    // The account waits for its address to be confirmed: a new link can be asked for.
    var unconfirmed by rememberSaveable { mutableStateOf(false) }
    val vm = viewModel(key = "sign-in:${state.activeId}") { SignInViewModel(ctx.repo) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    // "Sign in with another device": whether the server has it. Null while it isn't known; asked again
    // when PassAuth comes back on screen, when the connection returns and with "Try again".
    var deviceLoginOffered by remember(state.server) { mutableStateOf<Boolean?>(null) }
    var deviceLoginAsked by remember(state.server) { mutableStateOf(false) }
    var askAgain by remember { mutableIntStateOf(0) }
    LifecycleResumeEffect(Unit) {
        if (deviceLoginAsked && deviceLoginOffered == null) askAgain++
        onPauseOrDispose { }
    }
    OnConnection { if (deviceLoginAsked && deviceLoginOffered == null) askAgain++ }
    LaunchedEffect(state.server, askAgain) {
        val offered = try {
            ctx.repo.deviceLoginAvailable()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        }
        deviceLoginOffered = offered
        deviceLoginAsked = true
    }
    val deviceRequest by ctx.repo.deviceLogin.collectAsState()
    val deviceCode by ctx.repo.deviceCode.collectAsState()

    // An approved device sign-in: the approving app's code comes before anything is unlocked or kept.
    deviceCode?.takeIf { it.record == state.activeId }?.let { pending ->
        return DeviceCodeScreen(
            ctx, pending,
            onStopped = { message ->
                vm.challenge = null
                withDevice = false
                error = message
            },
            onCancel = {
                vm.challenge = null
                withDevice = false
            },
        )
    }
    if (changingServer) {
        // The list still belongs to the account: signing in to it again (the server only moved) keeps it.
        val warning = OfflineChanges.changeServerWarning(state.pendingChanges)
        return SetupScreen(ctx, initial = state.server, warning = warning, onCancel = { changingServer = false }, onConnected = { changingServer = false })
    }
    if (creating || vm.made != null) {
        return RegisterScreen(ctx, vm, onSignIn = { e, p, sk ->
            creating = false
            vm.clear()
            email = e
            if (p != null) {
                busy = true
                ctx.scope.launch {
                    try {
                        (ctx.repo.login(e, p, sk) as? LoginResult.TwoFactor)?.let { vm.challenge = it }
                    } catch (ex: CancellationException) {
                        throw ex
                    } catch (ex: Exception) {
                        error = errorMessage(ex)
                    }
                    busy = false
                }
            }
        }, onBack = { creating = false })
    }
    vm.challenge?.let { c ->
        return TwoStepScreen(ctx, c, email) {
            vm.challenge = null
            ctx.scope.launch { ctx.repo.cancelTwoFactor() }
        }
    }
    if (withDevice || deviceRequest?.record == state.activeId) {
        return DeviceLoginScreen(
            ctx, email,
            onBack = { withDevice = false },
            onTwoFactor = { r, e ->
                email = e
                withDevice = false
                vm.challenge = r
            },
        )
    }

    fun submit() {
        if (busy || email.isBlank() || password.isEmpty()) return
        busy = true
        error = null
        ctx.scope.launch {
            try {
                when (val r = ctx.repo.login(email, password, secretKey.ifBlank { null })) {
                    is LoginResult.TwoFactor -> vm.challenge = r
                    LoginResult.Done, LoginResult.CodeNeeded -> Unit
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                askKey = SecretKeyAsk.after(e, askKey)
                unconfirmed = (e as? ApiException)?.hasCode("email_not_verified") == true
                error = errorMessage(e)
            }
            busy = false
        }
    }

    AuthFrame("Sign in to PassAuth") {
        TextInput(email, { email = it }, "Email", keyboardType = KeyboardType.Email)
        PasswordField(
            password, { password = it }, "Master password",
            imeAction = if (askKey != SecretKeyAsk.No) ImeAction.Next else ImeAction.Done, onImeAction = if (askKey != SecretKeyAsk.No) null else ::submit,
        )
        SecretKeyField(askKey, secretKey, { secretKey = it }, ::submit)
        ErrorText(error)
        if (unconfirmed) NewLinkButton(ctx, email)
        PrimaryButton(if (busy) "Signing in…" else "Sign in", ::submit, enabled = email.isNotBlank() && password.isNotEmpty(), busy = busy)
        Column(Modifier.fillMaxWidth()) {
            OutlinedButton(onClick = { error = null; withDevice = true }, enabled = !busy && deviceLoginOffered == true, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Outlined.Devices, null, Modifier.size(18.dp))
                Spacer(Modifier.size(8.dp))
                Text(DeviceLogin.LINK)
            }
            if (deviceLoginAsked) {
                ServerFeatureText.reason(deviceLoginOffered, ServerFeatureText.DEVICE_LOGIN)?.let { FeatureNote(it, retry = if (deviceLoginOffered == null) ({ askAgain++ }) else null) }
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(host(state.server), style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted)
            TextButton(onClick = { changingServer = true }) { Text("Change server") }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("New to PassAuth?", style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted)
            TextButton(onClick = { creating = true }) { Text("Create account") }
        }
        OtherAccounts(ctx)
    }
}

// ------------------------------------------------- sign in with another device

/**
 * Sign in with another device: the email, then the five words to compare and a countdown while
 * the other device decides. The request lives in the repository ([VaultRepository.deviceLogin]),
 * so a new screen (a rotation) keeps waiting for the same one.
 */
@Composable
private fun DeviceLoginScreen(ctx: UiCtx, initialEmail: String, onBack: () -> Unit, onTwoFactor: (LoginResult.TwoFactor, String) -> Unit) {
    val pending by ctx.repo.deviceLogin.collectAsState()
    val request = pending?.takeIf { it.record == ctx.state.activeId }
    var email by rememberSaveable { mutableStateOf(initialEmail) }
    var busy by remember { mutableStateOf(false) }
    var error by rememberSaveable { mutableStateOf<String?>(null) }

    if (request != null) {
        LaunchedEffect(request) {
            try {
                when (val r = ctx.repo.awaitDeviceLogin(request)) {
                    is LoginResult.TwoFactor -> onTwoFactor(r, request.email)
                    // The code screen takes over (the repository's deviceCode).
                    LoginResult.CodeNeeded, LoginResult.Done -> Unit
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = errorMessage(e)
            }
        }
        var now by remember { mutableLongStateOf(System.currentTimeMillis() / 1000) }
        LaunchedEffect(request) {
            while (true) {
                now = System.currentTimeMillis() / 1000
                delay(1_000)
            }
        }
        BackHandler { ctx.repo.cancelDeviceLogin() }
        AuthFrame(DeviceLogin.WAIT_TITLE) {
            Text(DeviceLogin.waitText(request.email), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.fillMaxWidth())
            Surface(
                shape = RoundedCornerShape(Radius.control),
                color = MaterialTheme.colorScheme.surfaceVariant,
                border = BorderStroke(1.dp, PassAuthTheme.colors.line),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    request.phrase,
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.SemiBold,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.padding(16.dp).semantics { liveRegion = LiveRegionMode.Polite },
                )
            }
            Text(DeviceLogin.expiresIn(request.expiresAt, now), style = MaterialTheme.typography.bodyMedium, color = PassAuthTheme.colors.muted)
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                Text(DeviceLogin.WAITING, style = MaterialTheme.typography.bodyMedium)
            }
            QuietActions { QuietButton("Cancel", { ctx.repo.cancelDeviceLogin() }) }
        }
        return
    }

    fun send() {
        if (busy || email.isBlank()) return
        busy = true
        error = null
        ctx.scope.launch {
            try {
                ctx.repo.beginDeviceLogin(email)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = errorMessage(e)
            }
            busy = false
        }
    }

    BackHandler { if (!busy) onBack() }
    AuthFrame(DeviceLogin.TITLE) {
        Text(DeviceLogin.INTRO, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.fillMaxWidth())
        TextInput(email, { email = it }, "Email", keyboardType = KeyboardType.Email, imeAction = ImeAction.Go, onImeAction = ::send)
        ErrorText(error)
        PrimaryButton(if (busy) "Sending…" else DeviceLogin.SEND, ::send, enabled = email.isNotBlank(), busy = busy)
        QuietActions { QuietButton("Back", onBack, enabled = !busy) }
    }
}

/**
 * "Enter the 6-digit code shown on your other device." The approving app shows it once the user
 * picked the right words there; nothing is unlocked or kept here before it is confirmed. A wrong
 * code says how many tries are left; the third stops the sign-in ([onStopped] with what to do) and
 * signs its session out; "Cancel" drops it too.
 */
@Composable
private fun DeviceCodeScreen(ctx: UiCtx, pending: DeviceCodeRequest, onStopped: (String) -> Unit, onCancel: () -> Unit) {
    var code by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    fun submit() {
        if (busy || code.isBlank()) return
        busy = true
        error = null
        ctx.scope.launch {
            try {
                when (val r = ctx.repo.confirmDeviceCode(pending, code)) {
                    // Signed in and unlocked: the app moves on.
                    CodeCheck.Confirmed -> Unit
                    is CodeCheck.Wrong -> {
                        error = r.message
                        code = ""
                    }
                    is CodeCheck.NotACode -> error = r.message
                    is CodeCheck.Stopped -> onStopped(r.message)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = errorMessage(e)
            }
            busy = false
        }
    }

    val cancel = {
        ctx.repo.cancelDeviceCode()
        onCancel()
    }
    BackHandler { if (!busy) cancel() }
    AuthFrame(DeviceLogin.CODE_TITLE, pending.email) {
        Text(DeviceLogin.CODE_INTRO, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.fillMaxWidth())
        TextInput(
            code, { v -> code = v.filter { it.isDigit() || it == ' ' || it == '-' }.take(9); error = null }, DeviceLogin.CODE_LABEL,
            mono = true, keyboardType = KeyboardType.NumberPassword, imeAction = ImeAction.Done, onImeAction = ::submit,
        )
        ErrorText(error)
        PrimaryButton(if (busy) "Checking…" else "Sign in", ::submit, enabled = code.isNotBlank(), busy = busy)
        QuietActions {
            QuietButton("Cancel", cancel, enabled = !busy)
        }
    }
}

private fun providerLabel(p: String) = when (p) {
    "totp" -> "Authenticator app"
    "email" -> "Email code"
    "recovery" -> "Recovery code"
    "passkey" -> SecurityKeyHandoff.METHOD
    else -> p
}

/**
 * Two-step methods the app can use, in the server's order: security keys / passkeys (WebAuthn
 * `passkey`) only when the server has the key page ([keyPage]); authenticator app when none is known.
 */
internal fun twoStepChoices(providers: List<String>, keyPage: Boolean) =
    providers.filter { it == "totp" || it == "email" || it == "recovery" || (it == "passkey" && keyPage) }.distinct().ifEmpty { listOf("totp") }

private const val SECURITY_KEY_ONLY =
    "This account uses a security key for two-step login. ${ServerFeatureText.SECURITY_KEY_PAGE} Use a recovery code, or sign in with the web vault."

@Composable
private fun TwoStepScreen(ctx: UiCtx, challenge: LoginResult.TwoFactor, email: String, onCancel: () -> Unit) {
    // Whether the server has the key page (null: not known); without it the security key row is off, with the reason.
    var keyPage by remember { mutableStateOf<Boolean?>(null) }
    var askAgain by remember { mutableIntStateOf(0) }
    var asked by remember { mutableStateOf(false) }
    LaunchedEffect(challenge.token, askAgain) {
        if ("passkey" !in challenge.providers) return@LaunchedEffect
        keyPage = runCatching { ctx.repo.securityKeyPageAvailable() }.getOrNull()
        asked = true
    }
    val choices = twoStepChoices(challenge.providers, keyPage == true)
    val keyReason = if (asked && "passkey" in challenge.providers) ServerFeatureText.reason(keyPage, ServerFeatureText.SECURITY_KEY_PAGE) else null
    val securityKeyOnly = keyPage == false && "passkey" in challenge.providers && choices.all { it == "recovery" }
    var picked by rememberSaveable { mutableStateOf<String?>(null) }
    val provider = picked?.takeIf { it in choices } ?: choices.first()
    var code by remember { mutableStateOf("") }
    var remember by rememberSaveable { mutableStateOf(true) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var note by remember { mutableStateOf<String?>(null) }

    fun verify() {
        if (busy || code.isBlank() || provider == "passkey") return
        busy = true
        error = null
        ctx.scope.launch {
            try {
                ctx.repo.verifyTwoFactor(challenge.token, provider, code, remember)
            } catch (e: Exception) {
                error = errorMessage(e)
                busy = false
            }
        }
    }

    fun pick(p: String) {
        picked = p
        code = ""
        error = null
    }

    BackHandler { if (!busy) onCancel() }
    AuthFrame("Two-step login") {
        if (securityKeyOnly) Alert(SECURITY_KEY_ONLY)
        if (choices.size > 1 || keyReason != null) {
            Text("Verify with", style = MaterialTheme.typography.labelLarge, modifier = Modifier.fillMaxWidth())
            // One row per method: three names don't fit next to each other on a phone.
            Column(Modifier.fillMaxWidth().selectableGroup()) {
                choices.forEach { p -> RadioRow(providerLabel(p), provider == p, { pick(p) }) }
                if (keyReason != null) RadioRow(SecurityKeyHandoff.METHOD, false, {}, reason = keyReason)
            }
            if (keyReason != null && keyPage == null) QuietActions { QuietButton("Try again", { askAgain++ }) }
        }
        if (provider == "passkey") {
            CheckRow("Remember this device", remember, { remember = it }, help = "Skip two-step login on this device for a while.")
            ErrorText(error)
            SecurityKeyPanel(ctx, challenge.token, remember) { error = it }
            QuietActions { QuietButton("Back", onCancel) }
            return@AuthFrame
        }
        TextInput(
            code, { code = it }, if (provider == "recovery") "Recovery code" else "6-digit code", mono = true,
            keyboardType = if (provider == "recovery") KeyboardType.Ascii else KeyboardType.Number,
            imeAction = ImeAction.Done, onImeAction = ::verify,
        )
        if (provider == "email") {
            OutlinedButton(onClick = {
                ctx.scope.launch {
                    try {
                        ctx.repo.sendTwoFactorEmail(challenge.token)
                        note = "Code sent to $email."
                    } catch (e: Exception) {
                        error = errorMessage(e)
                    }
                }
            }, modifier = Modifier.fillMaxWidth()) { Text("Email me a code") }
        }
        CheckRow("Remember this device", remember, { remember = it }, help = "Skip two-step login on this device for a while.")
        note?.let { Alert(it, AlertKind.Ok) }
        ErrorText(error)
        PrimaryButton(if (busy) "Verifying…" else "Verify and sign in", ::verify, enabled = code.isNotBlank(), busy = busy)
        QuietActions { QuietButton("Back", onCancel) }
    }
}

// --------------------------------------------------------------- register

/** Create an account (the web vault's Register). `onSignIn(email, password?, secretKey?)`. */
@Composable
private fun RegisterScreen(ctx: UiCtx, vm: SignInViewModel, onSignIn: (String, String?, String?) -> Unit, onBack: () -> Unit) {
    var email by rememberSaveable { mutableStateOf("") }
    var name by rememberSaveable { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var hint by remember { mutableStateOf(false) }
    var withSecretKey by rememberSaveable { mutableStateOf(false) }
    val busy = vm.creating
    val error = vm.createError
    var saved by remember { mutableStateOf(false) }
    var closed by remember { mutableStateOf(false) }
    // The server's policies: master password length, and whether a Secret Key is required.
    var policies by remember { mutableStateOf(io.passauth.app.data.Policies()) }
    LaunchedEffect(Unit) {
        val config = ctx.repo.publicConfig()
        closed = config?.signupsAllowed == false
        config?.policies?.let { policies = it }
    }
    LaunchedEffect(policies.requireSecretKey) { if (policies.requireSecretKey) withSecretKey = true }
    val minLength = PolicyRules.minPasswordLength(policies)

    val saveKit = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        val made = vm.made ?: return@rememberLauncherForActivityResult
        val sk = made.account.secretKey ?: return@rememberLauncherForActivityResult
        if (uri == null) return@rememberLauncherForActivityResult
        runCatching {
            ctx.activity.contentResolver.openOutputStream(uri)!!.use { it.write(emergencyKit(ctx.state.server, made.email, sk).toByteArray()) }
        }.onSuccess { ctx.notify("Emergency Kit saved.") }.onFailure { ctx.warn("Couldn't save the Emergency Kit. Try another place.") }
    }

    var saveFirst by remember { mutableStateOf(false) }
    vm.made?.let { made ->
        val d = made.account
        if (d.secretKey != null) SecureWindow()
        val open = {
            // Confirmed as saved: it isn't shown again after the sign-in. In the app's scope, since this page closes.
            d.secretKey?.let { sk -> ctx.graph.scope.launch { ctx.repo.secretKeySaved(sk) } }
            onSignIn(made.email, if (d.emailVerificationRequired) null else made.password, d.secretKey)
        }
        // Back would skip saving the key: it waits for the tick, then does what the button does.
        BackHandler { if (d.secretKey == null || saved) open() else saveFirst = true }
        return AuthFrame("Your vault is ready") {
            if (d.secretKey != null) {
                Text(
                    "This is your Secret Key. You need it, together with your master password, to sign in on a new device. " +
                        "Save it now: PassAuth cannot recover it.",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Surface(
                    shape = RoundedCornerShape(Radius.control),
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    border = BorderStroke(1.dp, PassAuthTheme.colors.line),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    SelectionContainer {
                        Text(
                            secretKeyLines(d.secretKey, largeText()),
                            fontFamily = FontFamily.Monospace,
                            textAlign = TextAlign.Center,
                            // Never broken inside a group: such a key is easy to copy down wrong.
                            autoSize = SecretKeySize,
                            maxLines = if (largeText()) 2 else 1,
                            modifier = Modifier.fillMaxWidth().padding(14.dp),
                        )
                    }
                }
                val buttons: @Composable (Modifier) -> Unit = { m ->
                    OutlinedButton(onClick = { ctx.graph.lock.expectSystemScreen(); saveKit.launch("PassAuth-Emergency-Kit.txt") }, modifier = m) { Text("Save Emergency Kit", textAlign = TextAlign.Center) }
                    OutlinedButton(onClick = { ctx.copy(d.secretKey, "Secret Key") }, modifier = m) { Text("Copy Secret Key", textAlign = TextAlign.Center) }
                }
                // Side by side their words don't fit with large text.
                if (largeText()) Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) { buttons(Modifier.fillMaxWidth()) }
                else Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) { buttons(Modifier.weight(1f)) }
                CheckRow("I saved my Secret Key somewhere safe", saved, { saved = it; saveFirst = false })
                ErrorText("Save your Secret Key first, then tick the box above.".takeIf { saveFirst })
            }
            if (d.emailVerificationRequired) {
                Alert("We sent a verification link to ${made.email}. Open it, then sign in.", AlertKind.Ok)
                NewLinkButton(ctx, made.email)
            }
            PrimaryButton(
                if (d.emailVerificationRequired) "Go to sign in" else "Open my vault",
                open,
                enabled = d.secretKey == null || saved,
            )
        }
    }

    fun submit() {
        vm.createError = null
        if (password.length < minLength) return run { vm.createError = "Use at least $minLength characters for your master password." }
        if (password != confirm) return run { vm.createError = "The two passwords don't match." }
        if (estimateBits(password) < 50 && !hint) {
            hint = true
            return run { vm.createError = "This password is easy to guess. Choose a longer one, or select Create account again to use it anyway." }
        }
        vm.create(email, name, password, withSecretKey || policies.requireSecretKey)
    }

    BackHandler { if (!busy) onBack() }
    AuthFrame("Create your PassAuth account", "Everything is encrypted on this device before it reaches the server.") {
        if (closed) {
            Alert("Sign-ups are closed on this server. Ask the administrator for an invitation, then create your account with the invited email address.")
        }
        TextInput(email, { email = it }, "Email", keyboardType = KeyboardType.Email)
        TextInput(name, { name = it }, "Your name")
        PasswordField(password, { password = it; hint = false }, "Master password", imeAction = ImeAction.Next)
        StrengthMeter(password, master = true)
        PasswordField(confirm, { confirm = it }, "Confirm master password", imeAction = ImeAction.Next)
        Alert("Your master password can't be reset. If you forget it, the data in your vault can't be recovered by anyone, including the server administrator.")
        CheckRow(
            "Add a Secret Key", withSecretKey || policies.requireSecretKey, { withSecretKey = it },
            help = "A second, random key that never leaves your devices. Even if the server is breached, your vault can't be cracked by guessing your password. You'll enter it once on each new device." +
                if (policies.requireSecretKey) " ${PolicyRules.SECRET_KEY_POLICY_NOTE}" else "",
            enabled = !policies.requireSecretKey,
        )
        ErrorText(error)
        PrimaryButton(if (busy) "Creating account…" else "Create account", ::submit, enabled = email.isNotBlank() && password.isNotEmpty(), busy = busy)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Already have an account?", style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted)
            TextButton(onClick = { vm.createError = null; onBack() }) { Text("Sign in") }
        }
    }
}

/** "Send a new link" for an account whose address isn't confirmed yet; quiet for a while after each one (the server allows 5 an hour). */
@Composable
private fun NewLinkButton(ctx: UiCtx, email: String) {
    var busy by remember { mutableStateOf(false) }
    var sent by rememberSaveable { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(sent) {
        if (sent) {
            delay(60_000)
            sent = false
        }
    }
    if (sent) Alert(ServerErrors.NEW_LINK_SENT, AlertKind.Ok)
    ErrorText(error)
    OutlinedButton(
        onClick = {
            busy = true
            error = null
            ctx.scope.launch {
                try {
                    ctx.repo.resendVerification(email)
                    sent = true
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    error = errorMessage(e)
                } finally {
                    busy = false
                }
            }
        },
        enabled = !busy && !sent && email.isNotBlank(),
        modifier = Modifier.fillMaxWidth(),
    ) { Text(if (busy) "Sending…" else "Send a new link") }
}

/** A sign-in that would delete changes of another account waiting on this phone asks first ([VaultRepository.lostChanges]). */
@Composable
fun LostChangesSheet(ctx: UiCtx) {
    val asked by ctx.repo.lostChanges.collectAsState()
    val q = asked ?: return
    val stop = { ctx.repo.answerLostChanges(q, delete = false) }
    DecisionSheet(
        onDismiss = stop,
        title = "Delete the waiting changes?",
        subtitle = ctx.state.email,
        tile = { Tile(icon = Icons.Outlined.Warning, danger = true) },
        actions = {
            PrimaryButton("Delete and sign in", { ctx.repo.answerLostChanges(q, delete = true) }, danger = true)
            QuietActions { QuietButton("Cancel", stop) }
        },
    ) {
        OfflineChanges.lostWarning(q.count)?.let { io.passauth.app.ui.components.WarningNote(it) }
        PromptText(OfflineChanges.othersChanges(q.count))
    }
}

private fun emergencyKit(server: String, email: String, secretKey: String) = listOf(
    "PassAuth Emergency Kit",
    "",
    "Server:      $server",
    "Email:       $email",
    "Secret Key:  $secretKey",
    "",
    "Master password: ______________________________",
    "",
    "Keep this kit somewhere safe and offline, such as a printed copy in a drawer",
    "or safe. You need the Secret Key and your master password to sign in on a new",
    "device. PassAuth cannot recover either of them for you.",
    "",
).joinToString("\n")

/**
 * Password strength from the core's estimate (bits of entropy). [master]: the web vault's
 * master password meter (Weak below 50 bits, Fair 50–64, Good 65–79, Strong from 80);
 * otherwise the generator's (Weak below 40, Fair below 60).
 */
@Composable
fun StrengthMeter(password: String, master: Boolean = false) {
    if (password.isEmpty()) return
    val bits = remember(password) { estimateBits(password) }
    val (label, level) = if (master) {
        io.passauth.app.data.MasterPasswordRules.strength(bits).let { it.label to it.level }
    } else {
        when {
            bits < 40 -> "Weak" to 1
            bits < 60 -> "Fair" to 2
            bits < 80 -> "Good" to 3
            else -> "Strong" to 4
        }
    }
    val color = when (level) {
        1 -> MaterialTheme.colorScheme.error
        2 -> MaterialTheme.colorScheme.primary
        else -> PassAuthTheme.colors.ok
    }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            repeat(4) { i ->
                Box(
                    Modifier.weight(1f).height(4.dp).background(
                        if (i < level) color else PassAuthTheme.colors.line,
                        RoundedCornerShape(2.dp),
                    ),
                )
            }
        }
        Text("Strength: $label", style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted)
    }
}

// ----------------------------------------------------------------- unlock

/** The unlock form's state and actions, shared by the app's lock screen and the prompts over other apps. */
@Stable
class UnlockUi internal constructor(ctx: UiCtx) {
    internal var ctx: UiCtx = ctx
    var password by mutableStateOf("")
    var secretKey by mutableStateOf("")
    var busy by mutableStateOf(false)
        private set
    var error by mutableStateOf<String?>(null)
        private set
    private var askedKey by mutableStateOf(SecretKeyAsk.No)
    private val state get() = ctx.state
    val askKey: SecretKeyAsk get() = if (state.secretKeyRequired && !state.secretKeyStored) SecretKeyAsk.Needed else askedKey
    val canBio: Boolean get() = state.biometricEnabled && biometricsAvailable(ctx.activity)

    fun submit() {
        if (busy || password.isEmpty()) return
        busy = true
        error = null
        ctx.scope.launch {
            try {
                ctx.repo.unlock(password, secretKey.ifBlank { null })
                password = ""
                secretKey = ""
            } catch (e: Exception) {
                askedKey = SecretKeyAsk.after(e, askedKey)
                error = errorMessage(e)
            } finally {
                // Also after an unlock that a lock overtook: the form stays and must work again.
                busy = false
            }
        }
    }

    /** The biometric prompt while it waits for the user; null once they answered. */
    private var asking: Job? = null

    /** The unlock page went away (signed out elsewhere, another account): its prompt goes too. */
    internal fun stopAsking() {
        asking?.cancel()
    }

    fun biometric() {
        if (busy) return
        asking = ctx.scope.launch {
            try {
                val (id, sealed) = ctx.repo.biometricBlob() ?: return@launch
                val key = Keystore.biometricKey(id)
                val cipher = try {
                    key?.let { Keystore.biometricCipher(it, sealed) }
                } catch (_: KeyPermanentlyInvalidatedException) {
                    null
                }
                if (cipher == null) {
                    ctx.repo.disableBiometric()
                    error = "Biometrics changed on this device. Unlock with your master password, then turn biometric unlock on again in Settings."
                    return@launch
                }
                val ok = ctx.activity.authenticate(cipher, "Unlock PassAuth", state.email) ?: return@launch
                asking = null
                busy = true
                try {
                    ctx.repo.unlockWithBiometric(ok)
                } finally {
                    busy = false
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = errorMessage(e)
            }
        }
    }
}

/** The unlock form for [ctx]; asks for biometrics straight away when they are on. */
@Composable
fun rememberUnlockUi(ctx: UiCtx): UnlockUi {
    val ui = remember { UnlockUi(ctx) }
    ui.ctx = ctx
    LaunchedEffect(Unit) { if (ui.canBio) ui.biometric() }
    DisposableEffect(ui) { onDispose { ui.stopAsking() } }
    return ui
}

/** The fields of the unlock form: master password and, on a device without it or with one that doesn't fit, the Secret Key. */
@Composable
fun UnlockFields(ui: UnlockUi, modifier: Modifier = Modifier) {
    PasswordField(
        ui.password, { ui.password = it }, "Master password", modifier = modifier,
        imeAction = if (ui.askKey != SecretKeyAsk.No) ImeAction.Next else ImeAction.Done, onImeAction = if (ui.askKey != SecretKeyAsk.No) null else ui::submit,
    )
    SecretKeyField(ui.askKey, ui.secretKey, { ui.secretKey = it }, ui::submit)
}

@Composable
fun UnlockScreen(ctx: UiCtx, title: String = "Unlock PassAuth") {
    val state = ctx.state
    val ui = rememberUnlockUi(ctx)
    var confirmLogout by remember { mutableStateOf(false) }

    AuthFrame(title, state.email) {
        UnlockFields(ui)
        ErrorText(ui.error)
        PrimaryButton(if (ui.busy) "Unlocking…" else "Unlock", ui::submit, enabled = ui.password.isNotEmpty(), busy = ui.busy)
        QuietActions {
            if (ui.canBio) QuietButton("Use biometrics", ui::biometric, enabled = !ui.busy, icon = Icons.Outlined.Fingerprint)
            QuietButton("Sign out", { confirmLogout = true })
        }
        OtherAccounts(ctx)
    }
    if (confirmLogout) LogoutSheet(ctx) { confirmLogout = false }
}

/** "Sign out?": what it removes from this device, with the account it applies to. */
@Composable
fun LogoutSheet(ctx: UiCtx, close: () -> Unit) {
    val state = ctx.state
    val many = state.accounts.size > 1
    val tablet = io.passauth.app.data.isTablet(androidx.compose.ui.platform.LocalConfiguration.current.smallestScreenWidthDp)
    var forgetKey by remember(state.activeId) { mutableStateOf(false) }
    DecisionSheet(
        onDismiss = close,
        title = "Sign out?",
        subtitle = state.email,
        tile = { Tile(icon = Icons.AutoMirrored.Outlined.Logout) },
        actions = {
            PrimaryButton("Sign out", {
                close()
                ctx.launch { ctx.repo.logout(forgetSecretKey = forgetKey) }
            }, danger = true)
            QuietActions { QuietButton("Cancel", close) }
        },
    ) {
        PromptText(
            if (many) "This account, its offline copy and biometric unlock are removed from this device. Your vault stays on your server."
            else "You'll need your master password to sign in again. Your vault stays on your server.",
        )
        // Offline changes that haven't been sent go with the account's data on this device.
        io.passauth.app.data.OfflineChanges.lostWarning(state.pendingChanges)?.let { io.passauth.app.ui.components.WarningNote(it) }
        // The Secret Key stays on this phone, so that signing in again is easy, unless the user says otherwise here.
        when (state.forgetKey) {
            io.passauth.app.data.ForgetKey.Offered ->
                io.passauth.app.ui.components.CheckRow(ForgetKeyText.choice(tablet), forgetKey, { forgetKey = it }, help = ForgetKeyText.HELP)
            io.passauth.app.data.ForgetKey.Unsaved -> PromptText(ForgetKeyText.unsaved(tablet))
            io.passauth.app.data.ForgetKey.None -> Unit
        }
    }
}

// --------------------------------------------------------- other accounts

private fun statusLabel(s: Status) = when (s) {
    Status.Unlocked -> "Unlocked"
    Status.Locked -> "Locked"
    Status.LoggedOut -> "Signed out"
    Status.Setup -> ""
}

/** On the setup, sign-in and unlock screens: switch to another account, or cancel adding one. */
@Composable
private fun OtherAccounts(ctx: UiCtx) {
    val state = ctx.state
    val others = state.accounts.filter { it.id != state.activeId }
    if (others.isEmpty()) return
    val adding = state.accounts.none { it.id == state.activeId }
    Column(Modifier.fillMaxWidth().padding(top = 12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(if (adding) "Or go back to" else "Switch account", style = MaterialTheme.typography.labelMedium, color = PassAuthTheme.colors.muted)
        others.forEach { a ->
            AccountRow(a) {
                ctx.launch { if (adding) ctx.repo.cancelAddAccount(a.id) else ctx.repo.switchAccount(a.id) }
            }
        }
    }
}

@Composable
fun AccountRow(a: AccountSummary, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Avatar(initials(a.name, a.email), 32.dp, image = a.avatar)
        Column(Modifier.weight(1f)) {
            Text(a.name.ifEmpty { a.email }, style = MaterialTheme.typography.bodyMedium, maxLines = 1)
            Text(host(a.server), style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted, maxLines = 1)
        }
        Text(statusLabel(a.status), style = MaterialTheme.typography.labelSmall, color = PassAuthTheme.colors.muted)
    }
}
