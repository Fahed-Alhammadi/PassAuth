package io.passauth.app.ui.settings

import androidx.compose.material3.IconButton
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material3.LocalContentColor
import androidx.compose.runtime.produceState
import io.passauth.app.data.SecurityKeyInfo
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material.icons.outlined.ContentCopy
import io.passauth.app.data.SessionText
import io.passauth.app.data.SessionInfo
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material.icons.outlined.PhoneIphone
import androidx.compose.material.icons.outlined.PhoneAndroid
import androidx.compose.material.icons.outlined.Laptop
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.Extension
import androidx.compose.material.icons.outlined.Devices
import androidx.compose.material.icons.outlined.DesktopWindows
import androidx.compose.material.icons.automirrored.outlined.Logout
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Password
import androidx.compose.material.icons.outlined.PhonelinkLock
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.Warning
import io.passauth.app.ui.components.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import io.passauth.app.ui.components.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import io.passauth.app.ui.components.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.autofill.ContentType
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.contentType
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import io.passauth.app.data.EmergencyKit
import io.passauth.app.data.PolicyRules
import io.passauth.app.data.QrEncoder
import io.passauth.app.data.TwoStepGate
import io.passauth.app.data.SecretKeyChoice
import io.passauth.app.data.ShowOnce
import io.passauth.app.data.TwoFactor
import io.passauth.app.data.Violation
import io.passauth.app.ui.auth.SecretKeyAsk
import io.passauth.app.ui.auth.SecretKeyField
import io.passauth.app.ui.FeatureNote
import io.passauth.app.ui.ServerFeatureText
import io.passauth.app.ui.components.DecisionSheet
import io.passauth.app.ui.components.LocalOnSheet
import io.passauth.app.ui.components.LocalOnTyping
import io.passauth.app.ui.components.PageColumn
import io.passauth.app.ui.components.PrimaryButton
import io.passauth.app.ui.components.PromptText
import io.passauth.app.ui.components.QuietActions
import io.passauth.app.ui.components.QuietButton
import io.passauth.app.ui.components.SecretKeySize
import io.passauth.app.ui.components.largeText
import io.passauth.app.ui.components.secretKeyLines
import io.passauth.app.ui.components.SheetNote
import io.passauth.app.ui.components.Tile
import io.passauth.app.ui.Route
import io.passauth.app.ui.SecureWindow
import io.passauth.app.ui.UiCtx
import io.passauth.app.ui.auth.StrengthMeter
import io.passauth.app.ui.components.Alert
import io.passauth.app.ui.components.CardSection
import io.passauth.app.ui.components.CheckRow
import io.passauth.app.ui.components.ErrorText
import io.passauth.app.ui.components.PageBar
import io.passauth.app.ui.components.PasswordField
import io.passauth.app.ui.theme.PassAuthTheme
import io.passauth.app.ui.theme.Radius
import io.passauth.app.ui.theme.Space
import io.passauth.core.estimateBits
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The account's [SecurityViewModel] (one per account, kept by the activity). */
@Composable
internal fun securityViewModel(ctx: UiCtx): SecurityViewModel =
    viewModel(key = "security:${ctx.state.activeId}") { SecurityViewModel(ctx.repo) }

/**
 * Wiring shared by the security screens: snackbar notices, FLAG_SECURE, forgetting
 * secrets when the screen is really left (not when the activity is only recreated).
 */
@Composable
private fun SecurityScreenEffects(ctx: UiCtx, vm: SecurityViewModel) {
    SecureWindow()
    LaunchedEffect(vm) { vm.notices.collect { ctx.notify(it) } }
    DisposableEffect(vm) {
        onDispose { if (!ctx.activity.isChangingConfigurations) vm.clear() }
    }
    ShownOnceDialogs(ctx, vm)
}

/** Settings → Account security: the rows that open these screens. */
@Composable
internal fun AccountSecurityLinks(ctx: UiCtx) {
    Text("Account", style = MaterialTheme.typography.labelLarge, modifier = Modifier.semantics { heading() })
    NavRow(Icons.Outlined.Password, "Change master password", "Also turns the Secret Key on or off.") {
        ctx.go(Route.Settings("password"))
    }
    NavRow(Icons.Outlined.PhonelinkLock, "Two-step login", "Authenticator app, email codes, security keys and recovery codes.") {
        ctx.go(Route.Settings("two-step"))
    }
    NavRow(Icons.Outlined.Devices, "Signed-in devices", "Where your account is signed in, and signing devices out.") {
        ctx.go(Route.Settings("sessions"))
    }
}

@Composable
private fun NavRow(icon: ImageVector, title: String, help: String, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable(role = Role.Button, onClick = onClick).padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(icon, null, tint = MaterialTheme.colorScheme.primary)
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Muted(help)
        }
        Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, null, tint = PassAuthTheme.colors.muted)
    }
}

@Composable
private fun SecurityPage(ctx: UiCtx, title: String, vm: SecurityViewModel, content: @Composable ColumnScope.() -> Unit) {
    // A running request returns something to show (new Secret Key, recovery codes): stay until it ends.
    BackHandler(enabled = vm.working) { ctx.notify("Wait until PassAuth finishes.") }
    Scaffold(topBar = { PageBar(title, onBack = { if (vm.working) ctx.notify("Wait until PassAuth finishes.") else ctx.go(Route.Settings("security")) }) }) { padding ->
        PageColumn(padding, content = content)
    }
}

@Composable
private fun Card(title: String, on: Boolean? = null, content: @Composable ColumnScope.() -> Unit) {
    CardSection(null) {
        Column(Modifier.padding(vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(title, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f).semantics { heading() })
                if (on != null) OnBadge(on)
            }
            content()
        }
    }
}

@Composable
private fun OnBadge(on: Boolean) {
    Surface(
        shape = RoundedCornerShape(50),
        color = if (on) PassAuthTheme.colors.okSoft else MaterialTheme.colorScheme.surfaceVariant,
        contentColor = if (on) PassAuthTheme.colors.ok else PassAuthTheme.colors.muted,
    ) {
        Text(if (on) "On" else "Off", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(horizontal = 10.dp, vertical = 3.dp))
    }
}

// ------------------------------------------------------ master password

/** Settings → Account security → Change master password (and the Secret Key setting). */
@Composable
fun ChangePasswordScreen(ctx: UiCtx) {
    val vm = securityViewModel(ctx)
    SecurityScreenEffects(ctx, vm)
    val skOn = ctx.state.secretKeyRequired
    val askKey = secretKeyAsk(ctx, vm)
    val saveKit = rememberKitSaver(ctx)
    val policies = ctx.state.policies
    val minLength = PolicyRules.minPasswordLength(policies)
    // The server requires a Secret Key: the change keeps it on (or turns it on), never off.
    val skRequired = policies.requireSecretKey
    // The server asks for stronger encryption settings: new keys follow them, the same password is fine.
    val violations by ctx.repo.violations.collectAsState()
    val kdfFix = Violation.Kdf in violations[ctx.state.activeId].orEmpty()
    LaunchedEffect(skRequired, skOn) {
        if (skRequired && !skOn && vm.choice != SecretKeyChoice.TurnOn) vm.choice = SecretKeyChoice.TurnOn
        if (skRequired && skOn && vm.choice == SecretKeyChoice.TurnOff) vm.choice = SecretKeyChoice.Keep
    }

    SecurityPage(ctx, "Master password", vm) {
        Card("Change master password") {
            Text(
                "Your master password encrypts your vault and is never sent to the server. If you forget it, nobody can recover your data.",
                style = MaterialTheme.typography.bodyMedium,
            )
            PasswordField(vm.current, { vm.current = it }, "Current master password", imeAction = ImeAction.Next)
            SecretKeyField(askKey, vm.secretKey, { vm.secretKey = it }) { vm.changePassword(::estimateBits) }
            if (askKey == SecretKeyAsk.Needed) Muted("This phone doesn't have your Secret Key saved. Enter it from your Emergency Kit.")
            PasswordField(vm.next, vm::updateNext, "New master password", imeAction = ImeAction.Next)
            StrengthMeter(vm.next, master = true)
            Muted("At least $minLength characters. A few unrelated words are easy to remember and hard to guess.")
            if (kdfFix) Muted(PolicyRules.KDF_SAME_PASSWORD_NOTE)
            PasswordField(vm.confirm, { vm.confirm = it }, "Confirm new master password", onImeAction = { vm.changePassword(::estimateBits) })
            SecretKeyChoices(skOn, vm.choice, skRequired) { vm.choice = it }
            ErrorText(vm.error)
            Muted("Changing your master password signs out all your other devices. This phone stays signed in.")
            Button(onClick = { vm.changePassword(::estimateBits) }, enabled = !vm.busy, modifier = Modifier.fillMaxWidth()) {
                if (vm.busy) {
                    CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = LocalContentColor.current)
                    Spacer(Modifier.size(8.dp))
                }
                Text(if (vm.busy) "Changing password…" else "Change master password")
            }
        }
        Card("Secret Key", on = skOn) {
            Text(
                "A Secret Key is a long random code that's combined with your master password when you sign in on a new device. " +
                    "Even if someone learns your master password, they can't open your vault without it.",
                style = MaterialTheme.typography.bodyMedium,
            )
            Muted(
                when {
                    !skOn -> "When you turn it on, you'll get a Secret Key to save in an Emergency Kit."
                    ctx.state.secretKeyStored -> "This phone remembers your Secret Key. Keep your Emergency Kit somewhere safe: you need it to sign in on any other device."
                    else -> "This phone doesn't have your Secret Key saved. Use the Emergency Kit you saved when you turned it on."
                },
            )
            if (skRequired) Muted(PolicyRules.SECRET_KEY_POLICY_NOTE)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                // Turning it off isn't offered while the server requires it.
                if (!(skOn && skRequired)) {
                    OutlinedButton(onClick = { vm.openDialog(SecurityDialog.SecretKeyToggle) }, enabled = !vm.working) {
                        Icon(Icons.Outlined.Key, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(8.dp))
                        Text(if (skOn) "Turn off Secret Key" else "Turn on Secret Key")
                    }
                }
                if (skOn && ctx.state.secretKeyStored) {
                    OutlinedButton(onClick = { ctx.launch { ctx.repo.storedSecretKey()?.let(saveKit) } }) {
                        Icon(Icons.Outlined.Download, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(8.dp))
                        Text("Save Emergency Kit")
                    }
                }
            }
        }
    }
    if (vm.dialog == SecurityDialog.SecretKeyToggle) {
        ConfirmPasswordDialog(
            ctx, vm,
            title = if (skOn) "Turn off Secret Key" else "Turn on Secret Key",
            action = if (skOn) "Turn off Secret Key" else "Turn on Secret Key",
            danger = skOn,
            text = (
                if (skOn) "After this, your master password alone unlocks your vault on a new device. Your current Secret Key and Emergency Kit stop working."
                else "PassAuth will create a Secret Key for you to save. You'll need it, together with your master password, to sign in on other devices."
                ) + " All your other devices will be signed out.",
        )
    }
}

/** [required]: the server requires a Secret Key, so only the choices that keep (or turn on) one are offered. */
@Composable
private fun SecretKeyChoices(on: Boolean, selected: SecretKeyChoice, required: Boolean, onSelect: (SecretKeyChoice) -> Unit) {
    val all = if (on) {
        listOf(
            SecretKeyChoice.Keep to ("Keep my Secret Key" to "Your Secret Key and Emergency Kit keep working."),
            SecretKeyChoice.TurnOff to ("Turn off Secret Key" to "Your master password alone will open your vault on a new device."),
        )
    } else {
        listOf(
            SecretKeyChoice.Keep to ("No Secret Key" to "Your master password alone opens your vault on a new device."),
            SecretKeyChoice.TurnOn to ("Turn on Secret Key" to "PassAuth creates a Secret Key for you to save in an Emergency Kit."),
        )
    }
    val options = if (required) all.filter { (choice, _) -> choice.enabledAfter(on) } else all
    Text("Secret Key", style = MaterialTheme.typography.labelLarge, modifier = Modifier.semantics { heading() })
    if (required) Muted(PolicyRules.SECRET_KEY_POLICY_NOTE)
    Column(Modifier.selectableGroup()) {
        options.forEach { (choice, text) ->
            Row(
                Modifier.fillMaxWidth().heightIn(min = 48.dp).selectable(selected = selected == choice, onClick = { onSelect(choice) }, role = Role.RadioButton)
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = selected == choice, onClick = null)
                Column(Modifier.weight(1f).padding(start = 12.dp)) {
                    Text(text.first, style = MaterialTheme.typography.bodyLarge)
                    Muted(text.second)
                }
            }
        }
    }
    if (on && selected == SecretKeyChoice.Keep) Muted("If this phone doesn't have your Secret Key saved, PassAuth creates a new one.")
}

private const val KIT_SAVED = "Emergency Kit saved."
private const val KIT_FAILED = "Couldn't save the Emergency Kit. Try another place."

/**
 * Saves an Emergency Kit PDF where the user picks (Storage Access Framework). [onSaved]: whether it
 * was written; a sheet shows that itself, since it covers the page's notices.
 */
@Composable
private fun rememberKitSaver(ctx: UiCtx, onSaved: (Boolean) -> Unit = { ok -> if (ok) ctx.notify(KIT_SAVED) else ctx.warn(KIT_FAILED) }): (String) -> Unit {
    val scope = rememberCoroutineScope()
    var pending by remember { mutableStateOf<String?>(null) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/pdf")) { uri ->
        val sk = pending
        pending = null
        if (uri == null || sk == null) return@rememberLauncherForActivityResult
        val server = ctx.state.server
        val email = ctx.state.email
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    ctx.activity.contentResolver.openOutputStream(uri, "wt")!!.use {
                        EmergencyKit.writePdf(it, server, email, sk, DateFormat.getDateInstance(DateFormat.LONG).format(Date()))
                    }
                }
            }.isSuccess.let(onSaved)
        }
    }
    return { sk ->
        pending = sk
        ctx.graph.lock.expectSystemScreen()
        launcher.launch(EmergencyKit.FILE_NAME)
    }
}

// ----------------------------------------------------------- shown once

/** New recovery codes: shown once, closed only after "I saved it" (after a new Secret Key, [UnsavedSecretKeySheet]). */
@Composable
private fun ShownOnceDialogs(ctx: UiCtx, vm: SecurityViewModel) {
    val newKey by ctx.repo.unsavedSecretKey.collectAsState()
    if (newKey == null) vm.recovery?.let { once -> RecoveryCodesDialog(ctx, once, { vm.recovery = it }) { vm.recovery = null } }
}

/**
 * A new Secret Key, shown until the user says it is saved: right after it was made, after the next unlock when the app
 * was closed before that, and when the server's answer to the change got lost ([VaultRepository.unsavedSecretKey]).
 */
@Composable
fun UnsavedSecretKeySheet(ctx: UiCtx) {
    val unsaved by ctx.repo.unsavedSecretKey.collectAsState()
    val u = unsaved ?: return
    androidx.compose.runtime.key(u.key) {
        var once by remember { mutableStateOf(ShowOnce(u.key)) }
        SecretKeyDialog(ctx, once, { once = it }) { ctx.launch { ctx.repo.secretKeySaved(u.key) } }
    }
}

@Composable
private fun SecretKeyDialog(ctx: UiCtx, once: ShowOnce<String>, update: (ShowOnce<String>) -> Unit, close: () -> Unit) {
    var note by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val saveKit = rememberKitSaver(ctx) { ok ->
        note = KIT_SAVED.takeIf { ok }
        error = KIT_FAILED.takeIf { !ok }
    }
    // It stays open until the key is saved somewhere.
    DecisionSheet(
        onDismiss = { if (once.mayClose()) close() },
        title = "Save your new Secret Key",
        tile = { Tile(icon = Icons.Outlined.Key) },
        error = error,
        dismissable = false,
        actions = { PrimaryButton("Done", { if (once.mayClose()) close() }, enabled = once.saved) },
    ) {
        PromptText(
            "Any older Secret Key no longer works. " +
                "Save it now: without it, you can't sign in on a new device. This phone remembers it.",
        )
        Column {
            SecretBox(once.value, "Secret Key", secretKey = true)
            QuietActions {
                QuietButton("Save Emergency Kit", { saveKit(once.value) }, icon = Icons.Outlined.Download)
                QuietButton("Copy", { error = null; note = ctx.copied(once.value, "Secret Key") }, icon = Icons.Outlined.ContentCopy)
            }
            SheetNote(note)
        }
        CheckRow("I saved my Secret Key", once.saved, { update(once.confirmSaved(it)) })
    }
}

@Composable
private fun RecoveryCodesDialog(ctx: UiCtx, once: ShowOnce<List<String>>, update: (ShowOnce<List<String>>) -> Unit, close: () -> Unit) {
    val text = TwoFactor.recoveryText(ctx.state.server, once.value)
    val scope = rememberCoroutineScope()
    var note by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) { ctx.activity.contentResolver.openOutputStream(uri, "wt")!!.use { it.write(text.toByteArray()) } }
            }.isSuccess.let { ok ->
                note = "Recovery codes saved.".takeIf { ok }
                error = "Couldn't save the recovery codes. Try another place.".takeIf { !ok }
            }
        }
    }
    DecisionSheet(
        onDismiss = { if (once.mayClose()) close() },
        title = "Save your recovery codes",
        tile = { Tile(icon = Icons.Outlined.Key) },
        error = error,
        dismissable = false,
        actions = { PrimaryButton("Done", { if (once.mayClose()) close() }, enabled = once.saved) },
    ) {
        PromptText(
            "If you lose your phone or can't get email, a recovery code lets you sign in. Each code works once. " +
                "This is the only time PassAuth shows them.",
        )
        Column {
            Surface(
                shape = RoundedCornerShape(Radius.control),
                color = PassAuthTheme.colors.sheetCard,
                border = BorderStroke(1.dp, PassAuthTheme.colors.sheetLine),
                modifier = Modifier.fillMaxWidth(),
            ) {
                SelectionContainer {
                    Column(Modifier.padding(Space.l).semantics(mergeDescendants = true) { contentDescription = "Recovery codes: " + once.value.joinToString(", ") }) {
                        once.value.forEach { Text(it, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyLarge) }
                    }
                }
            }
            QuietActions {
                QuietButton("Copy all", { error = null; note = ctx.copied(once.value.joinToString("\n"), "Recovery codes") }, icon = Icons.Outlined.ContentCopy)
                QuietButton("Share", {
                    val send = Intent(Intent.ACTION_SEND).setType("text/plain")
                        .putExtra(Intent.EXTRA_SUBJECT, "PassAuth recovery codes")
                        .putExtra(Intent.EXTRA_TEXT, text)
                    runCatching { ctx.graph.lock.openSystemScreen { ctx.activity.startActivity(Intent.createChooser(send, "Share recovery codes")) } }
                        .onFailure { error = "No app can share these codes. Copy them instead." }
                }, icon = Icons.Outlined.Share)
                QuietButton("Save", {
                    ctx.graph.lock.expectSystemScreen()
                    save.launch("PassAuth recovery codes.txt")
                }, icon = Icons.Outlined.Download)
            }
            SheetNote(note)
        }
        CheckRow("I saved my recovery codes", once.saved, { update(once.confirmSaved(it)) })
    }
}

@Composable
private fun SecretBox(value: String, label: String, secretKey: Boolean = false) {
    val sheet = LocalOnSheet.current
    Surface(
        shape = RoundedCornerShape(Radius.control),
        color = if (sheet) PassAuthTheme.colors.sheetCard else MaterialTheme.colorScheme.surfaceVariant,
        border = BorderStroke(1.dp, if (sheet) PassAuthTheme.colors.sheetLine else PassAuthTheme.colors.edge),
        modifier = Modifier.fillMaxWidth(),
    ) {
        SelectionContainer {
            Text(
                if (secretKey) secretKeyLines(value, largeText()) else value,
                fontFamily = FontFamily.Monospace,
                textAlign = TextAlign.Center,
                style = MaterialTheme.typography.bodyLarge,
                autoSize = if (secretKey) SecretKeySize else null,
                maxLines = if (!secretKey) Int.MAX_VALUE else if (largeText()) 2 else 1,
                modifier = Modifier.fillMaxWidth().padding(14.dp).semantics { contentDescription = "$label: ${value.toCharArray().joinToString(" ")}" },
            )
        }
    }
}

// ------------------------------------------------------- two-step login

/** Settings → Account security → Two-step login. */
@Composable
fun TwoStepScreen(ctx: UiCtx) {
    val vm = securityViewModel(ctx)
    SecurityScreenEffects(ctx, vm)
    LaunchedEffect(vm) { vm.load() }
    val status = vm.status

    SecurityPage(ctx, "Two-step login", vm) {
        Text(
            "Two-step login asks for a code after your master password when you sign in on a new device, so a stolen password isn't enough.",
            style = MaterialTheme.typography.bodyMedium,
        )
        if (status == null) {
            if (vm.loadError != null) {
                ErrorText(vm.loadError)
                OutlinedButton(onClick = vm::load, enabled = !vm.loading) { Text(if (vm.loading) "Loading…" else "Try again") }
            } else {
                Box(Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(Modifier.semantics { contentDescription = "Loading two-step login" })
                }
            }
            return@SecurityPage
        }
        TotpCard(ctx, vm, status.totpOn)
        EmailCard(vm, status.emailOn, status.emailAvailable, status.email, secretKeyAsk(ctx, vm))
        SecurityKeysCard(ctx, vm, status.securityKeys)
        Card("Recovery codes") {
            if (status.anyOn) {
                val n = status.recoveryCodesLeft
                Text(
                    "Use a recovery code to sign in if you lose access to your other methods. You have $n unused ${if (n == 1) "code" else "codes"} left.",
                    style = MaterialTheme.typography.bodyMedium,
                )
                if (n <= 3) Alert("You're running low on recovery codes. Generate new ones and store them somewhere safe.")
                OutlinedButton(onClick = { vm.openDialog(SecurityDialog.Regenerate) }, enabled = !vm.working) { Text("Generate new recovery codes") }
            } else {
                Text("You'll get recovery codes when you turn on your first two-step method.", style = MaterialTheme.typography.bodyMedium)
            }
        }
    }

    val lastOne = { p: String -> status?.isLast(p) == true }
    when (vm.dialog) {
        SecurityDialog.DisableTotp, SecurityDialog.DisableEmail -> {
            val totp = vm.dialog == SecurityDialog.DisableTotp
            ConfirmPasswordDialog(
                ctx, vm,
                title = if (totp) "Turn off authenticator app" else "Turn off email codes",
                action = "Turn off",
                danger = true,
                text = if (lastOne(if (totp) TwoFactor.TOTP else TwoFactor.EMAIL)) {
                    "This is your only two-step method. Turning it off also deletes your recovery codes, and signing in will need only your master password."
                } else {
                    "You can turn it on again at any time."
                },
            )
        }
        SecurityDialog.RemoveKey -> {
            val name = vm.removingKey?.name?.ifEmpty { null } ?: "this security key"
            ConfirmPasswordDialog(
                ctx, vm,
                title = "Remove security key",
                action = "Remove",
                danger = true,
                text = if (status?.isLastKey() == true) {
                    "“$name” is your only two-step method. Removing it turns two-step login off and deletes your recovery codes."
                } else {
                    "You won't be able to use “$name” to sign in any more. You can add it again in the web vault."
                },
            )
        }
        SecurityDialog.Regenerate -> ConfirmPasswordDialog(
            ctx, vm,
            title = "Generate new recovery codes",
            action = "Generate new codes",
            danger = true,
            text = "Your current recovery codes stop working as soon as the new ones are created.",
        )
        else -> {}
    }
}

@Composable
private fun TotpCard(ctx: UiCtx, vm: SecurityViewModel, on: Boolean) {
    Card("Authenticator app", on = on) {
        Text("Get a new 6-digit code every 30 seconds from an authenticator app.", style = MaterialTheme.typography.bodyMedium)
        val setup = vm.totp
        when {
            on -> DangerButton("Turn off authenticator app", enabled = !vm.working) { vm.openDialog(SecurityDialog.DisableTotp) }
            setup != null -> {
                Text("1. Scan the QR code with your authenticator app.", style = MaterialTheme.typography.bodyMedium)
                QrCode(setup.uri, Modifier.align(Alignment.CenterHorizontally))
                Muted("Can't scan it? Enter this setup key in the app instead:")
                SecretBox(setup.grouped, "Setup key")
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { ctx.copy(setup.secret, "Setup key") }) {
                        Icon(Icons.Outlined.ContentCopy, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(8.dp))
                        Text("Copy setup key")
                    }
                    OutlinedButton(onClick = { openAuthenticator(ctx, setup.uri) }) {
                        Icon(Icons.AutoMirrored.Outlined.OpenInNew, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(8.dp))
                        Text("Open in authenticator app")
                    }
                }
                Text("2. Enter the code the app shows.", style = MaterialTheme.typography.bodyMedium)
                CodeField(vm.totpCode, { vm.totpCode = it; vm.totpError = null }, onDone = vm::enableTotp)
                ConfirmFields(
                    vm.totpPassword, { vm.totpPassword = it; vm.totpError = null },
                    vm.totpSecretKey, { vm.totpSecretKey = it },
                    secretKeyAsk(ctx, vm), onDone = vm::enableTotp,
                )
                ErrorText(vm.totpError)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = vm::enableTotp, enabled = !vm.totpBusy) { Text(if (vm.totpBusy) "Checking code…" else "Turn on authenticator app") }
                    TextButton(onClick = vm::cancelTotp, enabled = !vm.totpBusy) { Text("Cancel") }
                }
            }
            else -> {
                ErrorText(vm.totpError)
                Button(onClick = vm::startTotp, enabled = !vm.totpBusy && !vm.working) { Text(if (vm.totpBusy) "Starting setup…" else "Set up authenticator app") }
            }
        }
    }
}

private fun openAuthenticator(ctx: UiCtx, uri: String) {
    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(uri)).addCategory(Intent.CATEGORY_BROWSABLE)
    try {
        ctx.graph.lock.expectSystemScreen()
        ctx.activity.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        ctx.notify("No authenticator app on this phone opens setup links. Scan the QR code or enter the setup key instead.")
    }
}

@Composable
private fun EmailCard(vm: SecurityViewModel, on: Boolean, available: Boolean, email: String, askKey: SecretKeyAsk) {
    Card("Email codes", on = on) {
        Text("Get a code by email at $email when you sign in.", style = MaterialTheme.typography.bodyMedium)
        when {
            on -> DangerButton("Turn off email codes", enabled = !vm.working) { vm.openDialog(SecurityDialog.DisableEmail) }
            !available -> {
                Muted("This server isn't set up to send email, so email codes aren't available. Ask your PassAuth administrator to configure email.")
                OutlinedButton(onClick = {}, enabled = false) { Text("Send setup code") }
            }
            vm.emailSent -> {
                Text("We sent a code to $email. Enter it below.", style = MaterialTheme.typography.bodyMedium)
                CodeField(vm.emailCode, { vm.emailCode = it; vm.emailError = null }, onDone = vm::enableEmail)
                ConfirmFields(
                    vm.emailPassword, { vm.emailPassword = it; vm.emailError = null },
                    vm.emailSecretKey, { vm.emailSecretKey = it },
                    askKey, onDone = vm::enableEmail,
                )
                ErrorText(vm.emailError)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = vm::enableEmail, enabled = !vm.emailBusy) { Text(if (vm.emailBusy) "Checking code…" else "Turn on email codes") }
                    TextButton(onClick = vm::sendEmailCode, enabled = !vm.emailBusy) { Text("Send a new code") }
                    TextButton(onClick = vm::cancelEmail, enabled = !vm.emailBusy) { Text("Cancel") }
                }
            }
            else -> {
                ErrorText(vm.emailError)
                Button(onClick = vm::sendEmailCode, enabled = !vm.emailBusy && !vm.working) { Text(if (vm.emailBusy) "Sending…" else "Send setup code") }
            }
        }
    }
}

/** Whether the server has the page this app signs in with a security key on; null while unknown. */
@Composable
private fun rememberKeyPage(ctx: UiCtx): Boolean? =
    produceState<Boolean?>(null, ctx.state.activeId) { value = runCatching { ctx.repo.securityKeyPageAvailable() }.getOrNull() }.value

/** Security keys / passkeys for two-step login: added in the web vault, listed and removed here. */
@Composable
private fun SecurityKeysCard(ctx: UiCtx, vm: SecurityViewModel, keys: List<SecurityKeyInfo>) {
    Card("Security keys", keys.isNotEmpty()) {
        if (keys.isEmpty()) {
            Text(
                "Use a hardware security key or a passkey to confirm your sign-in. Add one in the web vault under Settings → Two-step login.",
                style = MaterialTheme.typography.bodyMedium,
            )
        } else {
            val fmt = remember { java.text.DateFormat.getDateInstance(java.text.DateFormat.MEDIUM) }
            fun day(s: Long) = fmt.format(java.util.Date(s * 1000))
            keys.forEach { k ->
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Icon(Icons.Outlined.Key, null, tint = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.size(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(k.name.ifEmpty { "Security key" }, style = MaterialTheme.typography.bodyLarge)
                        Text(
                            "Added ${day(k.createdAt)} · " + (k.lastUsedAt?.let { "last used ${day(it)}" } ?: "never used"),
                            style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted,
                        )
                    }
                    IconButton(onClick = { vm.openRemoveKey(k) }, enabled = !vm.working) {
                        Icon(Icons.Outlined.Delete, "Remove security key ${k.name}", tint = MaterialTheme.colorScheme.error)
                    }
                }
            }
            Text(
                ServerFeatureText.securityKeys(rememberKeyPage(ctx)),
                style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted,
            )
        }
    }
}

@Composable
private fun DangerButton(text: String, enabled: Boolean = true, onClick: () -> Unit) {
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        colors = ButtonDefaults.outlinedButtonColors(containerColor = PassAuthTheme.colors.card, contentColor = MaterialTheme.colorScheme.error),
        border = BorderStroke(1.dp, if (enabled) MaterialTheme.colorScheme.error else PassAuthTheme.colors.line),
    ) { Text(text) }
}

/** Whether confirming with the master password also asks for the Secret Key: this phone doesn't keep it, or the one it keeps didn't fit. */
private fun secretKeyAsk(ctx: UiCtx, vm: SecurityViewModel): SecretKeyAsk =
    if (ctx.state.secretKeyRequired && !ctx.state.secretKeyStored) SecretKeyAsk.Needed else vm.askedKey

/**
 * The master password (and the Secret Key when [ask] says so) that confirms turning a two-step
 * method on: the server takes it only with a fresh confirmation, so a stolen session alone can't
 * add a second step of its own.
 */
@Composable
private fun ConfirmFields(
    password: String,
    onPassword: (String) -> Unit,
    secretKey: String,
    onSecretKey: (String) -> Unit,
    ask: SecretKeyAsk,
    onDone: () -> Unit,
) {
    PasswordField(
        password, onPassword, "Master password",
        imeAction = if (ask != SecretKeyAsk.No) ImeAction.Next else ImeAction.Done, onImeAction = if (ask != SecretKeyAsk.No) null else onDone,
    )
    SecretKeyField(ask, secretKey, onSecretKey, onDone)
    Muted("Confirms that it's you turning on two-step login.")
}

/** A verification code: number keyboard, offered to the keyboard's one-time-code suggestions. */
@Composable
private fun CodeField(value: String, onChange: (String) -> Unit, onDone: () -> Unit) {
    val typing = LocalOnTyping.current
    OutlinedTextField(
        value = value,
        onValueChange = { v -> typing(); onChange(v.filter { it.isDigit() || it == ' ' }.take(12)) },
        label = { Text("Verification code") },
        singleLine = true,
        textStyle = MaterialTheme.typography.titleLarge.copy(fontFamily = FontFamily.Monospace),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword, autoCorrectEnabled = false, imeAction = ImeAction.Done),
        keyboardActions = KeyboardActions(onDone = { onDone() }),
        modifier = Modifier.fillMaxWidth().semantics { contentType = ContentType.SmsOtpCode },
    )
}

/** The setup QR code, drawn module by module (always dark on white, also in dark mode, so every scanner reads it). */
@Composable
private fun QrCode(text: String, modifier: Modifier = Modifier) {
    val matrix = remember(text) { QrEncoder.encode(text) }
    Canvas(
        modifier.size(220.dp).background(Color.White, RoundedCornerShape(8.dp))
            .semantics { contentDescription = "QR code to add PassAuth to your authenticator app" },
    ) {
        val cell = size.minDimension / matrix.size
        for (y in 0 until matrix.size) {
            for (x in 0 until matrix.size) {
                if (matrix[x, y]) drawRect(Color.Black, Offset(x * cell, y * cell), Size(cell + 0.5f, cell + 0.5f))
            }
        }
    }
}

// ---------------------------------------------------- signed-in devices

/**
 * Settings → Account security → Signed-in devices (the web vault's Sessions tab): every session
 * of the account with the app it signed in with, "Sign out" for each other one, and "Sign out
 * other sessions"; both confirmed in a decision sheet.
 */
@Composable
fun SessionsScreen(ctx: UiCtx) {
    val vm = securityViewModel(ctx)
    SecurityScreenEffects(ctx, vm)
    LaunchedEffect(vm) { vm.loadSessions() }
    val list = vm.sessions

    SecurityPage(ctx, "Signed-in devices", vm) {
        Text(SessionText.intro(list?.canForget == true), style = MaterialTheme.typography.bodyMedium)
        if (list == null) {
            if (vm.sessionsError != null) {
                ErrorText(vm.sessionsError)
                OutlinedButton(onClick = vm::loadSessions, enabled = !vm.sessionsLoading) { Text(if (vm.sessionsLoading) "Loading…" else "Try again") }
            } else {
                Box(Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(Modifier.semantics { contentDescription = "Loading signed-in devices" })
                }
            }
            return@SecurityPage
        }
        Card("Signed in") {
            list.sessions.forEachIndexed { n, session ->
                if (n > 0) HorizontalDivider(color = PassAuthTheme.colors.line)
                SessionRow(
                    session,
                    enabled = !vm.signOutBusy && !vm.forgetBusy,
                    forgettable = session.deviceId.isNotEmpty(),
                    canForget = list.canForget,
                    onSignOut = { vm.askSignOut(SignOutTarget.One(session)) },
                    onForget = { vm.askForget(session) },
                )
            }
            if (list.others.isEmpty()) Muted("You're not signed in anywhere else.")
        }
        if (list.others.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(Space.s)) {
                DangerButton("Sign out other sessions", enabled = list.canRevokeOthers && !vm.signOutBusy) { vm.askSignOut(SignOutTarget.Others(list.others.size)) }
                Muted("Signs out every other device and app at once. This device stays signed in.")
            }
        }
        if (!list.canRevokeOthers || !list.canForget) FeatureNote(ServerFeatureText.UNKNOWN, retry = vm::loadSessions)
    }

    vm.signingOut?.let { target -> SignOutSheet(ctx, vm, target) }
    vm.forgetting?.let { session -> ForgetSheet(ctx, vm, session, list) }
}

/** A session: its device, the app it signed in with, when; "This device" or "Sign out", and "Forget…". */
@Composable
private fun SessionRow(session: SessionInfo, enabled: Boolean, forgettable: Boolean, canForget: Boolean, onSignOut: () -> Unit, onForget: () -> Unit) {
    val name = session.deviceName.ifEmpty { "Unknown device" }
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Icon(sessionIcon(session), null, tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.size(12.dp))
        Column(Modifier.weight(1f).semantics(mergeDescendants = true) {}) {
            Text(name, style = MaterialTheme.typography.bodyLarge)
            Text(SessionText.app(session), style = MaterialTheme.typography.bodyMedium)
            Text(SessionText.detail(session), style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted)
        }
        Column(horizontalAlignment = Alignment.End) {
            if (session.current) {
                Surface(shape = RoundedCornerShape(50), color = PassAuthTheme.colors.okSoft, contentColor = PassAuthTheme.colors.ok) {
                    Text("This device", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(horizontal = 10.dp, vertical = 3.dp))
                }
            } else {
                TextButton(
                    onClick = onSignOut,
                    enabled = enabled,
                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = "Sign out $name" },
                ) { Text("Sign out") }
            }
            if (forgettable) {
                TextButton(
                    onClick = onForget,
                    enabled = enabled && canForget,
                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = "Forget $name" },
                ) { Text("Forget…") }
            }
        }
    }
}

/** "Forget this device?": every session of the device ends; this device's own sign-out follows. */
@Composable
private fun ForgetSheet(ctx: UiCtx, vm: SecurityViewModel, session: SessionInfo, list: io.passauth.app.data.SessionList?) {
    val here = session.current || list?.isThisDevice(session.deviceId) == true
    val count = list?.sessionsOn(session.deviceId) ?: 1
    DecisionSheet(
        onDismiss = vm::cancelForget,
        title = "Forget this device?",
        subtitle = session.deviceName.ifEmpty { "Unknown device" },
        tile = { Tile(icon = Icons.AutoMirrored.Outlined.Logout, danger = true) },
        error = vm.forgetError,
        dismissable = !vm.forgetBusy,
        actions = {
            PrimaryButton(
                if (vm.forgetBusy) "Forgetting…" else SessionText.forgetAction(here),
                { vm.confirmForget(ctx.notify) },
                busy = vm.forgetBusy,
                danger = true,
            )
            QuietActions { QuietButton("Cancel", vm::cancelForget, enabled = !vm.forgetBusy) }
        },
    ) {
        PromptText(SessionText.forgetBody(count, here))
        // Forgetting this phone signs it out, like Sign out.
        if (here) io.passauth.app.data.OfflineChanges.lostWarning(ctx.state.pendingChanges)?.let { io.passauth.app.ui.components.WarningNote(it) }
    }
}

/** The row's icon: the app's device type, else the session's device kind. */
private fun sessionIcon(s: SessionInfo): ImageVector = when (s.client.orEmpty().substringBefore('/').lowercase()) {
    "web" -> Icons.Outlined.Language
    "desktop" -> Icons.Outlined.DesktopWindows
    "extension", "chrome", "chrome-extension" -> Icons.Outlined.Extension
    "android" -> Icons.Outlined.PhoneAndroid
    "ios", "iphone", "ipad", "ios-autofill" -> Icons.Outlined.PhoneIphone
    "macos-autofill", "mac-autofill" -> Icons.Outlined.Laptop
    "cli" -> Icons.Outlined.Terminal
    else -> when (s.deviceKind) {
        "web" -> Icons.Outlined.Language
        "extension" -> Icons.Outlined.Extension
        "desktop" -> Icons.Outlined.DesktopWindows
        "mobile" -> Icons.Outlined.PhoneAndroid
        "cli" -> Icons.Outlined.Terminal
        else -> Icons.Outlined.Devices
    }
}

/** The decision sheet for signing out one device or every other session. */
@Composable
private fun SignOutSheet(ctx: UiCtx, vm: SecurityViewModel, target: SignOutTarget) {
    val (title, subtitle, text, action) = when (target) {
        is SignOutTarget.One -> listOf(
            "Sign out this device?",
            "${target.session.deviceName.ifEmpty { "Unknown device" }} · ${SessionText.app(target.session)}",
            "PassAuth on that device is signed out at once. It needs your master password to sign in again.",
            "Sign out device",
        )
        is SignOutTarget.Others -> listOf(
            "Sign out other sessions?",
            "${target.count} other ${if (target.count == 1) "session" else "sessions"} · ${ctx.state.email}",
            "Every other device and app signed in to your account is signed out at once, including any you don't recognize. " +
                "Each one needs your master password to sign in again. This device stays signed in.",
            "Sign out other sessions",
        )
    }
    DecisionSheet(
        onDismiss = vm::cancelSignOut,
        title = title,
        subtitle = subtitle,
        tile = { Tile(icon = Icons.AutoMirrored.Outlined.Logout, danger = true) },
        error = vm.signOutError,
        dismissable = !vm.signOutBusy,
        actions = {
            PrimaryButton(if (vm.signOutBusy) "Signing out…" else action, vm::confirmSignOut, busy = vm.signOutBusy, danger = true)
            QuietActions { QuietButton("Cancel", vm::cancelSignOut, enabled = !vm.signOutBusy) }
        },
    ) {
        PromptText(text)
    }
}

// --------------------------------------------- password-confirmed actions

/** Confirms a sensitive action with the master password (server re-authentication), like the web vault's ConfirmPassword. */
@Composable
private fun ConfirmPasswordDialog(ctx: UiCtx, vm: SecurityViewModel, title: String, action: String, danger: Boolean, text: String) {
    var password by remember { mutableStateOf("") }
    var secretKey by remember { mutableStateOf("") }
    val submit = { vm.confirmDialog(password, secretKey.ifBlank { null }, ctx.state.secretKeyRequired) }
    DecisionSheet(
        onDismiss = vm::closeDialog,
        title = title,
        subtitle = ctx.state.email,
        tile = { Tile(icon = if (danger) Icons.Outlined.Warning else Icons.Outlined.Lock, danger = danger) },
        error = vm.dialogError,
        dismissable = !vm.dialogBusy,
        actions = {
            PrimaryButton(if (vm.dialogBusy) "Checking…" else action, submit, enabled = password.isNotEmpty(), busy = vm.dialogBusy, danger = danger)
            QuietActions { QuietButton("Cancel", vm::closeDialog, enabled = !vm.dialogBusy) }
        },
    ) {
        PromptText(text)
        // Verification sits right above the actions.
        Column(verticalArrangement = Arrangement.spacedBy(Space.m)) {
            PasswordField(password, { password = it; vm.dialogError = null }, "Master password", onImeAction = submit)
            SecretKeyField(secretKeyAsk(ctx, vm), secretKey, { secretKey = it }, submit)
        }
    }
}

// --------------------------------------------------- two-step login required

/**
 * The server requires two-step login (an account policy) and this account has no method yet, so
 * the server refuses everything else ([TwoStepGate]). This screen offers only the methods this app
 * can set up (the cards of Settings → Two-step login), security keys through the web vault, and
 * signing out; once a method is on, its recovery codes are shown and "Continue" opens the vault
 * (or the unlock screen when the account was locked).
 */
@Composable
fun TwoStepRequiredScreen(ctx: UiCtx) {
    val vm = securityViewModel(ctx)
    SecurityScreenEffects(ctx, vm)
    // Also when coming back from the web vault, where a security key may have been added.
    androidx.lifecycle.compose.LifecycleResumeEffect(vm) {
        vm.load()
        onPauseOrDispose { }
    }
    val status = vm.status
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var signingOut by remember { mutableStateOf(false) }

    fun proceed() {
        if (busy) return
        busy = true
        error = null
        ctx.scope.launch {
            try {
                ctx.repo.continueAfterTwoStep()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                error = io.passauth.app.ui.errorMessage(e)
            } finally {
                busy = false
            }
        }
    }

    io.passauth.app.ui.auth.AuthFrame(TwoStepGate.TITLE, TwoStepGate.intro(ctx.state.email), panel = false) {
        when {
            status == null -> {
                if (vm.loadError != null) {
                    ErrorText(vm.loadError)
                    OutlinedButton(onClick = vm::load, enabled = !vm.loading) { Text(if (vm.loading) "Loading…" else "Try again") }
                } else {
                    CircularProgressIndicator(Modifier.semantics { contentDescription = "Loading two-step login" })
                }
            }
            status.anyOn -> {
                Card(TwoStepGate.DONE_TITLE, on = true) {
                    Text(TwoStepGate.DONE_TEXT, style = MaterialTheme.typography.bodyMedium)
                }
                ErrorText(error)
                PrimaryButton(if (busy) "Opening vault…" else "Continue", ::proceed, busy = busy)
            }
            else -> {
                TotpCard(ctx, vm, on = false)
                EmailCard(vm, on = false, available = status.emailAvailable, email = status.email, askKey = secretKeyAsk(ctx, vm))
                Card("Security keys") {
                    Text(
                        "You can also use a hardware security key or a passkey. ${ServerFeatureText.securityKeys(rememberKeyPage(ctx))}",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    OutlinedButton(onClick = { ctx.openUrl(ctx.state.server.trimEnd('/') + "/settings/two-step") }) {
                        Icon(Icons.AutoMirrored.Outlined.OpenInNew, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(8.dp))
                        Text("Open web vault")
                    }
                }
                Muted(TwoStepGate.HINT)
            }
        }
        QuietActions { QuietButton("Sign out", { signingOut = true }, enabled = !busy && !vm.working) }
    }
    if (signingOut) io.passauth.app.ui.auth.LogoutSheet(ctx) { signingOut = false }
}
