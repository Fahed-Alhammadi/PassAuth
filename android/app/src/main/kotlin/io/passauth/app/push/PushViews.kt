package io.passauth.app.push

import android.Manifest
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.app.ActivityCompat
import androidx.lifecycle.compose.LifecycleResumeEffect
import io.passauth.app.ui.UiCtx
import io.passauth.app.ui.components.ToggleRow
import io.passauth.app.ui.permissions.Access
import io.passauth.app.ui.permissions.PermissionModel

/** Android's notifications permission as a row state, and how to ask for it. */
class NotificationPermission(val access: Access, val request: () -> Unit)

/**
 * The notifications permission, re-read when PassAuth comes back on screen; [onAnswer] gets
 * Android's answer to [NotificationPermission.request] (true: allowed).
 */
@Composable
fun rememberNotificationPermission(ctx: UiCtx, onAnswer: (Boolean) -> Unit = {}): NotificationPermission {
    val push = ctx.graph.push
    var resumes by remember { mutableIntStateOf(0) }
    LifecycleResumeEffect(Unit) {
        push.refreshPermission()
        resumes++
        onPauseOrDispose { }
    }
    val granted by push.granted.collectAsState()
    val asked = ctx.state.onboarding.notificationsAsked
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        ctx.launch { ctx.repo.updateOnboarding { it.copy(notificationsAsked = true) } }
        push.refreshPermission()
        resumes++
        onAnswer(ok)
    }
    val access = remember(resumes, asked, granted) {
        PermissionModel.runtime(
            granted = granted,
            asked = asked,
            rationale = ActivityCompat.shouldShowRequestPermissionRationale(ctx.activity, Manifest.permission.POST_NOTIFICATIONS),
        )
    }
    return NotificationPermission(access) { launcher.launch(Manifest.permission.POST_NOTIFICATIONS) }
}

/** Allowed: switch them on (if off) and register with the servers now. */
private fun UiCtx.turnedOn() = launch {
    repo.updateSettings { it.copy(signInNotifications = true) }
    graph.push.sync()
    notify("Sign-in request notifications are on.")
}

/** Android's notification settings for PassAuth (the app's settings page if that fails). */
fun openNotificationSettings(context: Context) {
    runCatching {
        context.startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName))
    }.recoverCatching {
        context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", context.packageName, null)))
    }
}

/**
 * Settings → Account security: "Sign-in request notifications", and the only place Android's question
 * is asked from: straight from this switch. It stays, turned off with the reason, where the server
 * doesn't send notifications or the phone can't get them; a build without Firebase has no row.
 */
@Composable
fun PushSettingsRow(ctx: UiCtx) {
    if (!FirebaseSettings.configured) return
    val push = ctx.graph.push
    val available by push.available.collectAsState()
    val context = LocalContext.current
    val permission = rememberNotificationPermission(ctx) { ok -> if (ok) ctx.turnedOn() }
    val on = available && PushRules.switchOn(ctx.state.settings.signInNotifications, permission.access)
    // Not known yet for this account: ask its server now, and again with "Try again".
    var ask by remember { mutableIntStateOf(0) }
    LaunchedEffect(ctx.state.activeId, ask) { if (ctx.state.pushOffered == null) runCatching { ctx.repo.features() } }
    val off = PushRules.offReason(available, ctx.state.pushOffered)
    ToggleRow(
        "Sign-in request notifications",
        on,
        { want ->
            when (PushRules.toggle(want, permission.access)) {
                PushRules.Toggle.Enable -> ctx.turnedOn()
                PushRules.Toggle.RequestPermission -> permission.request()
                PushRules.Toggle.OpenSettings -> openNotificationSettings(context)
                PushRules.Toggle.Disable -> ctx.launch {
                    ctx.repo.updateSettings { it.copy(signInNotifications = false) }
                    push.disable()
                    ctx.notify("Sign-in request notifications are off.")
                }
            }
        },
        help = when {
            off != null -> off
            on -> "PassAuth tells you when a new device asks to sign in to your account. Notifications never show your email or server."
            permission.access == Access.Blocked -> "Notifications are off for PassAuth in Android settings. Turn them on there to hear about sign-in requests from new devices."
            else -> "Get notified when a new device asks to sign in to your account, so you can approve it here. Notifications never show your email or server."
        },
        // On stays switchable: the phone's other accounts may be on servers that send them.
        enabled = on || off == null,
    )
    if (available && !on && ctx.state.pushOffered == null) {
        TextButton(onClick = { ask++ }, modifier = Modifier.heightIn(min = 48.dp)) { Text("Try again") }
    }
}
