package io.passauth.app.ui.vault

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.DriveFileMove
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.StarBorder
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import io.passauth.app.ui.components.DropdownMenu
import io.passauth.app.ui.components.BarButton
import io.passauth.app.ui.components.BottomBar
import io.passauth.app.ui.components.Button
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import io.passauth.app.ui.components.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.passauth.app.data.Entry
import io.passauth.app.data.FieldType
import io.passauth.app.data.PasswordHistory
import io.passauth.app.data.Role
import io.passauth.app.data.Trash
import io.passauth.app.data.VaultInfo
import io.passauth.app.data.WebsiteMatching
import io.passauth.app.ui.HEALTH
import io.passauth.app.ui.Route
import io.passauth.app.ui.UiCtx
import io.passauth.app.ui.components.Alert
import io.passauth.app.ui.components.AlertKind
import io.passauth.app.ui.components.CardSection
import io.passauth.app.ui.components.ChoiceRow
import io.passauth.app.ui.components.DecisionSheet
import io.passauth.app.ui.components.GroupCard
import io.passauth.app.ui.components.GroupLabel
import io.passauth.app.ui.components.PageColumn
import io.passauth.app.ui.components.PrimaryButton
import io.passauth.app.ui.components.PromptText
import io.passauth.app.ui.components.QuietActions
import io.passauth.app.ui.components.QuietButton
import io.passauth.app.ui.components.RowDivider
import io.passauth.app.ui.components.Tile
import io.passauth.app.ui.components.TileRowInset
import io.passauth.app.ui.components.largeText
import io.passauth.app.ui.components.KeyValue
import io.passauth.app.ui.components.PageBar
import io.passauth.app.ui.components.SiteIcon
import io.passauth.app.ui.components.TotpRing
import io.passauth.app.ui.components.ValueText
import io.passauth.app.ui.components.pageWidth
import io.passauth.app.ui.theme.PassAuthTheme
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.delay

data class TotpCodeView(val code: String, val remaining: Int, val period: Int)

fun formatDate(unixSeconds: Long): String =
    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(unixSeconds * 1000))

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ItemScreen(ctx: UiCtx, id: String, fromHealth: Boolean = false) {
    val vault by ctx.repo.vault.collectAsStateWithLifecycle()
    val v = vault
    val entry = v?.get(id)
    val back = { ctx.go(if (fromHealth) Route.Settings(HEALTH) else Route.Vault) }
    LaunchedEffect(v, entry) { if (v != null && entry == null) back() }
    if (v == null || entry == null) return
    val i = entry.item
    val l = i.login
    val canWrite = v.canWrite(entry)
    var confirmDelete by remember { mutableStateOf(false) }
    var menuOpen by remember { mutableStateOf(false) }
    var moving by remember { mutableStateOf(false) }
    // Vaults this item can move to: only ones where the user may add items (owner, admin, write).
    val targets = v.vaults.filter { it.id != entry.vaultId && it.role in setOf(Role.Owner, Role.Admin, Role.Write) }


    if (confirmDelete) {
        DecisionSheet(
            onDismiss = { confirmDelete = false },
            title = "Move to trash?",
            subtitle = i.name.ifEmpty { "Untitled" },
            tile = { SiteIcon(i.siteHost, i.name, ctx.state.server, ctx.state.showSiteIcons, ctx.graph.icons, 40.dp, login = i.kind == io.passauth.app.data.ItemKind.Login) },
            actions = {
                PrimaryButton("Move to trash", {
                    confirmDelete = false
                    ctx.launch {
                        ctx.repo.trashItem(entry)
                        ctx.notify(if (ctx.repo.vault.value?.change(entry.id) != null) "Moved to trash on this device. It's sent when PassAuth reaches your server." else "Moved to trash. You can restore it from Settings → Trash.")
                        back()
                    }
                }, danger = true)
                QuietActions { QuietButton("Cancel", { confirmDelete = false }) }
            },
        ) { PromptText("${Trash.rule(ctx.state.trashDays, listOfNotNull(v.vaults.firstOrNull { it.id == entry.vaultId }))} You can restore it in Settings → Trash.") }
    }

    if (moving) {
        MoveDialog(ctx, entry, v.vaultName(entry.vaultId), targets) { moving = false }
    }

    Scaffold(
        topBar = {
            PageBar("View ${i.kind.label.lowercase()}", onBack = back) {
                if (canWrite) {
                    BarButton(
                        if (i.favorite) Icons.Filled.Star else Icons.Outlined.StarBorder, if (i.favorite) "Remove from favorites" else "Add to favorites",
                        { ctx.launch { ctx.repo.setFavorite(entry, !i.favorite) } },
                    )
                }
                if (canWrite && targets.isNotEmpty()) {
                    Box {
                        BarButton(Icons.Outlined.MoreVert, "More options", { menuOpen = true })
                        DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                            DropdownMenuItem(
                                leadingIcon = { Icon(Icons.AutoMirrored.Outlined.DriveFileMove, null) },
                                text = { Text("Move to another vault") },
                                onClick = { menuOpen = false; moving = true },
                            )
                        }
                    }
                }
            }
        },
        bottomBar = {
            if (canWrite) {
                BottomBar {
                    Row(Modifier.navigationBarsPadding().pageWidth().padding(horizontal = 16.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                        Button(onClick = { ctx.go(Route.Edit(id, fromHealth)) }) { Text("Edit") }
                        Spacer(Modifier.weight(1f))
                        IconButton(onClick = { confirmDelete = true }) {
                            Icon(Icons.Outlined.Delete, "Move to trash", tint = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        },
        hasBar = canWrite,
    ) { padding ->
        PageColumn(padding) {
            if (entry.id in v.rolledBack) Alert(io.passauth.app.data.ItemRevs.ITEM_WARNING, AlertKind.Error)
            v.change(entry.id)?.let { ChangeCard(ctx, i.name.ifEmpty { "Untitled" }, it) }
            CardSection(null) {
                Row(Modifier.padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    SiteIcon(i.siteHost, i.name, ctx.state.server, ctx.state.showSiteIcons, ctx.graph.icons, 44.dp, login = i.kind == io.passauth.app.data.ItemKind.Login)
                    Text(i.name.ifEmpty { "Untitled" }, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f).semantics { heading() })
                    if (i.favorite) Icon(Icons.Filled.Star, "Favorite", tint = MaterialTheme.colorScheme.primary)
                }
                FlowRow(Modifier.padding(bottom = 8.dp).semantics(mergeDescendants = true) {}, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    Meta(Icons.Outlined.Folder, i.folder?.takeIf { it.isNotEmpty() } ?: "No folder")
                    Meta(
                        Icons.Outlined.Lock,
                        v.vaultName(entry.vaultId) + (v.vaults.firstOrNull { it.id == entry.vaultId }?.trust?.let(io.passauth.app.data.SignedSharing::label)?.let { " · $it" } ?: "") + (if (canWrite) "" else " · View only"),
                    )
                }
            }

            ItemDetailCards(ctx, i) {
                PasswordNotes(ctx, v, entry, onChange = if (canWrite) ({ ctx.go(Route.Edit(id, fromHealth)) }) else null)
            }

            AttachmentsCard(ctx, entry.id, i, canWrite)

            CardSection("Item history") {
                val muted = PassAuthTheme.colors.muted
                Column(Modifier.padding(vertical = 8.dp).semantics(mergeDescendants = true) {}, verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    if (i.updatedAt > 0) Text("Last edited ${formatDate(i.updatedAt)}", style = MaterialTheme.typography.bodySmall, color = muted)
                    if (i.createdAt > 0) Text("Created ${formatDate(i.createdAt)}", style = MaterialTheme.typography.bodySmall, color = muted)
                    i.passwordHistory.firstOrNull()?.takeIf { it.changedAt > 0 }?.let {
                        Text("Password changed ${formatDate(it.changedAt)}", style = MaterialTheme.typography.bodySmall, color = muted)
                    }
                }
                val previous = PasswordHistory.entries(i.passwordHistory)
                if (previous.isNotEmpty()) {
                    HorizontalDivider(color = PassAuthTheme.colors.line)
                    Row(
                        Modifier.fillMaxWidth().heightIn(min = 48.dp)
                            .clickable(role = androidx.compose.ui.semantics.Role.Button, onClickLabel = "Open password history") { ctx.go(Route.History(id, fromHealth)) }
                            .padding(vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Outlined.History, null, tint = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.size(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text("Password history", style = MaterialTheme.typography.bodyLarge)
                            Text(PasswordHistory.summary(previous.size), style = MaterialTheme.typography.bodySmall, color = muted)
                        }
                        Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, null, tint = muted)
                    }
                }
            }
        }
    }
}

/**
 * The detail cards of an item (login, card, personal details, SSH key, websites, custom fields,
 * notes), each value with copy and, for secrets, show buttons. Shared by the item page and the
 * read-only view of a grantor's vault ([passwordNotes]: what the item page adds under a password).
 */
@Composable
fun ItemDetailCards(ctx: UiCtx, i: io.passauth.app.data.Item, passwordNotes: @Composable () -> Unit = {}) {
    val l = i.login
    var code by remember { mutableStateOf<TotpCodeView?>(null) }
    // Known after the first try, so the row doesn't flash while the first code is made.
    var badKey by remember { mutableStateOf(false) }
    LaunchedEffect(l?.totp) {
        val secret = l?.totp?.takeIf { it.isNotBlank() } ?: return@LaunchedEffect run { code = null; badKey = false }
        while (true) {
            code = runCatching { currentTotp(secret).let { TotpCodeView(it.code, it.remaining.toInt(), it.period.toInt()) } }.getOrNull()
            badKey = code == null
            delay(1000 - System.currentTimeMillis() % 1000)
        }
    }
    val c = code
    if (l != null && (l.username.isNotEmpty() || l.password.isNotEmpty() || l.passkeys.isNotEmpty() || c != null || badKey)) {
        CardSection("Login credentials") {
            if (l.username.isNotEmpty()) {
                KeyValue("Username", actions = { CopyButton(ctx, l.username, "Username") }) { ValueText(l.username) }
            }
            if (l.password.isNotEmpty()) {
                Secret(ctx, "Password", l.password)
                passwordNotes()
            }
            l.passkeys.forEach { p ->
                KeyValue("Passkey") {
                    ValueText(p.userName.ifEmpty { p.rpId })
                    Text("${p.rpId} · Created ${formatDate(p.createdAt)}", style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted)
                }
            }
            if (c != null) {
                KeyValue("Verification code", actions = {
                    TotpRing(c.remaining, c.period)
                    CopyButton(ctx, c.code, "Verification code")
                }) {
                    Text(
                        if (c.code.length == 6) "${c.code.take(3)} ${c.code.drop(3)}" else c.code,
                        style = MaterialTheme.typography.headlineSmall, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            } else if (badKey) {
                KeyValue("Verification code") {
                    Text("This setup key can't be read, so there are no codes. Copy it from the website again.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
                }
            }
        }
    }

    i.card?.let { card ->
        CardSection("Card details") {
            if (card.cardholderName.isNotEmpty()) KeyValue("Cardholder name", actions = { CopyButton(ctx, card.cardholderName, "Cardholder name") }) { ValueText(card.cardholderName) }
            if (card.brand.isNotEmpty()) KeyValue("Brand") { ValueText(card.brand) }
            if (card.number.isNotEmpty()) Secret(ctx, "Number", card.number)
            if (card.expMonth.isNotEmpty() || card.expYear.isNotEmpty()) KeyValue("Expires") { ValueText("${card.expMonth}/${card.expYear}") }
            if (card.code.isNotEmpty()) Secret(ctx, "Security code", card.code)
        }
    }

    i.identity?.let { idn ->
        val rows = listOf(
            "Name" to listOf(idn.title, idn.firstName, idn.middleName, idn.lastName).filter { it.isNotEmpty() }.joinToString(" "),
            "Username" to idn.username,
            "Email" to idn.email,
            "Phone" to idn.phone,
            "Company" to idn.company,
            "Address" to listOf(idn.address1, idn.address2, idn.city, idn.state, idn.postalCode, idn.country).filter { it.isNotEmpty() }.joinToString(", "),
            "Passport number" to idn.passportNumber,
            "Licence number" to idn.licenseNumber,
        ).filter { it.second.isNotEmpty() }
        if (rows.isNotEmpty() || idn.ssn.isNotEmpty()) {
            CardSection("Personal details") {
                rows.forEach { (k, value) -> KeyValue(k, actions = { CopyButton(ctx, value, k) }) { ValueText(value) } }
                if (idn.ssn.isNotEmpty()) Secret(ctx, "National ID number", idn.ssn)
            }
        }
    }

    i.sshKey?.let { k ->
        CardSection("SSH key") {
            if (k.publicKey.isNotEmpty()) KeyValue("Public key", actions = { CopyButton(ctx, k.publicKey, "Public key") }) { ValueText(k.publicKey, mono = true, maxLines = 2) }
            if (k.fingerprint.isNotEmpty()) KeyValue("Fingerprint", actions = { CopyButton(ctx, k.fingerprint, "Fingerprint") }) { ValueText(k.fingerprint, mono = true) }
            if (k.privateKey.isNotEmpty()) Secret(ctx, "Private key", k.privateKey, maxLines = 3)
        }
    }

    val urls = l?.urls.orEmpty().filter { it.url.isNotEmpty() }
    if (urls.isNotEmpty()) {
        CardSection("Autofill options") {
            urls.forEachIndexed { n, u ->
                KeyValue(if (urls.size > 1) "Website ${n + 1}" else "Website", actions = {
                    WebsiteMatching.openable(u)?.let { address ->
                        IconButton(onClick = { ctx.openUrl(address) }) { Icon(Icons.AutoMirrored.Outlined.OpenInNew, "Open website") }
                    }
                    CopyButton(ctx, u.url, "Website")
                }) { ValueText(u.url, maxLines = 1) }
            }
        }
    }

    if (i.fields.isNotEmpty()) {
        CardSection("Custom fields") {
            i.fields.forEach { f ->
                when (f.type) {
                    FieldType.Hidden -> Secret(ctx, f.name.ifEmpty { "Hidden field" }, f.value)
                    FieldType.Boolean -> KeyValue(f.name.ifEmpty { "Field" }) { ValueText(if (f.value == "true") "Yes" else "No") }
                    FieldType.Text -> KeyValue(f.name.ifEmpty { "Field" }, actions = {
                        if (f.value.isNotEmpty()) CopyButton(ctx, f.value, f.name.ifEmpty { "Field" })
                    }) { ValueText(f.value) }
                }
            }
        }
    }

    if (i.notes.isNotEmpty()) {
        CardSection("Notes") {
            Row(verticalAlignment = Alignment.Top) {
                SelectionContainer(Modifier.weight(1f)) { Text(i.notes, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(vertical = 12.dp)) }
                CopyButton(ctx, i.notes, "Notes")
            }
        }
    }

}

/** Choose the vault to move an item to (re-encrypted with that vault's key). */
@Composable
private fun MoveDialog(ctx: UiCtx, entry: Entry, from: String, targets: List<VaultInfo>, close: () -> Unit) {
    var selected by rememberSaveable { mutableStateOf(targets.firstOrNull()?.id.orEmpty()) }
    var busy by remember { mutableStateOf(false) }
    val target = targets.firstOrNull { it.id == selected }
    DecisionSheet(
        onDismiss = close,
        title = "Move to another vault",
        subtitle = "${entry.item.name.ifEmpty { "Untitled" }} · now in $from",
        tile = { Tile(icon = Icons.AutoMirrored.Outlined.DriveFileMove) },
        dismissable = !busy,
        actions = {
            PrimaryButton(if (busy) "Moving…" else "Move item", {
                val t = target ?: return@PrimaryButton
                busy = true
                ctx.launch {
                    try {
                        ctx.repo.moveItem(entry, t.id)
                        ctx.notify("Moved to ${t.name}.")
                    } finally {
                        busy = false
                        close()
                    }
                }
            }, enabled = target != null, busy = busy)
            QuietActions { QuietButton("Cancel", close, enabled = !busy) }
        },
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            GroupLabel("Move to")
            GroupCard(Modifier.selectableGroup()) {
                targets.forEachIndexed { n, t ->
                    if (n > 0) RowDivider(if (largeText()) 16.dp else TileRowInset)
                    ChoiceRow(t.name, roleLabel(t), selected = t.id == selected, onClick = { selected = t.id }, enabled = !busy, icon = Icons.Outlined.Lock)
                }
            }
            PromptText("Everyone who can open ${target?.name ?: "the new vault"} will see this item, and people who can only open $from lose access to it.")
        }
    }
}

private fun roleLabel(v: io.passauth.app.data.VaultInfo) = when (v.role) {
    Role.Owner -> if (v.personal) "Your vault" else "Shared with you · you own it"
    Role.Admin -> "Shared with you · you manage it"
    Role.Write -> "Shared with you · you can edit"
    Role.Read -> "Shared with you · view only"
}

@Composable
private fun Meta(icon: androidx.compose.ui.graphics.vector.ImageVector, text: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(icon, null, Modifier.size(15.dp), tint = PassAuthTheme.colors.muted)
        Spacer(Modifier.size(4.dp))
        Text(text, style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted)
    }
}

@Composable
fun CopyButton(ctx: UiCtx, text: String, label: String) {
    IconButton(onClick = { ctx.copy(text, label) }) { Icon(Icons.Outlined.ContentCopy, "Copy ${label.lowercase()}") }
}

@Composable
private fun Secret(ctx: UiCtx, label: String, value: String, maxLines: Int = 1) {
    // Not saved: a restored "shown" could reveal another item's secret.
    var show by remember(label, value) { mutableStateOf(false) }
    KeyValue(label, actions = {
        IconButton(onClick = { show = !show }) {
            Icon(if (show) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility, if (show) "Hide ${label.lowercase()}" else "Show ${label.lowercase()}")
        }
        CopyButton(ctx, value, label)
    }) {
        ValueText(if (show) value else "••••••••", mono = true, maxLines = if (show) Int.MAX_VALUE else maxLines, description = if (show) null else "hidden")
    }
}
