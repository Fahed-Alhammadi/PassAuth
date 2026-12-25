package io.passauth.app.ui.vault

import android.text.format.DateUtils
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.DeleteForever
import androidx.compose.material.icons.outlined.RestoreFromTrash
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.passauth.app.data.Entry
import io.passauth.app.data.ItemKind
import io.passauth.app.data.Trash
import io.passauth.app.data.VaultData
import io.passauth.app.ui.Route
import io.passauth.app.ui.UiCtx
import io.passauth.app.ui.components.DecisionSheet
import io.passauth.app.ui.components.PageBar
import io.passauth.app.ui.components.PrimaryButton
import io.passauth.app.ui.components.PromptText
import io.passauth.app.ui.components.QuietActions
import io.passauth.app.ui.components.QuietButton
import io.passauth.app.ui.components.SiteIcon
import io.passauth.app.ui.components.cardSegment
import io.passauth.app.ui.components.pageInsets
import io.passauth.app.ui.components.pageListPadding
import io.passauth.app.ui.theme.PassAuthTheme
import io.passauth.app.ui.theme.Space

const val TRASH = "trash"

/**
 * Settings → Trash: the items in the trash that open on this phone, most recently trashed first.
 * Tapping one offers Restore and Delete forever (confirmed again); both need a connection.
 */
@Composable
fun TrashScreen(ctx: UiCtx, list: LazyListState) {
    val vault by ctx.repo.vault.collectAsStateWithLifecycle()
    val v = vault
    var picked by remember { mutableStateOf<String?>(null) }
    var purging by remember { mutableStateOf<String?>(null) }
    val trash = v?.trash.orEmpty()

    Scaffold(topBar = { PageBar("Trash", onBack = { ctx.go(Route.Settings()) }) }) { padding ->
        LazyColumn(
            Modifier.pageInsets(padding).fillMaxSize(),
            state = list,
            contentPadding = pageListPadding(),
        ) {
            item(key = "intro") {
                Text(
                    if (trash.isEmpty()) "The trash is empty." else "Tap an item to restore it or delete it forever. ${Trash.rule(ctx.state.trashDays, v?.vaults.orEmpty())}",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(bottom = Space.m, start = Space.xs, end = Space.xs),
                )
            }
            itemsIndexed(trash, key = { _, e -> e.id }) { n, e ->
                TrashRow(ctx, v!!, e, first = n == 0, last = n == trash.lastIndex) { picked = e.id }
            }
        }
    }

    val chosen = picked?.let { v?.trashed(it) }
    if (picked != null && chosen == null) picked = null
    if (v != null && chosen != null) {
        val name = chosen.item.name.ifEmpty { "Untitled" }
        val canWrite = v.canWrite(chosen)
        DecisionSheet(
            onDismiss = { picked = null },
            title = name,
            subtitle = trashedLine(v, chosen),
            tile = { Icon(ctx, chosen) },
            actions = {
                if (canWrite) {
                    PrimaryButton("Restore", {
                        picked = null
                        ctx.launch {
                            ctx.repo.restoreItem(chosen)
                            ctx.notify("Restored \"$name\".")
                        }
                    }, icon = Icons.Outlined.RestoreFromTrash)
                    QuietActions {
                        QuietButton("Delete forever", { picked = null; purging = chosen.id }, icon = Icons.Outlined.DeleteForever, danger = true)
                        QuietButton("Cancel", { picked = null })
                    }
                } else {
                    QuietActions { QuietButton("Close", { picked = null }) }
                }
            },
        ) {
            PromptText(if (canWrite) "Restoring puts it back in ${v.vaultName(chosen.vaultId)}." else "You can only view items in this vault, so you can't restore or delete it.")
        }
    }

    val doomed = purging?.let { v?.trashed(it) }
    if (purging != null && doomed == null) purging = null
    if (v != null && doomed != null) {
        val name = doomed.item.name.ifEmpty { "Untitled" }
        DecisionSheet(
            onDismiss = { purging = null },
            title = "Delete forever?",
            subtitle = name,
            tile = { Icon(ctx, doomed) },
            actions = {
                PrimaryButton("Delete forever", {
                    purging = null
                    ctx.launch {
                        ctx.repo.purgeItem(doomed)
                        ctx.notify("Deleted \"$name\" forever.")
                    }
                }, danger = true)
                QuietActions { QuietButton("Cancel", { purging = null }) }
            },
        ) { PromptText("This can't be undone. The item and its files are deleted from your server.") }
    }
}

@Composable
private fun Icon(ctx: UiCtx, e: Entry) =
    SiteIcon(e.item.siteHost, e.item.name, ctx.state.server, ctx.state.showSiteIcons, ctx.graph.icons, 40.dp, login = e.item.kind == ItemKind.Login)

/** "Personal · Moved to trash 3 days ago". */
private fun trashedLine(v: VaultData, e: Entry): String {
    val at = e.deletedAt?.let { s ->
        val now = System.currentTimeMillis()
        if (now - s * 1000 < DateUtils.MINUTE_IN_MILLIS) {
            "Moved to trash just now"
        } else {
            "Moved to trash " + DateUtils.getRelativeTimeSpanString(s * 1000, now, DateUtils.MINUTE_IN_MILLIS).toString().replaceFirstChar { it.lowercase() }
        }
    }
    return listOfNotNull(v.vaultName(e.vaultId).takeIf { v.vaults.size > 1 }, at).joinToString(" · ")
}

@Composable
private fun TrashRow(ctx: UiCtx, v: VaultData, e: Entry, first: Boolean, last: Boolean, onClick: () -> Unit) {
    val s = ItemSummary.of(e)
    Row(
        Modifier.fillMaxWidth()
            .cardSegment(first, last, MaterialTheme.colorScheme.surfaceContainer, PassAuthTheme.colors.line, dividerInset = Space.l + 40.dp + Space.m)
            .clickable(role = Role.Button, onClickLabel = "Restore or delete", onClick = onClick)
            .heightIn(min = 64.dp)
            .padding(horizontal = Space.l, vertical = Space.s),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(ctx, e)
        Column(Modifier.weight(1f).padding(start = Space.m), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(s.name, style = MaterialTheme.typography.bodyLarge, maxLines = 2, overflow = TextOverflow.Ellipsis)
            if (s.subtitle.isNotEmpty()) {
                Text(s.subtitle, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Text(trashedLine(v, e), style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}
