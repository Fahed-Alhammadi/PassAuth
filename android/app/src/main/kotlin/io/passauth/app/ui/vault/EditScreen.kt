package io.passauth.app.ui.vault

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import io.passauth.app.data.Card
import io.passauth.app.data.ConflictException
import io.passauth.app.data.UserException
import io.passauth.app.data.Entry
import io.passauth.app.data.Field
import io.passauth.app.data.FieldType
import io.passauth.app.data.Identity
import io.passauth.app.data.Item
import io.passauth.app.data.ItemKind
import io.passauth.app.data.Login
import io.passauth.app.data.LoginUrl
import io.passauth.app.data.OtpAuth
import io.passauth.app.data.OtpParse
import io.passauth.app.data.SshKey
import io.passauth.app.data.UrlMatch
import io.passauth.app.data.UrlMatcher
import io.passauth.app.data.WebsiteMatching
import io.passauth.app.ui.GeneratorSheet
import io.passauth.app.ui.components.Announce
import io.passauth.app.ui.components.DecisionSheet
import io.passauth.app.ui.components.GuardChanges
import io.passauth.app.ui.components.PageColumn
import io.passauth.app.ui.components.WarningNote
import io.passauth.app.ui.components.PrimaryButton
import io.passauth.app.ui.components.PromptText
import io.passauth.app.ui.components.QuietActions
import io.passauth.app.ui.components.QuietButton
import io.passauth.app.ui.HEALTH
import io.passauth.app.ui.Route
import io.passauth.app.ui.UiCtx
import io.passauth.app.ui.auth.StrengthMeter
import io.passauth.app.ui.components.CardSection
import io.passauth.app.ui.components.ErrorText
import io.passauth.app.ui.components.PageBar
import io.passauth.app.ui.components.PasswordField
import io.passauth.app.ui.components.SelectField
import io.passauth.app.ui.components.TextInput
import io.passauth.app.ui.components.ToggleRow
import io.passauth.app.ui.errorMessage
import io.passauth.app.ui.theme.PassAuthTheme
import kotlinx.coroutines.launch

/** "Website matching" of one website of a login. */
private val ITEM_MATCH_OPTIONS = listOf(UrlMatch.Default to "Default (app setting)") + WebsiteMatching.OPTIONS

private const val NAME_MISSING = "Give this item a name."

/** Said after a save that waits on this phone (offline changes). */
private const val WAITING_NOTE = "Saved on this device. It's sent when PassAuth reaches your server."

/** New item or edit an existing one (the web vault's item editor). */
@Composable
fun EditScreen(ctx: UiCtx, id: String? = null, kind: ItemKind? = null, fromHealth: Boolean = false) {
    val vault by ctx.repo.vault.collectAsStateWithLifecycle()
    val v = vault ?: return
    val current = id?.let { v.get(it) }
    val drafts = viewModel(key = "editor:${ctx.state.activeId}") { EditorViewModel(ctx.repo.vault) }
    // Opened from Password health: saving or leaving goes back there.
    val done = { to: String? -> ctx.go(if (fromHealth) Route.Settings(HEALTH) else if (to != null) Route.ItemView(to) else Route.Vault) }
    // Live sync can remove the item while it's open: say so instead of closing silently. What was typed stays, to be saved as a new item.
    val gone = id != null && current == null && drafts.typed(id) == null
    LaunchedEffect(gone) {
        if (gone) {
            ctx.notify("This item was deleted on another device.")
            done(null)
        }
    }
    if (gone) return

    // The item as it was when editing started: if live sync brings a newer version meanwhile,
    // saving reports the conflict (revision check) instead of silently overwriting it.
    val draft = remember(drafts, id, kind) {
        drafts.draft(id ?: "new:${kind?.name}") {
            // New items go to the account's own vault unless the user picks another one.
            EditorDraft(current, current?.item ?: Item.empty(kind ?: ItemKind.Login), current?.vaultId ?: v.defaultVault?.id.orEmpty())
        }
    }
    // Left (not when the activity is only recreated): nothing of it is kept.
    DisposableEffect(drafts) { onDispose { if (!ctx.activity.isChangingConfigurations) drafts.clear() } }
    // Nothing typed here could be saved. (A role taken away while something is typed: the save says so.)
    val viewOnly = current != null && !v.canWrite(current) && !draft.changed
    LaunchedEffect(viewOnly) {
        if (viewOnly) {
            ctx.notify("You can only view items in this vault.")
            done(id)
        }
    }
    if (viewOnly) return
    val entry = draft.entry
    val item = draft.item
    fun set(next: Item) {
        draft.item = next
    }
    fun login(f: (Login) -> Login) = set(draft.item.copy(login = f(draft.item.login!!)))
    fun card(f: (Card) -> Card) = set(draft.item.copy(card = f(draft.item.card!!)))
    fun identity(f: (Identity) -> Identity) = set(draft.item.copy(identity = f(draft.item.identity!!)))
    fun ssh(f: (SshKey) -> SshKey) = set(draft.item.copy(sshKey = f(draft.item.sshKey!!)))

    val writable = v.writable
    // What "Default" resolves to for the pattern notes under the websites.
    val defaultMatch = ctx.state.settings.defaultMatch
    var busy by remember { mutableStateOf(false) }
    var conflict by remember { mutableStateOf<Item?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var nameMissing by remember { mutableStateOf(false) }
    var generating by remember { mutableStateOf(false) }
    // The setup key a save was held back for: it doesn't make codes.
    var badKey by remember { mutableStateOf<String?>(null) }
    val label = item.kind.label.lowercase()
    val scroll = rememberScrollState()
    val nameFocus = remember { FocusRequester() }

    /** Save sits in the top bar too: what went wrong is shown at the top of the form, in view. */
    fun fail(message: String?) {
        error = message
        ctx.scope.launch { scroll.animateScrollTo(0) }
    }

    /** Gone, or in the trash, for the vault as it is now. */
    fun deleted(e: Entry) = ctx.repo.vault.value?.let { it.get(e.id) == null && it.change(e.id) == null } == true

    /** [keyAccepted]: the user wants a setup key that doesn't make codes saved as it is. */
    fun save(keyAccepted: Boolean = false) {
        if (busy) return
        error = null
        if (item.name.isBlank()) {
            nameMissing = true
            runCatching { nameFocus.requestFocus() }
            return fail(null)
        }
        val key = item.login?.totp?.trim().orEmpty()
        if (!keyAccepted && key.isNotEmpty() && key != entry?.item?.login?.totp?.trim() && !makesCodes(key)) return run { badKey = key }
        val vaultId = draft.vaultId
        if (vaultId.isEmpty()) return fail(if (writable.isEmpty()) "You don't have a vault you can write to." else "Choose a vault for this item.")
        val clean = item.copy(
            name = item.name.trim(),
            folder = item.folder?.trim()?.ifEmpty { null },
            login = item.login?.let { l -> l.copy(urls = l.urls.filter { it.url.isNotBlank() }.map { it.copy(url = it.url.trim()) }, totp = l.totp?.trim()?.ifEmpty { null }?.let(::normalizeTotp)) },
        )
        busy = true
        ctx.scope.launch {
            try {
                if (entry != null) {
                    // The editor never changes the file list: it is the one of the item as read.
                    ctx.repo.updateItem(entry, io.passauth.app.data.Attachments.withListOf(clean, entry.item))
                    ctx.notify(if (ctx.repo.vault.value?.change(entry.id) != null) WAITING_NOTE else "Changes saved.")
                    done(entry.id)
                } else {
                    val newId = ctx.repo.createItem(clean, vaultId, id = draft.newItemId)
                    ctx.notify(if (ctx.repo.vault.value?.change(newId) != null) WAITING_NOTE else "Item saved.")
                    done(newId)
                }
            } catch (e: ConflictException) {
                conflict = clean
                busy = false
            } catch (e: Exception) {
                if (entry != null && deleted(entry)) conflict = clean else fail(errorMessage(e))
                busy = false
            }
        }
    }

    /** "Keep mine": save these edits over the newer version (after fetching it, for its revision). */
    fun keepMine(mine: Item) {
        val id = entry?.id ?: draft.newItemId
        conflict = null
        busy = true
        ctx.scope.launch {
            try {
                var saved = id
                if (!ctx.repo.overwriteItem(id, mine)) {
                    // A new item's own id is the one in the trash; an edited item's version gets the form's, the same at every try.
                    if (entry == null) draft.asAnotherItem()
                    // Files stay with the item they are encrypted for.
                    val copy = io.passauth.app.data.Attachments.withListOf(mine, null)
                    saved = try {
                        ctx.repo.createItem(copy, draft.vaultId, id = draft.newItemId)
                    } catch (e: ConflictException) {
                        // That new item arrived at an earlier try and was changed elsewhere since: the next try is another one.
                        draft.asAnotherItem()
                        throw e
                    }
                }
                ctx.notify(if (ctx.repo.vault.value?.change(saved) != null) WAITING_NOTE else "Changes saved.")
                done(saved)
            } catch (e: ConflictException) {
                conflict = mine
                busy = false
            } catch (e: Exception) {
                fail(errorMessage(e))
                busy = false
            }
        }
    }

    val leave = { done(entry?.id) }
    val askLeave = { ctx.leave.leave(leave) }
    GuardChanges(ctx.leave, draft.changed, busy, "this item", leave)
    if (generating) GeneratorSheet(ctx, { generating = false }) { p -> login { it.copy(password = p) } }
    if (badKey != null) {
        DecisionSheet(
            onDismiss = { badKey = null },
            title = "Save this setup key anyway?",
            subtitle = item.name,
            actions = {
                PrimaryButton("Save anyway", { badKey = null; save(keyAccepted = true) })
                QuietActions { QuietButton("Keep editing", { badKey = null }) }
            },
        ) { PromptText("This key can't make codes. Copy the setup key from the website again. It has only letters and numbers.") }
    }

    conflict?.let { mine ->
        // The other version waits on this phone: autofill saved it while the form was open.
        val here = v.change(entry?.id ?: draft.newItemId) != null
        val removed = entry != null && !here && v.get(entry.id) == null
        DecisionSheet(
            onDismiss = { conflict = null },
            title = if (here) "This item was changed on this phone meanwhile" else if (removed) "This item was deleted on another device" else "This item changed on another device",
            subtitle = mine.name.ifEmpty { "Untitled" },
            actions = {
                PrimaryButton(if (removed) "Save mine as a new item" else "Keep my version", { keepMine(mine) })
                QuietActions {
                    QuietButton(if (removed) "Discard mine" else "Use the other version", {
                        conflict = null
                        if (!here) ctx.launch { ctx.repo.sync() }
                        done(entry?.id)
                    })
                }
            },
        ) { PromptText(if (removed) "Your version can be saved as a new item. Attached files aren't in it." else "Keep your changes to replace the other version, or discard them and use the other version.") }
    }

    Scaffold(
        topBar = {
            PageBar(if (entry != null) "Edit $label" else "New $label", onBack = askLeave) {
                TextButton(onClick = { save() }, enabled = !busy) { Text("Save", fontWeight = FontWeight.SemiBold) }
            }
        },
    ) { padding ->
        PageColumn(padding, scroll = scroll) {
            ErrorText(error)
            Announce(if (nameMissing) NAME_MISSING else null)
            Group(null) {
                TextInput(
                    item.name, { set(item.copy(name = it)); nameMissing = false }, "Name",
                    modifier = Modifier.focusRequester(nameFocus), problem = if (nameMissing) NAME_MISSING else null,
                )
            }

            item.login?.let { l ->
                Group("Login credentials") {
                    TextInput(l.username, { u -> login { it.copy(username = u) } }, "Username", keyboardType = KeyboardType.Email)
                    PasswordField(
                        l.password, { p -> login { it.copy(password = p) } }, "Password", mono = true,
                        onGenerate = { generating = true },
                    )
                    StrengthMeter(l.password)
                    TotpInput(ctx, l.totp.orEmpty()) { t -> login { it.copy(totp = t.ifEmpty { null }) } }
                }
                Group("Autofill options") {
                    l.urls.forEachIndexed { n, u ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            TextInput(
                                u.url, { url -> login { it.copy(urls = it.urls.mapIndexed { j, x -> if (j == n) x.copy(url = url) else x }) } },
                                if (n == 0) "Website" else "Website ${n + 1}", placeholder = "https://example.com",
                                keyboardType = KeyboardType.Uri, modifier = Modifier.weight(1f),
                            )
                            IconButton(onClick = { login { it.copy(urls = it.urls.filterIndexed { j, _ -> j != n }) } }) {
                                Icon(Icons.Outlined.Delete, "Remove website")
                            }
                        }
                        SelectField("Website matching", ITEM_MATCH_OPTIONS, u.match, { m ->
                            login { it.copy(urls = it.urls.mapIndexed { j, x -> if (j == n) x.copy(match = m) else x }) }
                        }, hint = WebsiteMatching::example)
                        // A website run as a regular expression: why the core refuses it, or that it isn't tied to one site.
                        val note = remember(u.url, u.match, defaultMatch) { UrlMatcher.patternNote(u.url, u.match, defaultMatch) }
                        if (note != null) WarningNote(note)
                    }
                    TextButton(onClick = { login { it.copy(urls = it.urls + LoginUrl()) } }) {
                        Icon(Icons.Outlined.Add, null)
                        Spacer(Modifier.size(6.dp))
                        Text("Add website")
                    }
                    l.passkeys.forEach { p ->
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                            Column(Modifier.weight(1f)) {
                                Text("Passkey", style = MaterialTheme.typography.labelMedium, color = PassAuthTheme.colors.muted)
                                Text(p.userName.ifEmpty { p.rpId }, style = MaterialTheme.typography.bodyLarge)
                                Text("${p.rpId} \u00b7 Created ${formatDate(p.createdAt)}", style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted)
                            }
                            IconButton(onClick = { login { it.copy(passkeys = it.passkeys.filter { x -> x.credentialId != p.credentialId }) } }) {
                                Icon(Icons.Outlined.Delete, "Remove passkey for ${p.rpId}")
                            }
                        }
                    }
                    val removed = (entry?.item?.login?.passkeys?.size ?: 0) - l.passkeys.size
                    if (removed > 0) {
                        val it1 = if (removed == 1) "it" else "them"
                        Text(
                            "${if (removed == 1) "1 passkey is" else "$removed passkeys are"} deleted when you save. PassAuth can't sign in with $it1 after that. " +
                                "The website may still list $it1 in its security settings; remove $it1 there too.",
                            style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted,
                        )
                    }
                }
            }

            item.card?.let { c ->
                Group("Card details") {
                    TextInput(c.cardholderName, { s -> card { it.copy(cardholderName = s) } }, "Cardholder name")
                    TextInput(c.number, { s -> card { it.copy(number = s.filter { ch -> ch.isDigit() || ch == ' ' }) } }, "Card number", mono = true, keyboardType = KeyboardType.Number)
                    TextInput(c.brand, { s -> card { it.copy(brand = s) } }, "Brand")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextInput(c.expMonth, { s -> card { it.copy(expMonth = s) } }, "Expiry month", keyboardType = KeyboardType.Number, modifier = Modifier.weight(1f))
                        TextInput(c.expYear, { s -> card { it.copy(expYear = s) } }, "Expiry year", keyboardType = KeyboardType.Number, modifier = Modifier.weight(1f))
                    }
                    PasswordField(c.code, { s -> card { it.copy(code = s) } }, "Security code", mono = true)
                }
            }

            item.identity?.let { idn ->
                Group("Personal details") {
                    TextInput(idn.title, { s -> identity { it.copy(title = s) } }, "Title")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextInput(idn.firstName, { s -> identity { it.copy(firstName = s) } }, "First name", modifier = Modifier.weight(1f))
                        TextInput(idn.lastName, { s -> identity { it.copy(lastName = s) } }, "Last name", modifier = Modifier.weight(1f))
                    }
                    TextInput(idn.middleName, { s -> identity { it.copy(middleName = s) } }, "Middle name")
                    TextInput(idn.username, { s -> identity { it.copy(username = s) } }, "Username")
                    TextInput(idn.email, { s -> identity { it.copy(email = s) } }, "Email", keyboardType = KeyboardType.Email)
                    TextInput(idn.phone, { s -> identity { it.copy(phone = s) } }, "Phone", keyboardType = KeyboardType.Phone)
                    TextInput(idn.company, { s -> identity { it.copy(company = s) } }, "Company")
                    TextInput(idn.address1, { s -> identity { it.copy(address1 = s) } }, "Address")
                    TextInput(idn.address2, { s -> identity { it.copy(address2 = s) } }, "Address line 2")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextInput(idn.city, { s -> identity { it.copy(city = s) } }, "City", modifier = Modifier.weight(1f))
                        TextInput(idn.state, { s -> identity { it.copy(state = s) } }, "State", modifier = Modifier.weight(1f))
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextInput(idn.postalCode, { s -> identity { it.copy(postalCode = s) } }, "Postal code", modifier = Modifier.weight(1f))
                        TextInput(idn.country, { s -> identity { it.copy(country = s) } }, "Country", modifier = Modifier.weight(1f))
                    }
                    PasswordField(idn.ssn, { s -> identity { it.copy(ssn = s) } }, "National ID number")
                    TextInput(idn.passportNumber, { s -> identity { it.copy(passportNumber = s) } }, "Passport number")
                    TextInput(idn.licenseNumber, { s -> identity { it.copy(licenseNumber = s) } }, "Licence number")
                }
            }

            item.sshKey?.let { k ->
                Group("SSH key") {
                    TextInput(k.privateKey, { s -> ssh { it.copy(privateKey = s) } }, "Private key", mono = true, singleLine = false, minLines = 3)
                    TextInput(k.publicKey, { s -> ssh { it.copy(publicKey = s) } }, "Public key", mono = true, singleLine = false, minLines = 2)
                    TextInput(k.fingerprint, { s -> ssh { it.copy(fingerprint = s) } }, "Fingerprint", mono = true)
                }
            }

            Group("Custom fields") {
                item.fields.forEachIndexed { n, f ->
                    fun setField(g: (Field) -> Field) = set(item.copy(fields = item.fields.mapIndexed { j, x -> if (j == n) g(x) else x }))
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextInput(f.name, { s -> setField { it.copy(name = s) } }, "Field name", modifier = Modifier.weight(1f))
                        SelectField(
                            "Type", listOf(FieldType.Text to "Text", FieldType.Hidden to "Hidden", FieldType.Boolean to "Yes/No"),
                            f.type, { t -> setField { it.copy(type = t, value = if (t == FieldType.Boolean) "false" else it.value) } },
                            Modifier.width(130.dp),
                        )
                        IconButton(onClick = { set(item.copy(fields = item.fields.filterIndexed { j, _ -> j != n })) }) {
                            Icon(Icons.Outlined.Delete, "Remove field")
                        }
                    }
                    when (f.type) {
                        FieldType.Boolean -> ToggleRow(f.name.ifEmpty { "Value" }, f.value == "true", { b -> setField { it.copy(value = b.toString()) } })
                        FieldType.Hidden -> PasswordField(f.value, { s -> setField { it.copy(value = s) } }, "Field value")
                        FieldType.Text -> TextInput(f.value, { s -> setField { it.copy(value = s) } }, "Field value")
                    }
                }
                TextButton(onClick = { set(item.copy(fields = item.fields + Field())) }) {
                    Icon(Icons.Outlined.Add, null)
                    Spacer(Modifier.size(6.dp))
                    Text("Add field")
                }
            }

            Group("Other") {
                TextInput(item.notes, { set(item.copy(notes = it)) }, "Notes", singleLine = false, minLines = 3)
                TextInput(item.folder.orEmpty(), { set(item.copy(folder = it.ifEmpty { null })) }, "Folder")
                val suggestions = v.folders.filter { it != item.folder && (item.folder.isNullOrEmpty() || it.contains(item.folder, ignoreCase = true)) }
                if (suggestions.isNotEmpty()) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.horizontalScrollRow()) {
                        suggestions.take(8).forEach { f -> AssistChip(onClick = { set(item.copy(folder = f)) }, label = { Text(f) }) }
                    }
                }
                if (entry == null && (writable.size > 1 || draft.vaultId.isEmpty() && writable.isNotEmpty())) {
                    SelectField("Vault", writable.map { it.id to it.name }, draft.vaultId, { draft.vaultId = it })
                }
                ToggleRow("Favorite", item.favorite, { set(item.copy(favorite = it)) })
            }

            // The same action as "Save" in the top bar, within reach at the end of the form.
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                PrimaryButton(if (busy) "Saving…" else "Save", { save() }, busy = busy)
                QuietActions { QuietButton("Cancel", askLeave, enabled = !busy) }
            }
        }
    }
}

@Composable
private fun Modifier.horizontalScrollRow(): Modifier = this.then(Modifier.horizontalScroll(rememberScrollState()))

@Composable
private fun Group(title: String?, content: @Composable ColumnScope.() -> Unit) {
    CardSection(title) {
        Column(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp), content = content)
    }
}

/** A valid plain key is stored cleaned up (upper case, no spaces); URIs and anything else stay as typed. */
private fun normalizeTotp(value: String): String = (OtpAuth.parse(value) as? OtpParse.Valid)?.key?.value ?: value

/** Whether the core makes codes with this setup key. */
private fun makesCodes(key: String): Boolean = runCatching { currentTotp(key) }.isSuccess
