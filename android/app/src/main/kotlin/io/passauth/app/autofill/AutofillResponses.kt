package io.passauth.app.autofill

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.graphics.BlendMode
import android.graphics.drawable.Icon
import android.os.Bundle
import android.service.autofill.BatchUpdates
import android.service.autofill.CustomDescription
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.Presentations
import android.service.autofill.RegexValidator
import android.service.autofill.SaveInfo
import android.service.autofill.Validators
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.view.inputmethod.InlineSuggestionsRequest
import android.widget.RemoteViews
import android.widget.inline.InlinePresentationSpec
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import io.passauth.app.MainActivity
import io.passauth.app.R
import io.passauth.app.data.Entry
import io.passauth.app.data.Settings
import io.passauth.app.data.VaultData
import java.util.regex.Pattern

/** Builds autofill responses: datasets with drop-down and keyboard (inline) presentations. */
class AutofillResponses(private val context: Context, private val inline: InlineSuggestionsRequest?) {
    private var inlineIndex = 0

    /** Opening PassAuth from a long-pressed keyboard suggestion. */
    private val attribution: PendingIntent by lazy {
        PendingIntent.getActivity(
            context, 0,
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    private fun menu(title: String, subtitle: String?): RemoteViews =
        RemoteViews(context.packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.title, title)
            setTextViewText(R.id.subtitle, subtitle.orEmpty())
            setViewVisibility(R.id.subtitle, if (subtitle.isNullOrEmpty()) android.view.View.GONE else android.view.View.VISIBLE)
        }

    @SuppressLint("RestrictedApi")
    private fun inlineFor(title: String, subtitle: String?): InlinePresentation? {
        val req = inline ?: return null
        val specs = req.inlinePresentationSpecs
        if (specs.isEmpty() || inlineIndex >= req.maxSuggestionCount) return null
        val spec: InlinePresentationSpec = specs[minOf(inlineIndex, specs.size - 1)]
        inlineIndex++
        if (!UiVersions.getVersions(spec.style).contains(UiVersions.INLINE_UI_VERSION_1)) return null
        val content = InlineSuggestionUi.newContentBuilder(attribution)
            .setTitle(title)
            .apply { if (!subtitle.isNullOrEmpty()) setSubtitle(subtitle) }
            // In its own colours: a keyboard tints icons, which left a plain shield of the logo.
            .setStartIcon(Icon.createWithResource(context, R.drawable.logo_mark).setTintBlendMode(BlendMode.DST))
            .setContentDescription(listOfNotNull(title, subtitle).joinToString(", "))
            .build()
        return InlinePresentation(content.slice, spec, false)
    }

    private fun presentations(title: String, subtitle: String?): Presentations =
        Presentations.Builder().setMenuPresentation(menu(title, subtitle)).apply {
            inlineFor(title, subtitle)?.let { setInlinePresentation(it) }
        }.build()

    private fun subtitle(e: Entry) = e.item.login?.username?.takeIf { it.isNotEmpty() } ?: e.item.siteHost.ifEmpty { null }

    /**
     * A dataset that fills [e] right away, or (when [auth] is set) asks PassAuth on
     * selection: used for logins with a verification code, so the code is fresh and
     * can be copied at the moment the user picks the login.
     */
    @Suppress("DEPRECATION")
    fun dataset(e: Entry, form: LoginForm<AutofillId>, auth: IntentSender?, otpCode: String? = null, codeOnly: Boolean = false): Dataset? {
        val login = e.item.login ?: return null
        val name = e.item.name.ifEmpty { "Untitled" }
        // Only a code field on the screen: say what gets filled, and from which login.
        val (title, sub) = if (codeOnly) "Verification code" to listOfNotNull(name, subtitle(e)).joinToString(" · ") else name to subtitle(e)
        val b = Dataset.Builder(presentations(title, sub)).setId(e.id)
        var any = false
        if (auth != null) {
            (form.fillIds + form.codeIds).distinct().forEach { b.setValue(it, null); any = true }
            b.setAuthentication(auth)
        } else {
            form.username?.let { f -> if (login.username.isNotEmpty()) { b.setField(f.id, text(login.username)); any = true } }
            if (login.password.isNotEmpty()) form.active.current.forEach { f -> b.setField(f.id, text(login.password)); any = true }
            if (otpCode != null) form.codeValues(otpCode).forEach { (id, v) -> b.setField(id, text(v)); any = true }
        }
        return if (any) b.build() else null
    }

    /** A dataset that only opens PassAuth (nothing is filled). */
    @Suppress("DEPRECATION")
    fun openDataset(ids: List<AutofillId>, auth: IntentSender): Dataset? {
        if (ids.isEmpty()) return null
        val b = Dataset.Builder(presentations("Open PassAuth", null)).setId("open")
        ids.forEach { b.setValue(it, null) }
        return b.setAuthentication(auth).build()
    }

    /**
     * "Add this site to a login…" / "Choose a login…" (apps): opens PassAuth's picker, which
     * fills the chosen login and adds the place to it ([AddSite.entryTitle]).
     */
    @Suppress("DEPRECATION")
    fun addSiteDataset(ids: List<AutofillId>, app: Boolean, place: String, auth: IntentSender): Dataset? {
        if (ids.isEmpty()) return null
        val b = Dataset.Builder(presentations(AddSite.entryTitle(app), place.ifEmpty { null })).setId("add-site")
        ids.forEach { b.setValue(it, null) }
        return b.setAuthentication(auth).build()
    }

    fun lockedPresentations(email: String): Presentations = presentations("PassAuth is locked", "Unlock to fill · $email".trimEnd(' ', '·'))

    private fun text(v: String) = Field.Builder().setValue(AutofillValue.forText(v)).build()

    companion object {
        /**
         * Login fields to save of the form the user is in ([LoginForm.savePassword] required, the
         * others optional: Android offers to save only when every required field has a value), with "Never" adding the
         * site to the never-save list. With a [hint], Android's save dialog also says what
         * PassAuth will do with what was typed: update a saved login, or save a new one.
         */
        private fun saveInfo(context: Context, form: LoginForm<AutofillId>, never: IntentSender?, hint: SaveRule.Hint? = null, afterUsernameStep: Boolean = false): SaveInfo? {
            val pw = form.savePassword ?: return null
            // One call: a second one would replace the first.
            val optional = listOfNotNull(form.username?.id) + form.active.passwords.map { it.id }.filter { it != pw.id }
            var type = SaveInfo.SAVE_DATA_TYPE_PASSWORD
            if (form.username != null || afterUsernameStep) type = type or SaveInfo.SAVE_DATA_TYPE_USERNAME
            return SaveInfo.Builder(type, arrayOf(pw.id))
                .apply { if (optional.isNotEmpty()) setOptionalIds(optional.toTypedArray()) }
                // Many apps don't finish the activity after signing in; save when the form disappears.
                .setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
                .apply { if (never != null) setNegativeAction(SaveInfo.NEGATIVE_BUTTON_STYLE_NEVER, never) }
                .apply { if (hint != null) runCatching { saveDescription(context, form.username?.id, hint) }.getOrNull()?.let(::setCustomDescription) }
                .build()
        }

        /**
         * A user-name screen of an identifier-first flow ([IdentifierFirst]): no save dialog now
         * (`FLAG_DELAY_SAVE`), but Android keeps the screen and hands it to the save of the
         * password screen that follows.
         */
        private fun usernameStepSaveInfo(form: LoginForm<AutofillId>): SaveInfo? {
            if (!IdentifierFirst.isUsernameStep(form)) return null
            val user = form.username ?: return null
            return SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_USERNAME, arrayOf(user.id))
                .setFlags(SaveInfo.FLAG_DELAY_SAVE)
                .build()
        }

        /**
         * The save prompt and the state carried to the next screen, for the response to a request
         * and for the one that replaces it after an unlock. [vault] is null while locked;
         * [carried]: the state that came with the request ([IdentifierFirst]).
         */
        fun FillResponse.Builder.addSave(
            context: Context,
            engine: AutofillEngine,
            form: LoginForm<AutofillId>,
            target: FillTarget,
            vault: VaultData?,
            carried: String?,
        ): Boolean {
            val offer = engine.offerSave(target, vault)
            val place = AutofillMatcher.neverSaveKey(target)
            val flow = IdentifierFirst.response(form, carried, place, offer)
            flow.carry?.let { setClientState(Bundle().apply { putString(IdentifierFirst.STATE_KEY, it) }) }
            val info = when {
                !offer -> null
                flow.usernameStep -> usernameStepSaveInfo(form)
                else -> saveInfo(
                    context, form,
                    AutofillAuthActivity.sender(context, AutofillAuthActivity.MODE_NEVER, key = place),
                    // With the vault open, Android's save dialog can say whether a saved login gets updated (not when
                    // the user name was typed on an earlier screen: the line is chosen by this screen's fields).
                    vault?.takeIf { !flow.afterUsername || form.username != null }?.let { engine.saveHint(it, target) },
                    afterUsernameStep = flow.afterUsername,
                )
            } ?: return false
            setSaveInfo(info)
            return true
        }

        /**
         * One line under the save dialog's title. The dialog is Android's, so the text is
         * chosen by conditions on the typed user name that Android checks itself (the same
         * ones as [SaveRule.updates] / [SaveRule.asks]); saved passwords are not part of it.
         */
        private fun saveDescription(context: Context, username: AutofillId?, hint: SaveRule.Hint): CustomDescription {
            fun line(text: String) = RemoteViews(context.packageName, R.layout.autofill_save_hint).apply { setTextViewText(R.id.text, text) }
            val one = hint.onlyTarget?.takeIf { it.isNotBlank() }
            val create = "PassAuth will save this as a new login."
            val update = one?.let { "PassAuth will update your saved login “$it”, not add a second one." }
                ?: "PassAuth will update the login you already saved here, not add a second one."
            // No user name typed and one login of the user's own: PassAuth's sheet follows.
            val ask = one?.let { "PassAuth will ask before it updates your saved login “$it”." }
                ?: "PassAuth will ask before it updates a saved login."
            // A form without a user-name field: the typed user name is always empty.
            if (username == null) {
                return CustomDescription.Builder(line(if (hint.updateWhenBlank) update else if (hint.askWhenBlank) ask else create)).build()
            }
            val typed = RegexValidator(username, Pattern.compile("[\\s\\S]*\\S[\\s\\S]*"))
            val blank = Validators.not(typed)
            fun named(regex: String?) = regex?.let { RegexValidator(username, Regex(it, SaveRule.HINT_OPTIONS).toPattern()) }
            val b = CustomDescription.Builder(line(create))
            val updates = named(hint.updateUser)
            when {
                updates != null && hint.updateWhenBlank -> Validators.or(updates, blank)
                updates != null -> updates
                hint.updateWhenBlank -> blank
                else -> null
            }?.let { b.batchUpdate(it, BatchUpdates.Builder().updateTemplate(line(update)).build()) }
            if (hint.askWhenBlank) b.batchUpdate(blank, BatchUpdates.Builder().updateTemplate(line(ask)).build())
            return b.build()
        }

        /** Should a login with a verification code go through PassAuth on selection? */
        fun wantsTotpAuth(e: Entry, form: LoginForm<*>, settings: Settings): Boolean =
            !e.item.login?.totp.isNullOrBlank() && (settings.autoCopyTotp || form.otp != null)

        fun FillResponse.Builder.addAll(datasets: List<Dataset?>): FillResponse.Builder {
            datasets.filterNotNull().forEach { addDataset(it) }
            return this
        }
    }
}
