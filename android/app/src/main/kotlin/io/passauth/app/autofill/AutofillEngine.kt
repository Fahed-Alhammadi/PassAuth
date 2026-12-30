package io.passauth.app.autofill

import android.content.Context
import android.os.SystemClock
import io.passauth.app.AppGraph
import io.passauth.app.credentials.AppSigning
import io.passauth.app.credentials.AssetLinks
import io.passauth.app.credentials.LinkCheck
import io.passauth.app.credentials.PrivilegedApps
import io.passauth.app.data.Entry
import io.passauth.app.data.Item
import io.passauth.app.data.Login
import io.passauth.app.data.LoginUrl
import io.passauth.app.data.Role
import io.passauth.app.data.UrlMatch
import io.passauth.app.data.UrlMatcher
import io.passauth.app.data.VaultData
import io.passauth.core.sha256
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext

/** Autofill decisions shared by the service and its unlock activity. */
class AutofillEngine(private val context: Context, private val graph: AppGraph) {
    private val ownPackage = context.packageName

    private fun certFingerprints(packageName: String): List<String> =
        AppSigning.of(context, packageName)?.let { info -> AppSigning.certificateDigests(info, ::sha256).map(AssetLinks::fingerprint) }.orEmpty()

    /**
     * Where the request comes from (see [FillTarget.resolve]). A browser counts only if
     * its package and signing certificate are on the privileged allowlist. A WebView in
     * another app is filled for its web domain only if that domain's asset links list
     * the app (checked over the network, at most [dalTimeoutMs]).
     */
    suspend fun target(p: ParsedStructure, dalTimeoutMs: Long = 2_500): FillTarget? {
        if (p.packageName.isEmpty() || p.packageName == ownPackage) return null
        val prints = certFingerprints(p.packageName)
        val browser = prints.isNotEmpty() && PrivilegedApps.isTrusted(context, p.packageName, prints)
        var verified = false
        val domain = p.webDomain
        if (domain != null && !browser && prints.isNotEmpty() && !FillTarget.isBundledPage(domain)) {
            verified = graph.assetLinks.checkForAutofill(domain, p.packageName, prints, dalTimeoutMs) == LinkCheck.Listed
        }
        return FillTarget.resolve(p.packageName, domain, p.webScheme, browser, verified, ownPackage)
    }

    private fun settings() = graph.repo.state.value.settings

    /**
     * [target] with the websites it is verified for ([FillTarget.App.linkedDomains]): for an app,
     * the candidate domains ([AppLinks.candidates], only domains the vault has logins for) whose
     * asset links list the app with its installed signing certificate. Cached answers first; the
     * rest are fetched in parallel, each within [timeoutMs] (0: cache only). The website of a page
     * the app shows ([FillTarget.App.page]) is checked too, also while the vault is locked
     * ([vault] null). Websites and apps without candidates come back unchanged.
     */
    suspend fun linked(target: FillTarget, vault: VaultData?, timeoutMs: Long = 2_000): FillTarget {
        val app = target as? FillTarget.App ?: return target
        val candidates = withContext(Dispatchers.Default) { (listOfNotNull(app.pageBase) + vault?.let { appGuesses(it, app) }.orEmpty()).distinct() }
        if (candidates.isEmpty()) return app
        val prints = certFingerprints(app.packageName)
        if (prints.isEmpty()) return app
        val relations = AssetLinks.APP_LOGIN_RELATIONS
        suspend fun check(base: String): Boolean {
            val hosts = AppLinks.assetLinkHosts(base)
            if (hosts.any { graph.assetLinks.cached(it, app.packageName, prints, relations) == true }) return true
            val end = SystemClock.elapsedRealtime() + timeoutMs
            return hosts.any { h ->
                graph.assetLinks.checkForAutofill(h, app.packageName, prints, end - SystemClock.elapsedRealtime(), relations) == LinkCheck.Listed
            }
        }
        val verified = coroutineScope { candidates.map { base -> async { base.takeIf { check(it) } } }.awaitAll() }.filterNotNull()
        return if (verified.isEmpty()) app else app.copy(linkedDomains = verified.toSet())
    }

    /** Domains an app may belong to by its package name, among those the vault has logins for (unverified: only for sorting the picker). */
    fun appGuesses(vault: VaultData, app: FillTarget.App): List<String> {
        val bases = AppLinks.loginBases(vault.entries.mapNotNull { it.item.login }, UrlMatcher::baseDomain)
        return AppLinks.candidates(app.packageName, bases, UrlMatcher::baseDomain)
    }

    /**
     * Matching logins for the target (the PassAuth server's own web vault is an ordinary website;
     * regular expressions only from the user's own vaults).
     */
    fun matches(vault: VaultData, target: FillTarget): List<Entry> =
        AutofillMatcher.candidates(target, vault, settings().defaultMatch)

    /** Is saving on for this target? ("Ask to save" on, not on the never-save list and not Android's own screen.) */
    fun savingOn(target: FillTarget): Boolean {
        val s = settings()
        return s.askToSave && !AutofillMatcher.systemScreen(target) && AutofillMatcher.neverSaveKey(target) !in s.neverSave
    }

    /**
     * Offer to save on this target? Saving is on ([savingOn]) and there is something it could do:
     * on a page that isn't the app's own ([AutofillMatcher.mayCreate]) only a login that already
     * matches can be updated.
     */
    fun offerSave(target: FillTarget, vault: VaultData?): Boolean =
        savingOn(target) && (AutofillMatcher.mayCreate(target) || (vault != null && matches(vault, target).isNotEmpty()))

    /** What a site or app is called in prompts and on a new login: the host (without "www."), or the app's name. */
    fun placeName(target: FillTarget, appLabel: String?): String = when (target) {
        is FillTarget.Web -> target.host.removePrefix("www.")
        is FillTarget.App -> appLabel ?: target.packageName
    }

    /**
     * The logins for [target] as the save rule sees them (see [SaveRule]): each with whether it
     * can be edited and whether it is in the user's own vault. A login whose vault is unknown
     * counts as neither.
     */
    fun saveCandidates(vault: VaultData, target: FillTarget): List<SaveRule.Candidate<String>> =
        AutofillMatcher.saveCandidates(target, logins(vault), settings().defaultMatch, placeOf(vault))

    /** The vault's logins as (id, name, login) and where each lives, for [SaveRule] and [AddSite]. */
    private fun logins(vault: VaultData): List<Triple<String, String, Login>> =
        vault.entries.mapNotNull { e -> e.item.login?.let { Triple(e.id, e.item.name, it) } }

    private fun placeOf(vault: VaultData): (String) -> AutofillMatcher.Place = { id ->
        val info = vault.get(id)?.let { e -> vault.vaults.firstOrNull { it.id == e.vaultId } }
        AutofillMatcher.Place(writable = info != null && info.role != Role.Read, personal = info?.personal == true, vault = info?.name.orEmpty())
    }

    /** The logins [target] can be added to ("Add this site to a login", see [AddSite.targets]). */
    fun addSiteTargets(vault: VaultData, target: FillTarget): List<AddSite.Target<String>> {
        val all = AddSite.targets(target, logins(vault), settings().defaultMatch, placeOf(vault))
        val app = target as? FillTarget.App ?: return all
        // An app: logins of the domains its package name points to come first (a guess, never filled by itself).
        return AddSite.guessesFirst(all, appGuesses(vault, app)) { id -> vault.get(id)?.item?.login }
    }

    /**
     * The save sheet's "Add this site" rows for what was typed ([AddSite.sameAccountElsewhere]):
     * only when the save rule has nothing for this place to offer and would save a new login.
     */
    fun sameAccountElsewhere(vault: VaultData, target: FillTarget, username: String, password: String): List<AddSite.Target<String>> {
        if (!savingOn(target) || !AutofillMatcher.mayCreate(target)) return emptyList()
        val candidates = saveCandidates(vault, target)
        if (SaveRule.plan(candidates, username, password) != SaveRule.Plan.New) return emptyList()
        return AddSite.sameAccountElsewhere(
            target, logins(vault), settings().defaultMatch, placeOf(vault), username, password,
            SaveRule.targets(candidates, username, password),
        )
    }

    /**
     * Add [target]'s address to the login [id] (on the vault as it is now). Returns the login's
     * entry, which matches [target] from now on. Nothing is written when it already matched.
     * Throws when the login is gone or can only be viewed.
     */
    suspend fun addSite(vault: VaultData, id: String, target: FillTarget): Entry {
        val e = vault.get(id)
        val login = e?.item?.login ?: throw io.passauth.app.data.UserException("That login is no longer in your vault.")
        if (!vault.canWrite(e)) throw io.passauth.app.data.UserException("You can only view this login, so nothing can be added to it.")
        if (AddSite.alreadyMatches(target, login, settings().defaultMatch, vault.isPersonal(e))) return e
        graph.repo.addWebsite(e, AddSite.address(target))
        return e.copy(item = e.item.copy(login = AddSite.withSite(login, target)))
    }

    /** What Android's save dialog can say about [target] before anything is typed (see [SaveRule.hint]). */
    fun saveHint(vault: VaultData, target: FillTarget): SaveRule.Hint? =
        if (AutofillMatcher.mayCreate(target)) SaveRule.hint(saveCandidates(vault, target)) else null

    /** The save rule's plan, without a new login where none may be saved ([AutofillMatcher.mayCreate]). */
    fun plan(candidates: List<SaveRule.Candidate<String>>, target: FillTarget, username: String, password: String): SaveRule.Plan<String> =
        SaveRule.plan(candidates, username, password).let { if (it == SaveRule.Plan.New && !AutofillMatcher.mayCreate(target)) SaveRule.Plan.Nothing else it }

    /** What to tell the user when a login typed on [target] isn't saved because of where it was typed; null otherwise. */
    fun notSaved(vault: VaultData, target: FillTarget, username: String, password: String): String? {
        if (AutofillMatcher.mayCreate(target) || SaveRule.plan(saveCandidates(vault, target), username, password) != SaveRule.Plan.New) return null
        return refusedSave(target)
    }

    private fun refusedSave(target: FillTarget): String? =
        (target as? FillTarget.App)?.foreignPage?.let { "PassAuth didn't save this login: $it" }

    /** The default plan for a save request on the unlocked vault (nothing when saving is off for [target]). */
    fun planSave(vault: VaultData, target: FillTarget, username: String, password: String): SaveRule.Plan<String> =
        if (!savingOn(target)) SaveRule.Plan.Nothing else plan(saveCandidates(vault, target), target, username, password)

    /**
     * Carry out [plan]: update the chosen login (password, and the user name if one was typed)
     * or create a new one ([newItemId]: kept by a sheet across its retries, see
     * `VaultRepository.createItem`). Returns a short notice that names the login that changed,
     * or null if nothing changed. A new login that may not be saved here says why.
     */
    suspend fun applySave(
        vault: VaultData,
        target: FillTarget,
        username: String,
        password: String,
        appLabel: String?,
        plan: SaveRule.Plan<String>,
        newItemId: String? = null,
    ): String? =
        when (plan) {
            SaveRule.Plan.Nothing -> null
            is SaveRule.Plan.Update -> {
                val e = vault.get(plan.id)
                val login = e?.item?.login
                if (e == null || login == null) {
                    null
                } else {
                    // updateItem keeps the old password in the history (like the extension).
                    graph.repo.updateItem(e, e.item.copy(login = SaveRule.apply(login, username, password)))
                    "Login updated: ${e.item.name.ifEmpty { placeName(target, appLabel) }}"
                }
            }
            SaveRule.Plan.New -> if (!AutofillMatcher.mayCreate(target)) refusedSave(target) else {
                val name = placeName(target, appLabel)
                graph.repo.createItem(
                    Item(
                        name = name,
                        login = Login(username = username.trim(), password = password, urls = listOf(LoginUrl(AutofillMatcher.saveUrl(target), UrlMatch.Default))),
                    ),
                    null,
                    newItemId,
                )
                "New login saved: $name"
            }
        }

    fun appLabel(packageName: String): String? = runCatching {
        val pm = context.packageManager
        pm.getApplicationLabel(pm.getApplicationInfo(packageName, 0)).toString()
    }.getOrNull()

    suspend fun addNeverSave(key: String) {
        graph.repo.updateSettings { s -> if (key in s.neverSave) s else s.copy(neverSave = s.neverSave + key) }
    }

    companion object {
        private const val PENDING_MS = 300_000L

        /** How long a save waits for an unlock. */
        const val PENDING_WAIT_MS = PENDING_MS

        /** Save requests waiting for PassAuth's sheet or an unlock (in memory only, a few minutes). */
        private val pendingSaves = ConcurrentHashMap<String, PendingSave>()

        /**
         * A typed user name and password waiting to be saved. [accountId]: the account that was
         * active when the user chose to save, the only one it may be saved in; [claimed]:
         * PassAuth's sheet has taken it over.
         */
        data class PendingSave(
            val target: FillTarget,
            val username: String,
            val password: String,
            val appLabel: String?,
            val at: Long,
            val accountId: String,
            val claimed: Boolean = false,
        )

        private fun fresh(p: PendingSave) = System.currentTimeMillis() - p.at <= PENDING_MS

        /** Expired entries go on every access, not only when the next save comes in. */
        private fun prune() {
            pendingSaves.entries.removeIf { !fresh(it.value) }
        }

        fun putPendingSave(p: PendingSave): String {
            prune()
            return UUID.randomUUID().toString().also { pendingSaves[it] = p }
        }

        /** The save for [token], removed from memory; null if it expired or was already taken or dropped. */
        fun takePendingSave(token: String): PendingSave? {
            prune()
            return pendingSaves.remove(token)
        }

        /** PassAuth's sheet opened for this save: it is no longer saved by itself at the next unlock. */
        fun claimPendingSave(token: String) {
            prune()
            pendingSaves.computeIfPresent(token) { _, p -> p.copy(claimed = true) }
        }

        /** Whether the save for [token] still waits: the sheet hasn't opened for it. */
        fun waitsForUnlock(token: String): Boolean {
            prune()
            return pendingSaves[token]?.claimed == false
        }

        /** A save the sheet never opened for (see [PassAuthAutofillService.onSaveRequest]), removed from memory. */
        fun takeUnclaimedSave(token: String): PendingSave? {
            prune()
            var taken: PendingSave? = null
            pendingSaves.computeIfPresent(token) { _, p -> if (p.claimed) p else null.also { taken = p } }
            return taken
        }

        /** The sheet closed without saving (declined, cancelled, backed out): forget the typed login. */
        fun dropPendingSave(token: String) {
            pendingSaves.remove(token)
            prune()
        }

        /** Lock, log out or another account: nothing typed for the previous session stays in memory. */
        fun clearPendingSaves() = pendingSaves.clear()

        /** For tests. */
        internal fun pendingCount(): Int = pendingSaves.size
    }
}
