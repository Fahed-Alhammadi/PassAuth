package io.passauth.app.autofill

import io.passauth.app.data.Entry
import io.passauth.app.data.Login
import io.passauth.app.data.LoginUrl
import io.passauth.app.data.UrlMatch
import io.passauth.app.data.UrlMatcher
import io.passauth.app.data.VaultData
import io.passauth.core.SavedUrl
import io.passauth.core.matchUrls
import java.util.Locale

/** Where a request comes from: a website (in a browser or verified WebView) or a native app. */
sealed interface FillTarget {
    /** Web content. Android reports only the scheme and domain, never the path. */
    data class Web(val scheme: String, val domain: String) : FillTarget {
        /** The page address used for matching: `scheme://domain/`. */
        val pageUrl: String get() = "$scheme://$domain/"
        val origin: String get() = UrlMatcher.parse(pageUrl)?.origin ?: "$scheme://$domain"
        val host: String get() = UrlMatcher.parse(pageUrl)?.hostname ?: domain
    }

    /**
     * A native app, matched by logins with the website `androidapp://<package>`, and by logins
     * saved for one of [linkedDomains]: base domains whose Digital Asset Links list this app with
     * its installed signing certificate (checked by the service, see [AppLinks]; empty until then).
     *
     * [page]: the website the app shows in a WebView, when that site doesn't vouch for the app. The
     * page may be anybody's (a link opened inside an honest app), so the app's logins are offered
     * on it only when it is one of the app's own websites ([ownPage]) or the login is also saved
     * for that website ([AutofillMatcher]), and nothing new is saved from any other page.
     */
    data class App(val packageName: String, val linkedDomains: Set<String> = emptySet(), val page: Web? = null) : FillTarget {
        val uri: String get() = "$ANDROID_APP_SCHEME$packageName"

        /** The base domain of [page]. */
        val pageBase: String? get() = page?.let { UrlMatcher.baseDomain(it.host).lowercase(Locale.ROOT) }

        /** The app's own screen, or a page (https) of a website that lists the app. */
        val ownPage: Boolean get() = page == null || (page.scheme == "https" && pageBase in linkedDomains)

        /** Why PassAuth keeps the app's logins off [page], for a message; null on the app's own page. */
        val foreignPage: String? get() = when {
            page == null || ownPage -> null
            page.scheme != "https" -> "${page.host} doesn't use a secure connection (https)."
            else -> "${page.host} isn't a verified website of this app."
        }
    }

    companion object {
        const val ANDROID_APP_SCHEME = "androidapp://"

        /**
         * Addresses under which hybrid apps show the pages packed in the app itself (Capacitor and
         * Cordova use "localhost", WebViewAssetLoader the reserved androidplatform.net name): never
         * a website, so such a page is the app's own screen.
         */
        fun isBundledPage(webDomain: String): Boolean {
            val host = webDomain.trim().trimEnd('.').lowercase(Locale.ROOT).substringBefore(':')
            return host == "localhost" || host.endsWith(".localhost") || host == "appassets.androidplatform.net"
        }

        /**
         * Decide what a request may be matched against:
         * - web content in a trusted browser, or in an app's WebView whose web domain
         *   lists the app in its Digital Asset Links ([webViewVerified]), matches by website;
         * - pages packed in an app ([isBundledPage]) are that app's own screens;
         * - any other web content in an app is that app showing somebody's page ([App.page]): its
         *   web domain proves nothing about the app, and the app nothing about the page;
         * - a browser without web content (its address bar, menus) gets nothing:
         *   the browser's package name is never used to match;
         * - any other app matches `androidapp://<package>`;
         * - PassAuth itself gets nothing.
         *
         * A missing web scheme is taken as https (Chrome and WebView report it; others may not).
         * Returns null when nothing may be filled.
         */
        fun resolve(
            packageName: String,
            webDomain: String?,
            webScheme: String?,
            trustedBrowser: Boolean,
            webViewVerified: Boolean,
            ownPackage: String,
        ): FillTarget? {
            if (packageName == ownPackage || packageName.isBlank()) return null
            val domain = webDomain?.trim()?.trimEnd('.')?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }
            if (domain != null) {
                val scheme = webScheme?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() } ?: "https"
                if (scheme != "http" && scheme != "https") return null
                if (UrlMatcher.parse("$scheme://$domain/") == null) return null
                if (trustedBrowser || webViewVerified) return Web(scheme, domain)
                return if (isBundledPage(domain)) App(packageName) else App(packageName, page = Web(scheme, domain))
            }
            if (trustedBrowser) return null
            return App(packageName)
        }
    }
}

/** Which logins may be offered for a [FillTarget], and what to save. */
object AutofillMatcher {
    /** Is [url] the `androidapp://` website of [packageName]? */
    fun isAppUrl(url: LoginUrl, packageName: String): Boolean {
        if (url.match == UrlMatch.Never || url.match == UrlMatch.Regex) return false
        val u = url.url.trim()
        return u.startsWith(FillTarget.ANDROID_APP_SCHEME, ignoreCase = true) &&
            u.substring(FillTarget.ANDROID_APP_SCHEME.length).trimEnd('/').equals(packageName, ignoreCase = true)
    }

    /**
     * Is [login] allowed for [target]? Web: a website matches the page (default match from
     * settings; the core never takes an `androidapp://` address for a website) and no website
     * would be an https → http downgrade (the extension's refusal). App: one of its websites is
     * `androidapp://<package>`, or a website of a domain verified for the app ([FillTarget.App.linkedDomains]);
     * while the app shows a page that isn't its own ([FillTarget.App.ownPage]), the login must also
     * be saved for that page's website. [allowRegex]: the login is in one of the user's own vaults
     * ([VaultData.isPersonal]), the only place its regular expressions count: anyone can share a
     * vault with the user and plant a slow or catch-all pattern.
     */
    fun matches(target: FillTarget, login: Login, defaultMatch: UrlMatch, allowRegex: Boolean): Boolean =
        matching(target, listOf(login), defaultMatch) { allowRegex }.isNotEmpty()

    /**
     * The indices of [logins] allowed for [target], in order. Websites are matched in one call
     * into the core for all of them; only logins that match are checked for a downgrade.
     */
    fun matching(target: FillTarget, logins: List<Login>, defaultMatch: UrlMatch, allowRegex: (Int) -> Boolean): List<Int> = when (target) {
        is FillTarget.App -> {
            val ownPage = target.ownPage
            val pageBase = target.pageBase
            logins.indices.filter { i ->
                val urls = logins[i].urls
                urls.any { isAppUrl(it, target.packageName) || AppLinks.isLinkedUrl(it, target.linkedDomains, UrlMatcher::baseDomain) } &&
                    (ownPage || urls.any { AppLinks.webBase(it, UrlMatcher::baseDomain) == pageBase }) &&
                    (target.page == null || urls.none { UrlMatcher.downgrade(target.page.pageUrl, it, defaultMatch) })
            }
        }
        is FillTarget.Web -> {
            val page = target.pageUrl
            val saved = logins.flatMapIndexed { i, l -> val allow = allowRegex(i); l.urls.map { SavedUrl(it.url, it.match.wire, allow) } }
            val hits = if (saved.isEmpty()) emptyList() else matchUrls(page, defaultMatch.wire, saved)
            var at = 0
            logins.indices.filter { i ->
                val urls = logins[i].urls
                val matched = (at until at + urls.size).any { hits[it] }
                at += urls.size
                matched && urls.none { UrlMatcher.downgrade(page, it, defaultMatch) }
            }
        }
    }

    /** The vault's logins for [target], keeping order (regular expressions only from the user's own vaults). */
    fun candidates(target: FillTarget, vault: VaultData, defaultMatch: UrlMatch): List<Entry> {
        val entries = vault.entries.filter { it.item.login != null }
        return matching(target, entries.map { it.item.login!! }, defaultMatch) { vault.isPersonal(entries[it]) }.map { entries[it] }
    }

    /**
     * May a new login be saved for [target], or its address added to one? Not from a page inside
     * an app that isn't one of the app's own websites: what was typed there belongs to neither.
     * Nor from Android's own screens: the phone's screen lock PIN is asked for there.
     */
    fun mayCreate(target: FillTarget): Boolean = target !is FillTarget.App || (target.ownPage && !systemScreen(target))

    /** One of Android's own screens: nothing typed there is a login, so nothing is saved, not even into a login that matches. */
    fun systemScreen(target: FillTarget): Boolean = target is FillTarget.App && target.packageName in SYSTEM_SCREENS

    /** Packages of Android's own screens (the screen lock in Settings, the lock screen, system dialogs). */
    private val SYSTEM_SCREENS = setOf("android", "com.android.settings", "com.android.systemui")

    /**
     * What to say after an unlock that brought no login to fill; null when there is nothing to
     * explain. [matched]: the vault has logins for the place, only not for this form.
     */
    fun nothingToFill(target: FillTarget, matched: Boolean, codeOnly: Boolean): String? {
        val here = if (target is FillTarget.App) "app" else "site"
        return when {
            matched -> if (codeOnly) "Your logins for this $here have no verification code in PassAuth." else null
            target is FillTarget.App && target.foreignPage != null -> "PassAuth has no login to fill here: ${target.foreignPage}"
            else -> "No logins in PassAuth match this $here."
        }
    }

    /** The never-save key: a website's base domain, or `androidapp://<package>`. */
    fun neverSaveKey(target: FillTarget): String = when (target) {
        is FillTarget.Web -> UrlMatcher.baseDomain(target.host)
        is FillTarget.App -> target.uri
    }

    /** The website stored on a new login: the page origin, or `androidapp://<package>`. */
    fun saveUrl(target: FillTarget): String = when (target) {
        is FillTarget.Web -> target.origin
        is FillTarget.App -> target.uri
    }

    /** Where a login lives, for the save rule: can it be edited, is it in the user's own vault, and the vault's name. */
    data class Place(val writable: Boolean, val personal: Boolean, val vault: String = "")

    /**
     * The matching logins of [target] as [SaveRule] candidates (id, name, login), keeping the
     * matcher's order. Regular expressions count only for logins in the user's own vaults
     * ([Place.personal]), so a shared vault can't make its logins candidates for every site.
     */
    fun <K> saveCandidates(
        target: FillTarget,
        logins: List<Triple<K, String, Login>>,
        defaultMatch: UrlMatch,
        place: (K) -> Place,
    ): List<SaveRule.Candidate<K>> {
        val places = logins.map { place(it.first) }
        return matching(target, logins.map { it.third }, defaultMatch) { places[it].personal }.map { i ->
            val (id, name, l) = logins[i]
            val p = places[i]
            SaveRule.Candidate(id, name, l.username, l.password, p.writable, p.personal, p.vault)
        }
    }
}
