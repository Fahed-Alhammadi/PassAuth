package io.passauth.app.data

/** How a login's saved website is compared with the page: the choices, their names and an example each. */
object WebsiteMatching {
    val OPTIONS: List<Pair<UrlMatch, String>> = listOf(
        UrlMatch.Domain to "Base domain",
        UrlMatch.Host to "Host",
        UrlMatch.StartsWith to "Starts with",
        UrlMatch.Exact to "Exact",
        UrlMatch.Regex to "Regular expression",
        UrlMatch.Never to "Never",
    )

    /** Under a choice, for a login saved with the website example.com. */
    fun example(m: UrlMatch): String = when (m) {
        UrlMatch.Default -> "What's chosen under Settings → Autofill."
        UrlMatch.Domain -> "example.com also fits login.example.com and www.example.com. Best for most logins."
        UrlMatch.Host -> "login.example.com fits only login.example.com, not www.example.com."
        UrlMatch.StartsWith -> "https://example.com/app fits https://example.com/app/login."
        UrlMatch.Exact -> "https://example.com/login fits only that exact address."
        UrlMatch.Regex -> "^https://example\\.com/ fits every page of that site. For experts."
        UrlMatch.Never -> "This website is never offered."
    }

    /**
     * The address "Open website" opens for a saved website, or null when it isn't one: a missing
     * scheme means https, as when it is matched; patterns and `androidapp://` addresses never open.
     */
    fun openable(u: LoginUrl): String? {
        val text = u.url.trim()
        if (text.isEmpty() || u.match == UrlMatch.Regex) return null
        val scheme = UrlMatcher.parse(text)?.scheme ?: return null
        if (scheme != "http" && scheme != "https") return null
        return if (text.contains("://")) text else "https://$text"
    }
}
