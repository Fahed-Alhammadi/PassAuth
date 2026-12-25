package io.passauth.app.data

/** Android calls a device with at least this much width in every position a tablet. */
fun isTablet(smallestWidthDp: Int): Boolean = smallestWidthDp >= 600

/** This device in a sentence ("on this phone", "on this tablet"). */
fun deviceWord(tablet: Boolean): String = if (tablet) "tablet" else "phone"

/** Changing the email address: there is no form in this app, so the account page says where it is. */
object EmailChangeText {
    const val WHERE = "To change your email address, use the web vault."

    /** The web vault's account page on [server]. */
    fun page(server: String): String = server.trimEnd('/') + "/settings/account"
}

/** The Secret Key in the sign-out question. */
object ForgetKeyText {
    fun choice(tablet: Boolean) = "Also forget the Secret Key on this ${deviceWord(tablet)}"
    const val HELP = "You'll need your Emergency Kit to sign in here again."

    /** A new Secret Key nobody confirmed as saved ([ForgetKey.Unsaved]). */
    fun unsaved(tablet: Boolean) =
        "You haven't confirmed that you saved your new Secret Key, so it stays on this ${deviceWord(tablet)}. Save it before you delete the app."
}
