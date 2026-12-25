package io.passauth.app.data

/**
 * What the app does and says when the server's answer to a new Secret Key doesn't arrive (ARCHITECTURE "New
 * Secret Keys"; the web vault's `pending-key.ts`, the iOS `PendingSecretKey`). The key itself is kept in
 * [Stored.pendingSecretKeys]. Pure, unit-tested in NewSecretKeysTest.
 */
object NewSecretKeys {
    const val KEY_UNCONFIRMED =
        "Your server didn't answer, so it isn't clear whether your Secret Key was turned on. PassAuth kept the new key and shows it here as soon as your server confirms it."
    const val ACCOUNT_UNCONFIRMED_WITH_KEY =
        "Your server didn't answer, so it isn't clear whether your account was made. Try signing in: PassAuth kept your new Secret Key and shows it once you're in."
    const val ACCOUNT_UNCONFIRMED = "Your server didn't answer, so it isn't clear whether your account was made. Try signing in."

    /** The server itself said no. Anything else (no answer, a proxy's, one that can't be read) may follow a change that was made. */
    fun refused(e: Throwable): Boolean =
        e is ApiException && e.status in 400..499 && e.status != 408 && !e.isRateLimited && !e.hasCode("not_passauth")

    /**
     * The answer to the last sign-up request proves that no account was made. There is no session to compare with, and a
     * request that was sent twice (its first answer lost on the way) finds its registration used up: `expired` proves nothing.
     */
    fun signUpRefused(e: Throwable): Boolean = refused(e) && !(e as ApiException).hasCode("expired") && !e.hasCode("error")
}
