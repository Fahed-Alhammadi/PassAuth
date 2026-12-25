package io.passauth.app.credentials

import io.passauth.app.autofill.AutofillMatcher
import io.passauth.app.autofill.FillTarget
import io.passauth.app.data.Login
import io.passauth.app.data.LoginUrl
import io.passauth.app.data.UrlMatch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CredentialRequestsTest {
    @Test
    fun aPasswordRequestKeepsTheWebsitesPort() {
        val target = PassAuthCredentialService.webTarget("https://nas.example.com:8443")!!
        assertEquals("https://nas.example.com:8443", AutofillMatcher.saveUrl(target))
        val login = Login(username = "me", password = "pw", urls = listOf(LoginUrl("https://nas.example.com:8443", UrlMatch.Host)))
        assertTrue(AutofillMatcher.matches(target, login, UrlMatch.Domain, allowRegex = true))
        assertEquals(FillTarget.Web("https", "example.com"), PassAuthCredentialService.webTarget("https://example.com/"))
        assertNull(PassAuthCredentialService.webTarget("not an origin"))
    }

    private var clock = 5_000L
    private val grant = UnlockGrant { clock }
    private val app = UnlockGrant.callerKey("com.example.app", listOf("AA", "BB"), null)

    @Test
    fun anUnlockCountsOnceForTheSameCallerAndAccount() {
        assertFalse(grant.use("me", app))
        grant.remember("me", app)
        assertFalse("another app", grant.use("me", UnlockGrant.callerKey("com.other.app", listOf("AA", "BB"), null)))
        assertFalse("another signature", grant.use("me", UnlockGrant.callerKey("com.example.app", listOf("CC"), null)))
        assertFalse("another website", grant.use("me", UnlockGrant.callerKey("com.example.app", listOf("AA", "BB"), "https://example.com")))
        assertFalse("another account", grant.use("other", app))
        assertTrue(grant.use("me", UnlockGrant.callerKey("com.example.app", listOf("BB", "AA"), null)))
        assertFalse("used", grant.use("me", app))
    }

    @Test
    fun anUnlockEndsAfterAMinuteOrWhenLocked() {
        grant.remember("me", app)
        clock += UnlockGrant.VALID_MS + 1
        assertFalse(grant.use("me", app))
        grant.remember("me", app)
        grant.clear()
        assertFalse(grant.use("me", app))
    }
}
