package io.passauth.app.ui

import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.material3.SnackbarDuration
import androidx.compose.ui.unit.dp
import io.passauth.app.data.Item
import io.passauth.app.data.ItemKind
import io.passauth.app.data.LockManager
import io.passauth.app.data.Login
import io.passauth.app.data.LoginUrl
import io.passauth.app.data.ManifestState
import io.passauth.app.data.Role
import io.passauth.app.data.ServerErrors
import io.passauth.app.data.Settings
import io.passauth.app.data.Stored
import io.passauth.app.data.Trash
import io.passauth.app.data.Unreachable
import io.passauth.app.data.UrlMatch
import io.passauth.app.data.VaultInfo
import io.passauth.app.data.VaultTimeout
import io.passauth.app.data.WebsiteMatching
import io.passauth.app.data.setupText
import io.passauth.app.data.failedResponse
import io.passauth.app.ui.components.Announcer
import io.passauth.app.ui.components.LeaveGuard
import io.passauth.app.ui.components.PAGE_WIDTH
import io.passauth.app.ui.components.keyboardActions
import io.passauth.app.ui.components.pageSide
import io.passauth.app.ui.components.scrollsWhole
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.ConnectException
import java.net.UnknownHostException
import java.security.cert.CertificateException
import javax.net.ssl.SSLHandshakeException

/** The rules behind the screens that need no device. */
class ScreenRulesTest {
    @Test
    fun leavingAChangedFormAsksFirst() {
        val guard = LeaveGuard()
        var left = 0
        guard.leave { left++ }
        assertEquals("nothing typed: no question", 1, left)

        guard.changed = true
        guard.leave { left++ }
        assertEquals(1, left)
        assertNotNull(guard.asking)
        guard.keepEditing()
        assertNull(guard.asking)
        assertTrue(guard.changed)
        assertEquals(1, left)

        guard.leave { left++ }
        guard.discard()
        assertEquals(2, left)
        assertFalse(guard.changed)

        guard.changed = true
        guard.leave { left++ }
        guard.reset()
        assertNull("a locked form asks nothing", guard.asking)
    }

    @Test
    fun aFormStaysWhileItIsBeingSaved() {
        var told = 0
        val guard = LeaveGuard { told++ }
        var left = 0
        guard.changed = true
        guard.busy = true
        guard.leave { left++ }
        assertEquals("a failed save would find its text gone", 0, left)
        assertEquals(1, told)
        assertNull("nothing to discard while it is saved", guard.asking)
        guard.reset()
        guard.leave { left++ }
        assertEquals("saved: the way is free", 1, left)
    }

    @Test
    fun onlyImmediatelyLocksOnLeavingAndOnlyItGetsTheGrace() {
        assertEquals(0L, LockManager.lockAfterLeaving(VaultTimeout.Immediately, grace = -5))
        assertEquals(120_000L, LockManager.lockAfterLeaving(VaultTimeout.Immediately, grace = 120_000))
        // A file opened in another app must not lock a vault that stays open for 15 minutes after two.
        for (t in VaultTimeout.entries - VaultTimeout.Immediately) {
            assertNull(t.label, LockManager.lockAfterLeaving(t, grace = 120_000))
            assertNull(t.label, LockManager.lockAfterLeaving(t, grace = 0))
        }
    }

    @Test
    fun theKeyboardKeyKeepsItsOwnWorkWithoutAnAction() {
        assertSame(KeyboardActions.Default, keyboardActions(null))
        var ran = false
        assertNotNull(keyboardActions { ran = true }.onDone)
        assertFalse(ran)
    }

    @Test
    fun anErrorWithAReferenceStaysUntilClosed() {
        val withReference = ServerErrors.text(failedResponse(500, """{"error":"internal","message":"x","request_id":"abc-1"}""", null))
        assertTrue(withReference.contains("abc-1"))
        assertEquals(SnackbarDuration.Indefinite, warningDuration(withReference))
        assertEquals(SnackbarDuration.Long, warningDuration("You can only view items in this vault."))
    }

    @Test
    fun anErrorIsSaidAgainAfterItWentAway() {
        val a = Announcer()
        a.say("Wrong master password.")
        a.clear("Something else")
        assertEquals("Wrong master password.", a.text)
        a.clear("Wrong master password.")
        assertEquals("", a.text)
    }

    @Test
    fun controlsThatAreOffSayWhy() {
        assertNull(ServerFeatureText.reason(true, "missing"))
        assertEquals("missing", ServerFeatureText.reason(false, "missing"))
        assertEquals(ServerFeatureText.UNKNOWN, ServerFeatureText.reason(null, "missing"))
        assertNull(ServerFeatureText.addFile(offered = true, canWrite = true))
        assertEquals(ServerFeatureText.ATTACHMENTS, ServerFeatureText.addFile(offered = false, canWrite = true))
        assertEquals(ServerFeatureText.VIEW_ONLY, ServerFeatureText.addFile(offered = true, canWrite = false))
        assertFalse(ServerFeatureText.securityKeys(true).contains("another method"))
        assertFalse("nothing is claimed while unknown", ServerFeatureText.securityKeys(null).contains("another method"))
        assertTrue(ServerFeatureText.securityKeys(false).contains(ServerFeatureText.SECURITY_KEY_PAGE))
    }

    @Test
    fun filtersCountAndForgetAVaultThatIsGone() {
        val f = io.passauth.app.ui.vault.ListFilter(kind = ItemKind.Card, favorites = true, vaultId = "family")
        assertEquals(3, f.count)
        assertTrue(f.active)
        assertEquals("the search is not a filter", 0, io.passauth.app.ui.vault.ListFilter(query = "x").count)
        assertEquals(f, f.within(listOf(VaultInfo("family", "Family", Role.Read))))
        assertNull(f.within(listOf(VaultInfo("own", "Mine", Role.Owner))).vaultId)
        assertEquals(2, f.within(emptyList()).count)
    }

    @Test
    fun aWebsiteWithoutASchemeOpensOverHttps() {
        fun open(url: String, match: UrlMatch = UrlMatch.Default) = WebsiteMatching.openable(LoginUrl(url, match))
        assertEquals("https://github.com", open("github.com"))
        assertEquals("https://example.com/login?a=1", open("https://example.com/login?a=1"))
        assertEquals("http://nas.local:8080", open("http://nas.local:8080"))
        assertNull(open("androidapp://com.example.app"))
        assertNull(open("^https://example\\.com/", UrlMatch.Regex))
        assertNull(open("javascript://example.com/%0aalert(1)"))
        assertNull(open(""))
        // The list opens the same address as the item page.
        val item = Item(name = "GitHub", login = Login(urls = listOf(LoginUrl("androidapp://x"), LoginUrl("github.com"))))
        assertEquals("https://github.com", item.login!!.urls.firstNotNullOfOrNull(WebsiteMatching::openable))
    }

    @Test
    fun everyMatchHasANameAndAnExample() {
        assertEquals(UrlMatch.entries.toSet() - UrlMatch.Default, WebsiteMatching.OPTIONS.map { it.first }.toSet())
        UrlMatch.entries.forEach { assertTrue(WebsiteMatching.example(it).isNotEmpty()) }
    }

    @Test
    fun theTrashSaysWhenItIsEmptied() {
        val plain = listOf(VaultInfo("a", "A", Role.Owner))
        val watched = listOf(VaultInfo("a", "A", Role.Owner, manifest = ManifestState.Ok))
        assertTrue(Trash.rule(0, plain).contains("until you"))
        // The server hasn't said, and an older one never does although it may empty its trash: no promise.
        assertEquals("Your server decides how long items stay in the trash.", Trash.rule(null, plain))
        assertEquals("Items are deleted forever after about 30 days in the trash.", Trash.rule(30, watched))
        assertEquals("Items are deleted forever after about 1 day in the trash.", Trash.rule(1, plain))
        assertEquals("the apps watch an item for a week first", "Items are deleted forever after about 7 days in the trash.", Trash.rule(1, watched))
    }

    @Test
    fun theSetupPageTellsFailuresApart() {
        assertEquals(Unreachable.UnknownHost, Unreachable.of(UnknownHostException("x")))
        assertEquals(Unreachable.Certificate, Unreachable.of(SSLHandshakeException("x").apply { initCause(CertificateException("y")) }))
        assertEquals(Unreachable.Other, Unreachable.of(ConnectException("x")))
        assertEquals(Unreachable.Other, Unreachable.of(IOException("x")))
        val texts = Unreachable.entries.map { it.setupText(online = true) }
        assertEquals(texts.size, texts.toSet().size)
        assertTrue(Unreachable.UnknownHost.setupText(online = false).contains("not connected"))
        assertEquals("No PassAuth server answered at that address.", (null as Unreachable?).setupText(online = true))
    }

    @Test
    fun storedDataOfEarlierVersionsStillReads() {
        val json = Json { ignoreUnknownKeys = true }
        val old = json.decodeFromString<Stored>("""{"settings":{"vaultTimeout":"5","timeoutAction":"logout","defaultMatch":"host"},"onboarding":{"pushOfferDismissed":true},"accounts":{"a":{"server":"https://s"}}}""")
        assertEquals(UrlMatch.Host, old.settings.defaultMatch)
        assertEquals(Settings().generator, old.settings.generator)
        assertNull(old.accounts.getValue("a").trashDays)
        val kept = old.copy(settings = old.settings.copy(generator = old.settings.generator.copy(length = 16, symbols = false)))
        assertEquals(kept, json.decodeFromString<Stored>(json.encodeToString(Stored.serializer(), kept)))
    }

    @Test
    fun pagesStayReadableOnWideScreens() {
        assertEquals(16.dp, pageSide(360.dp, 16.dp))
        assertEquals(16.dp, pageSide(PAGE_WIDTH, 16.dp))
        assertEquals(16.dp + (1280.dp - PAGE_WIDTH) / 2, pageSide(1280.dp, 16.dp))
    }

    /** A phone held sideways with its keyboard open: a sheet's pinned bar and buttons left no room for the master password. */
    @Test
    fun aSheetScrollsAsAWholeWhenTheKeyboardLeavesLittleRoom() {
        assertTrue(scrollsWhole(120.dp))
        // Upright with the keyboard, also on a small phone, and sideways without it: the buttons stay in place.
        assertFalse(scrollsWhole(530.dp))
        assertFalse(scrollsWhole(336.dp))
        assertFalse(scrollsWhole(340.dp))
    }

    /** A key broken inside a group was easy to copy down wrong; the shown key opens the same account. */
    @Test
    fun aSecretKeyIsOnlyBrokenBetweenItsGroups() {
        val key = "PA1-IXA3JQ-7A3SEJ-USCPZ4-YLBQZL-QM"
        assertEquals(key, io.passauth.app.ui.components.secretKeyLines(key, large = false))
        val two = io.passauth.app.ui.components.secretKeyLines(key, large = true)
        assertEquals("PA1-IXA3JQ-7A3SEJ-\nUSCPZ4-YLBQZL-QM", two)
        assertEquals(key, two.replace("\n", ""))
    }
}
