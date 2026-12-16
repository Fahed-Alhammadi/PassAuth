package io.passauth.app.data

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Product review 2026-12-15: an account switch while sign-out waits for the server (push unregistration) must not
 * make the rest of the sign-out act on the account switched to.
 */
class SignOutTest {
    @Test
    fun aSwitchDuringSignOutSignsOutOnlyTheFirstAccount() = runBlocking {
        var active = "A"
        val unregistered = mutableListOf<List<String>>()
        val signedOut = mutableListOf<String>()
        signOutAccount(
            activeId = { active },
            beforeSignOut = { ids ->
                unregistered += ids
                active = "B" // the user switches to B while A's server is asked
            },
            signOut = { id -> signedOut += id },
        )
        assertEquals(listOf(listOf("A")), unregistered)
        assertEquals(listOf("A"), signedOut)
        assertEquals("B", active)
    }

    @Test
    fun aFailedPushStepStillSignsOut() = runBlocking {
        val signedOut = mutableListOf<String>()
        signOutAccount({ "A" }, { error("server unreachable") }) { signedOut += it }
        assertEquals(listOf("A"), signedOut)
    }

    @Test
    fun noActiveAccountDoesNothing() = runBlocking {
        var called = false
        signOutAccount({ "" }, { called = true }) { called = true }
        assertTrue(!called)
    }
}
