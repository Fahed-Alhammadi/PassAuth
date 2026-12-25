package io.passauth.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScreenGraceTest {
    private var clock = 10_000L
    private val grace = ScreenGrace { clock }

    @Test
    fun theVaultStaysOpenOnlyForTheTimeGiven() {
        grace.expect(60_000)
        clock += 1_000
        assertEquals(59_000L, grace.leave())
        assertFalse(grace.over())
        // The phone slept: no timer ran, the time is up all the same.
        clock += 59_000
        assertTrue(grace.over())
        grace.back()
        assertFalse(grace.over())
    }

    @Test
    fun leavingWithoutASystemScreenGetsNoTime() {
        assertTrue(grace.leave() <= 0)
        assertFalse(grace.over())
        // An expectation is used up by coming back.
        grace.expect(60_000)
        grace.back()
        assertTrue(grace.leave() <= 0)
        // On the screen the time doesn't run out.
        grace.expect(60_000)
        clock += 60_000
        assertFalse(grace.over())
    }

    @Test
    fun theTimeAwayLocksOnlyWithImmediately() {
        grace.expect(120_000)
        grace.leave()
        clock += 121_000
        assertTrue(LockManager.awayTooLong(VaultTimeout.Immediately, grace))
        // A file read in another app for longer than the grace: every other setting keeps its own time.
        for (t in VaultTimeout.entries - VaultTimeout.Immediately) {
            assertFalse(t.label, LockManager.awayTooLong(t, grace))
        }
    }
}
