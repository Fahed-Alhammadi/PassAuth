package io.passauth.app.ui.components

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FingerprintLinesTest {
    private val fp = "AB2C-3DEF-4GHI-5JKL-6MNO-7PQR"

    @Test
    fun aLineEndsAfterADash() {
        assertEquals("fits: as it is", fp, fingerprintLines(fp, 29))
        assertEquals("AB2C-3DEF-4GHI-5JKL-6MNO-\n7PQR", fingerprintLines(fp, 28))
        // 19 characters (200% text on a phone): the dash after the fourth group would begin the next line.
        assertEquals("AB2C-3DEF-4GHI-\n5JKL-6MNO-7PQR", fingerprintLines(fp, 19))
        for (chars in 0..40) {
            val lines = fingerprintLines(fp, chars)
            assertEquals(fp, lines.replace("\n", ""))
            assertTrue("$chars", lines.lines().none { it.startsWith("-") } && lines.lines().dropLast(1).all { it.endsWith("-") })
        }
    }
}
