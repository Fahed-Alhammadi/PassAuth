package io.passauth.app.ui

import io.passauth.app.ui.settings.AboutText
import org.junit.Assert.assertEquals
import org.junit.Test

/** Settings → About texts: the bundled 80-column files read as paragraphs on a phone. */
class AboutTextTest {
    @Test
    fun joinsWrappedLinesAndKeepsParagraphs() {
        val license = "MIT License\n\nPermission is hereby granted, free of charge,\nto any person.\n\nTHE SOFTWARE IS PROVIDED\n\"AS IS\".\n"
        assertEquals("MIT License\n\nPermission is hereby granted, free of charge, to any person.\n\nTHE SOFTWARE IS PROVIDED \"AS IS\".", AboutText.reflow(license))
    }

    @Test
    fun keepsHeadingsAboveIndentedTextAndListItems() {
        val notices = "EFF Large Wordlist\n  Used for passphrases\n  in the generator.\n\n• First change\n• Second change\n"
        assertEquals(
            "EFF Large Wordlist\nUsed for passphrases in the generator.\n\n• First change\n• Second change",
            AboutText.reflow(notices),
        )
    }

    @Test
    fun handlesWindowsLineEndings() {
        assertEquals("a b\n\nc", AboutText.reflow("a\r\nb\r\n\r\nc\r\n"))
    }
}
