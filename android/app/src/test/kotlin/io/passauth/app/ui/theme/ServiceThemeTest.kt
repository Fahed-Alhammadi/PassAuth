package io.passauth.app.ui.theme

import org.junit.Assert.assertEquals
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/** The sheets over other apps (autofill, passkeys) run to the edges of the screen, without a strip of Android's or the theme's own. */
class ServiceThemeTest {
    private val items: Map<String, String> = DocumentBuilderFactory.newInstance().newDocumentBuilder()
        .parse(File("src/main/res/values/themes.xml")).getElementsByTagName("style").let { s -> (0 until s.length).map { s.item(it) as Element } }
        .single { it.getAttribute("name") == "Theme.PassAuth.Service" }
        .getElementsByTagName("item").let { i -> (0 until i.length).map { i.item(it) as Element } }
        .associate { it.getAttribute("name") to it.textContent.trim() }

    @Test
    fun noStripBehindTheNavigationButtons() = assertEquals("false", items["android:enforceNavigationBarContrast"])

    /** Android 14 still paints the bars in the theme's colours: grey above the app underneath, black below the sheet. */
    @Test
    fun theBarsHaveNoColourOfTheirOwn() {
        assertEquals("@android:color/transparent", items["android:statusBarColor"])
        assertEquals("@android:color/transparent", items["android:navigationBarColor"])
    }
}
