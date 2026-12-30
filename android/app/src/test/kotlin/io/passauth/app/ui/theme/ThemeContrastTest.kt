package io.passauth.app.ui.theme

import androidx.compose.material3.ColorScheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.luminance
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.hypot

/** Every text and control border is measured on the whole field of colour, so on its strongest part too. */
class ThemeContrastTest {
    private fun contrast(a: Color, b: Color): Float {
        val (x, y) = a.luminance() to b.luminance()
        return (maxOf(x, y) + 0.05f) / (minOf(x, y) + 0.05f)
    }

    /** The field's colours on a grid of points, computed as [ColorField] is painted. */
    private fun ColorField.colors(): List<Color> = (0..40).flatMap { i -> (0..40).map { j -> at(i / 40f, j / 40f) } }

    private fun ColorField.at(x: Float, y: Float): Color = glows.asReversed().fold(base) { under, g ->
        val d = hypot((x - g.x) / (g.radiusX * g.end), (y - g.y) / (g.radiusY * g.end))
        if (d >= 1f) under else g.color.copy(alpha = g.color.alpha * (1 - d)).compositeOver(under)
    }

    private fun check(least: Float, ink: Color, under: List<Color>, what: String) {
        val worst = under.minOf { contrast(ink, it) }
        assertTrue("$what: $worst", worst >= least)
    }

    private fun checkMode(name: String, s: ColorScheme, c: PassAuthColors) {
        val field = c.field?.colors() ?: listOf(s.background)
        fun List<Color>.with(panel: Color) = map { panel.compositeOver(it) }
        val card = field.with(c.card)
        val sheetCard = listOf(c.sheetCard)
        val inks = mapOf("text" to s.onSurface, "second" to s.onSurfaceVariant, "muted" to c.muted, "accent" to s.primary, "ok" to c.ok, "warn" to c.warn, "error" to s.error)
        val grounds = mapOf("field" to field, "card" to card, "bar" to field.with(c.bar), "sheet" to listOf(c.sheet), "sheet card" to sheetCard, "menu" to listOf(s.surfaceContainer), "dialog" to listOf(s.surfaceContainerHigh))
        for ((ground, under) in grounds) {
            for ((ink, color) in inks) check(4.5f, color, under, "$name $ink on $ground")
            check(3f, s.outline, under, "$name control border on $ground")
            check(3f, s.outlineVariant, under, "$name chip border on $ground")
        }
        // Notices, chips and tiles, wherever they stand.
        for ((ground, under) in mapOf("field" to field, "card" to card, "sheet" to listOf(c.sheet), "sheet card" to sheetCard)) {
            check(4.5f, s.onPrimaryContainer, under.with(s.primaryContainer), "$name notice on $ground")
            check(4.5f, s.onSecondaryContainer, under.with(s.secondaryContainer), "$name selected on $ground")
            check(4.5f, s.onErrorContainer, under.with(s.errorContainer), "$name error notice on $ground")
            check(4.5f, c.ok, under.with(c.okSoft), "$name ok chip on $ground")
            check(4.5f, s.onSurfaceVariant, under.with(s.surfaceVariant), "$name quiet chip on $ground")
            // On the page itself tiles use `tile`.
            if (ground != "field") check(4.5f, s.primary, under.with(s.surfaceVariant), "$name letter tile on $ground")
            check(4.5f, s.primary, under.with(c.tile), "$name tile on $ground")
        }
        // The counts beside a heading of Password health.
        for (tone in listOf(c.muted, c.ok, c.warn, s.error)) check(4.5f, tone, field.with(tone.copy(alpha = 0.14f).compositeOver(c.card)), "$name count")
        check(4.5f, c.onFill, listOf(c.fill), "$name filled button")
        check(4.5f, s.onPrimary, listOf(s.primary), "$name badge")
        check(4.5f, s.onError, listOf(s.error), "$name danger button")
        check(4.5f, s.inverseOnSurface, listOf(s.inverseSurface), "$name notice bar")
        check(4.5f, s.inversePrimary, listOf(s.inverseSurface), "$name notice bar action")
    }

    @Test
    fun lightMode() = checkMode("light", LightScheme, LightExtra)

    @Test
    fun darkMode() = checkMode("dark", DarkScheme, DarkExtra)

    @Test
    fun highContrastHasSolidPanelsAndClearEdges() {
        for ((s, normal) in listOf(LightScheme to LightExtra, DarkScheme to DarkExtra)) {
            val c = normal.highContrast(s)
            checkMode("high contrast", s, c)
            assertTrue(c.field == null && c.card.alpha == 1f && c.bar.alpha == 1f)
            assertTrue(contrast(c.edge, s.background) >= 3f && contrast(c.line, c.card) >= 3f)
        }
    }
}
