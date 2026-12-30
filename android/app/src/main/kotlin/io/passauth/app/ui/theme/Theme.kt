package io.passauth.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.unit.dp
import io.passauth.app.data.ThemeMode

/** Brand colours from assets/passauth-logo.svg and the web vault's CSS tokens (web/src/styles/app.css). */
object Brand {
    val Navy = Color(0xFF082052)
    val Blue = Color(0xFF0866ED)
    val Cyan = Color(0xFF23D5F4)
}

/**
 * Settings row tiles (white symbol on a coloured rounded square, the same tones as the iOS app): fixed, deep
 * tones in light and dark mode so the white symbol keeps ≥3:1 contrast.
 */
object TileColors {
    val Blue = Color(0xFF0866ED)
    val Green = Color(0xFF248A3D)
    val Teal = Color(0xFF12869C)
    val Orange = Color(0xFFD96C00)
    val Red = Color(0xFFD7302A)
    val Indigo = Color(0xFF5856D6)
    val Purple = Color(0xFF9A45C9)
    val Pink = Color(0xFFD62D5A)
    val Gray = Color(0xFF7C7C82)
}

/** The spacing scale every screen uses (4 / 8 / 12 / 16 / 24 / 32). */
object Space {
    val xs = 4.dp
    val s = 8.dp
    val m = 12.dp
    val l = 16.dp
    val xl = 24.dp
}

/** Corner radii: 12 for controls (text boxes, tiles, notices, menus), 16 for grouped cards, 26 for sheets, dialogs and the bottom bar. */
object Radius {
    val control = 12.dp
    val card = 16.dp
    val sheet = 26.dp
}

// Material components pick their corners from here. Buttons keep Material's full rounding.
private val PassAuthShapes = Shapes(
    extraSmall = RoundedCornerShape(Radius.control),
    small = RoundedCornerShape(Radius.control),
    medium = RoundedCornerShape(Radius.card),
    large = RoundedCornerShape(Radius.sheet),
    extraLarge = RoundedCornerShape(Radius.sheet),
)

/** Extra tokens Material 3 has no slot for. */
@Immutable
data class PassAuthColors(
    /** The field of colour behind every page; null: the plain page colour (high contrast). */
    val field: ColorField?,
    /** Filled buttons, switches and sliders: the brand blue in both modes, with [onFill] on it. */
    val fill: Color,
    val onFill: Color,
    /** A clear panel on the field (grouped cards, text boxes, outlined buttons), and its edge. */
    val card: Color,
    val edge: Color,
    /** The navigation bar and other bars at the bottom: solid, a page ends behind their rounded corners. */
    val bar: Color,
    val muted: Color,
    val line: Color,
    val ok: Color,
    val okSoft: Color,
    val warn: Color,
    /** Floating surfaces (sheets, prompts over other apps): solid, so nothing behind them mixes with their text. */
    val sheet: Color,
    /** A grouped card on a sheet, and its hairline. */
    val sheetCard: Color,
    val sheetLine: Color,
    /** Behind a sheet. */
    val scrim: Color,
    /** Letter and symbol tiles on the page or a sheet (on a card they use surfaceVariant). */
    val tile: Color,
    /** The countdown of a verification code, start to end. */
    val ring: List<Color>,
)

// The approved design of 2026-12-30: clear panels on a soft field of colour, the PassAuth blue as the only
// accent. `primary` is the accent for text, symbols and marks (deeper in light mode, lighter in dark mode, so it
// reads on the field too); filled controls use [PassAuthColors.fill]. ThemeContrastTest measures every pair on
// the whole field: text at least 4.5:1, control borders 3:1.
private val LightCard = Color.White.copy(alpha = 0.72f)
private val LightSoft = Color(0xFF0866ED).copy(alpha = 0.12f).compositeOver(LightCard)

internal val LightScheme = lightColorScheme(
    primary = Color(0xFF0650C4),
    onPrimary = Color.White,
    primaryContainer = LightSoft,
    onPrimaryContainer = Color(0xFF0650C4),
    // Selected states (navigation bar, segmented buttons) use the accent, as in the web vault.
    secondary = Color(0xFF0650C4),
    onSecondary = Color.White,
    secondaryContainer = LightSoft,
    onSecondaryContainer = Color(0xFF0650C4),
    tertiary = Color(0xFF0650C4),
    onTertiary = Color.White,
    tertiaryContainer = LightSoft,
    onTertiaryContainer = Color(0xFF0650C4),
    background = Color(0xFFEAF1FC),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFBFCFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFF18346E).copy(alpha = 0.07f),
    onSurfaceVariant = Color(0xFF3D4A64),
    surfaceTint = Color(0xFF0866ED),
    // Solid: menus, dialogs and the refresh mark.
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(0xFFFBFCFF),
    surfaceContainer = Color(0xFFFBFCFF),
    surfaceContainerHigh = Color(0xFFFBFCFF),
    surfaceContainerHighest = Color(0xFFE3EAF6),
    inverseSurface = Color(0xFF0F172A),
    inverseOnSurface = Color(0xFFEAF1FC),
    inversePrimary = Color(0xFF8CC0FF),
    // Both are borders of controls (3:1); dividers use PassAuthColors.line.
    outline = Color(0xFF66728A),
    outlineVariant = Color(0xFF66728A),
    error = Color(0xFFAB2018),
    onError = Color.White,
    errorContainer = Color(0xFFB3261E).copy(alpha = 0.10f).compositeOver(LightCard),
    onErrorContainer = Color(0xFFAB2018),
)

private val DarkCard = Color(0xFF1E2A46).copy(alpha = 0.60f)
private val DarkSoft = Color(0xFF3D8BFF).copy(alpha = 0.20f).compositeOver(DarkCard)

internal val DarkScheme = darkColorScheme(
    primary = Color(0xFF8CC0FF),
    // Dark text on the light accent (badges, check marks); on the blue of filled buttons the text is white (5.1:1).
    onPrimary = Color(0xFF0A1120),
    primaryContainer = DarkSoft,
    onPrimaryContainer = Color(0xFF8CC0FF),
    secondary = Color(0xFF8CC0FF),
    onSecondary = Color(0xFF0A1120),
    secondaryContainer = DarkSoft,
    onSecondaryContainer = Color(0xFF8CC0FF),
    tertiary = Color(0xFF8CC0FF),
    onTertiary = Color(0xFF0A1120),
    tertiaryContainer = DarkSoft,
    onTertiaryContainer = Color(0xFF8CC0FF),
    background = Color(0xFF090E1C),
    onBackground = Color(0xFFF8FAFC),
    surface = Color(0xFF121A2D),
    onSurface = Color(0xFFF8FAFC),
    surfaceVariant = Color(0xFFA0BEFF).copy(alpha = 0.10f),
    onSurfaceVariant = Color(0xFFB9C5D9),
    surfaceTint = Color(0xFF3D8BFF),
    surfaceContainerLowest = Color(0xFF0D1424),
    surfaceContainerLow = Color(0xFF121A2D),
    surfaceContainer = Color(0xFF18223A),
    surfaceContainerHigh = Color(0xFF18223A),
    surfaceContainerHighest = Color(0xFF2A3654),
    inverseSurface = Color(0xFFF8FAFC),
    inverseOnSurface = Color(0xFF090E1C),
    inversePrimary = Color(0xFF0650C4),
    outline = Color(0xFF8391AD),
    outlineVariant = Color(0xFF8391AD),
    error = Color(0xFFFF9A92),
    onError = Color(0xFF0A1120),
    errorContainer = Color(0xFFFF786E).copy(alpha = 0.14f).compositeOver(DarkCard),
    onErrorContainer = Color(0xFFFF9A92),
)

internal val LightExtra = PassAuthColors(
    field = ColorField(
        base = Color(0xFFEAF1FC),
        glows = listOf(
            Glow(0.08f, 0.04f, 0.52f, 0.52f, 0.72f, Color(0xFFB4D6FF)),
            Glow(0.96f, 0.02f, 0.48f, 0.50f, 0.72f, Color(0xFFCDD3FF)),
            Glow(0.92f, 0.98f, 0.52f, 0.52f, 0.72f, Color(0xFFB2E6F2)),
            Glow(0.14f, 1.00f, 0.50f, 0.48f, 0.72f, Color(0xFFC2D8FF)),
        ),
    ),
    fill = Brand.Blue, onFill = Color.White,
    card = LightCard, edge = Color.White.copy(alpha = 0.95f), bar = Color(0xFFFBFCFF),
    muted = Color(0xFF4A5873), line = Color(0xFF18346E).copy(alpha = 0.13f),
    ok = Color(0xFF1B642E), okSoft = Color(0xFF1F7A35).copy(alpha = 0.14f).compositeOver(LightCard), warn = Color(0xFF7D4A00),
    sheet = Color(0xFFF1F5FD), sheetCard = Color.White, sheetLine = Color(0xFFD9E0EC),
    scrim = Color(0x66000000), tile = Color(0xFF18346E).copy(alpha = 0.09f).compositeOver(LightCard),
    ring = listOf(Color(0xFF0891C7), Color(0xFF0866ED), Color(0xFF082052)),
)

internal val DarkExtra = PassAuthColors(
    field = ColorField(
        base = Color(0xFF090E1C),
        glows = listOf(
            Glow(0.12f, 0.06f, 0.58f, 0.50f, 0.68f, Color(0xFF0866ED).copy(alpha = 0.30f)),
            Glow(0.90f, 0.10f, 0.52f, 0.48f, 0.66f, Color(0xFF5C64F0).copy(alpha = 0.26f)),
            Glow(0.78f, 0.96f, 0.52f, 0.48f, 0.68f, Color(0xFF23AAC8).copy(alpha = 0.20f)),
            Glow(0.14f, 0.98f, 0.46f, 0.44f, 0.68f, Color(0xFF1450DC).copy(alpha = 0.22f)),
        ),
    ),
    fill = Brand.Blue, onFill = Color.White,
    card = DarkCard, edge = Color.White.copy(alpha = 0.13f), bar = Color(0xFF10182C),
    muted = Color(0xFFA6B3C9), line = Color.White.copy(alpha = 0.11f),
    ok = Color(0xFF5FE07A), okSoft = Color(0xFF4CD964).copy(alpha = 0.16f).compositeOver(DarkCard), warn = Color(0xFFFFC061),
    sheet = Color(0xFF121A2D), sheetCard = Color(0xFF1E2A46), sheetLine = Color(0xFF36415B),
    scrim = Color(0x99000000), tile = Color(0xFFA0BEFF).copy(alpha = 0.12f).compositeOver(DarkCard),
    ring = listOf(Color(0xFF23D5F4), Color(0xFF3D8BFF), Color(0xFF0866ED)),
)

/** For people who ask Android for more contrast: solid panels with a clear border on a plain page. */
internal fun PassAuthColors.highContrast(scheme: ColorScheme) = copy(
    field = null, card = scheme.surface, bar = scheme.surface, edge = scheme.outline, line = scheme.outline,
    sheetLine = scheme.outline, muted = scheme.onSurfaceVariant,
)

val LocalPassAuthColors = staticCompositionLocalOf { LightExtra }

object PassAuthTheme {
    val colors: PassAuthColors @Composable get() = LocalPassAuthColors.current
}

@Composable
fun isDark(mode: ThemeMode) = when (mode) {
    ThemeMode.System -> isSystemInDarkTheme()
    ThemeMode.Light -> false
    ThemeMode.Dark -> true
}

@Composable
fun PassAuthTheme(mode: ThemeMode, content: @Composable () -> Unit) {
    val dark = isDark(mode)
    val scheme: ColorScheme = if (dark) DarkScheme else LightScheme
    val more = moreContrast()
    val colors = remember(dark, more) { (if (dark) DarkExtra else LightExtra).let { if (more) it.highContrast(scheme) else it } }
    CompositionLocalProvider(LocalPassAuthColors provides colors) {
        MaterialTheme(colorScheme = scheme, typography = Typography(), shapes = PassAuthShapes, content = content)
    }
}
