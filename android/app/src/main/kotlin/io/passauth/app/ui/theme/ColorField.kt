package io.passauth.app.ui.theme

import android.app.UiModeManager
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.Shader
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import androidx.compose.foundation.background
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.IntSize
import androidx.lifecycle.compose.LifecycleResumeEffect
import kotlin.math.roundToInt

/** One soft light of a [ColorField]: centre and radii as parts of the page's width and height, gone at [end] of the radius. */
@Immutable
data class Glow(val x: Float, val y: Float, val radiusX: Float, val radiusY: Float, val end: Float, val color: Color)

/** The still field of colour behind every page: [glows] (the first on top) on [base]. */
@Immutable
data class ColorField(val base: Color, val glows: List<Glow>)

/** The field is this much smaller in memory than on screen: it has no detail to lose. */
private const val SHRINK = 4

private fun ColorField.bitmap(width: Int, height: Int): Bitmap {
    val w = (width / SHRINK).coerceAtLeast(1)
    val h = (height / SHRINK).coerceAtLeast(1)
    val bitmap = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
    val canvas = Canvas(bitmap)
    canvas.drawColor(base.toArgb())
    // Dithered: no visible steps in the dark field.
    val paint = Paint(Paint.DITHER_FLAG)
    for (g in glows.asReversed()) {
        paint.shader = RadialGradient(0f, 0f, 1f, g.color.toArgb(), g.color.copy(alpha = 0f).toArgb(), Shader.TileMode.CLAMP).apply {
            setLocalMatrix(Matrix().apply {
                setScale(g.radiusX * g.end * w, g.radiusY * g.end * h)
                postTranslate(g.x * w, g.y * h)
            })
        }
        canvas.drawRect(0f, 0f, w.toFloat(), h.toFloat(), paint)
    }
    return bitmap
}

/**
 * The page's background, once at the root of the app: the pages, bars and panels on it are see-through. Painted
 * into one small picture when the size or the theme changes; a frame while scrolling only draws that picture.
 */
@Composable
fun Modifier.pageField(): Modifier {
    val field = PassAuthTheme.colors.field ?: return background(MaterialTheme.colorScheme.background)
    return drawWithCache {
        val image = field.bitmap(size.width.roundToInt(), size.height.roundToInt()).asImageBitmap()
        val whole = IntSize(size.width.roundToInt(), size.height.roundToInt())
        onDrawBehind { drawImage(image, dstSize = whole) }
    }
}

/** Whether Android is set to high contrast text or a higher contrast; read again whenever the app comes to the front. */
@Composable
internal fun moreContrast(): Boolean {
    val context = LocalContext.current
    var more by remember { mutableStateOf(wantsContrast(context)) }
    LifecycleResumeEffect(context) {
        more = wantsContrast(context)
        onPauseOrDispose { }
    }
    return more
}

private fun wantsContrast(context: Context): Boolean {
    if ((context.getSystemService(UiModeManager::class.java)?.contrast ?: 0f) >= 0.5f) return true
    if (Build.VERSION.SDK_INT >= 36) return context.getSystemService(AccessibilityManager::class.java)?.isHighContrastTextEnabled == true
    // Before Android 16 there is no public question for it; a phone that doesn't tell gets the normal look.
    return runCatching { Settings.Secure.getInt(context.contentResolver, "high_text_contrast_enabled", 0) == 1 }.getOrDefault(false)
}
