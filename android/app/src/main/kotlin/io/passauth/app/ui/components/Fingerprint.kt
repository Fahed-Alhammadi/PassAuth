package io.passauth.app.ui.components

import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.rememberTextMeasurer

/** A key fingerprint (selectable, monospace). Where it doesn't fit on one line (large text), its groups stay whole: a line ends after a dash. */
@Composable
fun FingerprintValue(fingerprint: String, style: TextStyle = MaterialTheme.typography.bodyLarge) {
    val mono = style.copy(fontFamily = FontFamily.Monospace)
    val measurer = rememberTextMeasurer()
    SelectionContainer {
        BoxWithConstraints {
            val lines = remember(fingerprint, mono, measurer, constraints.maxWidth) {
                val one = measurer.measure(fingerprint, mono, softWrap = false).size.width.toFloat() / fingerprint.length.coerceAtLeast(1)
                fingerprintLines(fingerprint, if (one > 0) (constraints.maxWidth / one).toInt() else fingerprint.length)
            }
            Text(lines, style = mono)
        }
    }
}

/** [fingerprint] (`XXXX-XXXX-…`) in lines of at most [chars] characters, each of whole groups. */
internal fun fingerprintLines(fingerprint: String, chars: Int): String {
    if (fingerprint.length <= chars) return fingerprint
    val lines = mutableListOf<String>()
    var line = ""
    val groups = fingerprint.split('-')
    groups.forEachIndexed { n, g ->
        val part = if (n < groups.lastIndex) "$g-" else g
        if (line.isNotEmpty() && line.length + part.length > chars) {
            lines += line
            line = ""
        }
        line += part
    }
    return (lines + line).joinToString("\n")
}
