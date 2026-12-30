package io.passauth.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SliderDefaults
import io.passauth.app.ui.components.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.passauth.app.data.GeneratorOptions
import io.passauth.app.ui.auth.StrengthMeter
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.ui.Alignment
import io.passauth.app.ui.components.DecisionSheet
import io.passauth.app.ui.components.GroupCard
import io.passauth.app.ui.components.PageColumn
import io.passauth.app.ui.components.PrimaryButton
import io.passauth.app.ui.components.QuietActions
import io.passauth.app.ui.components.QuietButton
import io.passauth.app.ui.theme.PassAuthTheme
import io.passauth.app.ui.theme.Space
import io.passauth.app.ui.components.AccountMenu
import io.passauth.app.ui.components.CardSection
import io.passauth.app.ui.components.PageBar
import io.passauth.app.ui.components.TextInput
import io.passauth.app.ui.components.ToggleRow
import io.passauth.core.generatePassphrase
import io.passauth.core.generatePassword
import kotlin.math.roundToInt
import kotlinx.coroutines.launch
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** A generator at work: its [options], and the [value] made with them (memory only, never saved). */
@Stable
class GeneratorUi(options: GeneratorOptions) {
    var options by mutableStateOf(options)
    var value by mutableStateOf("")
        private set

    fun make() {
        val o = options
        value = runCatching {
            if (o.passphrase) {
                generatePassphrase(buildJsonObject {
                    put("words", o.words); put("separator", o.separator); put("capitalize", o.capitalize); put("include_number", o.number)
                }.toString())
            } else {
                generatePassword(buildJsonObject {
                    put("length", o.length); put("uppercase", o.upper); put("lowercase", o.lower)
                    put("digits", o.digits); put("symbols", o.symbols); put("avoid_ambiguous", o.avoidAmbiguous)
                }.toString())
            }
        }.getOrElse { "" }
    }
}

/** A generator starting from the options used last; the new ones are kept in the settings when it is left. */
@Composable
fun rememberGenerator(ctx: UiCtx): GeneratorUi {
    val ui = remember { GeneratorUi(ctx.state.settings.generator) }
    LaunchedEffect(ui.options) { ui.make() }
    DisposableEffect(ui) {
        onDispose {
            val used = ui.options
            ctx.graph.scope.launch { runCatching { ctx.repo.updateSettings { if (it.generator == used) it else it.copy(generator = used) } } }
        }
    }
    return ui
}

@Composable
fun GeneratorScreen(ctx: UiCtx) {
    val ui = rememberGenerator(ctx)
    val kind = if (ui.options.passphrase) "passphrase" else "password"
    SecureWindow()

    Scaffold(topBar = { PageBar("Generator", brand = true) { AccountMenu(ctx) } }) { padding ->
        PageColumn(padding) {
            GeneratorKind(ui)
            GeneratedValue(ui)
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                PrimaryButton("Copy $kind", { ctx.copy(ui.value, kind.replaceFirstChar { it.uppercase() }) }, icon = Icons.Outlined.ContentCopy)
                QuietActions { QuietButton("Regenerate", ui::make, icon = Icons.Outlined.Refresh) }
            }
            GeneratorOptionsCard(ui)
        }
    }
}

/** The item editor's generator: the same options, and the new password goes into the field only with "Use this password". */
@Composable
fun GeneratorSheet(ctx: UiCtx, close: () -> Unit, use: (String) -> Unit) {
    val ui = rememberGenerator(ctx)
    DecisionSheet(
        onDismiss = close,
        title = "Generate a password",
        actions = {
            PrimaryButton(if (ui.options.passphrase) "Use this passphrase" else "Use this password", { use(ui.value); close() }, enabled = ui.value.isNotEmpty())
            QuietActions {
                QuietButton("Regenerate", ui::make, icon = Icons.Outlined.Refresh)
                QuietButton("Cancel", close)
            }
        },
    ) {
        GeneratorKind(ui)
        GeneratedValue(ui)
        GeneratorOptionsCard(ui)
    }
}

@Composable
private fun GeneratorKind(ui: GeneratorUi) {
    val passphrase = ui.options.passphrase
    val colors = SegmentedButtonDefaults.colors(inactiveContainerColor = PassAuthTheme.colors.card)
    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
        SegmentedButton(!passphrase, { ui.options = ui.options.copy(passphrase = false) }, SegmentedButtonDefaults.itemShape(0, 2), colors = colors) { Text("Password") }
        SegmentedButton(passphrase, { ui.options = ui.options.copy(passphrase = true) }, SegmentedButtonDefaults.itemShape(1, 2), colors = colors) { Text("Passphrase") }
    }
}

@Composable
private fun GeneratedValue(ui: GeneratorUi) {
    GroupCard {
        SelectionContainer {
            Text(
                ui.value, style = MaterialTheme.typography.titleLarge, fontFamily = FontFamily.Monospace, textAlign = TextAlign.Center,
                modifier = Modifier.padding(Space.xl).fillMaxWidth(),
            )
        }
    }
    StrengthMeter(ui.value)
}

@Composable
private fun GeneratorOptionsCard(ui: GeneratorUi) {
    val o = ui.options
    fun set(next: GeneratorOptions) {
        // At least one kind of character stays on.
        ui.options = if (next.upper || next.lower || next.digits || next.symbols) next else return
    }
    CardSection("Options") {
        Column(Modifier.padding(vertical = 8.dp)) {
            if (o.passphrase) {
                Text("Words: ${o.words}", style = MaterialTheme.typography.labelLarge)
                CountSlider("Words", o.words, 3..12) { set(o.copy(words = it)) }
                TextInput(o.separator, { set(o.copy(separator = it.take(3))) }, "Word separator")
                ToggleRow("Capitalize words", o.capitalize, { set(o.copy(capitalize = it)) })
                ToggleRow("Include a number", o.number, { set(o.copy(number = it)) })
            } else {
                Text("Length: ${o.length}", style = MaterialTheme.typography.labelLarge)
                CountSlider("Length", o.length, 8..64) { set(o.copy(length = it)) }
                ToggleRow("Uppercase (A-Z)", o.upper, { set(o.copy(upper = it)) })
                ToggleRow("Lowercase (a-z)", o.lower, { set(o.copy(lower = it)) })
                ToggleRow("Numbers (0-9)", o.digits, { set(o.copy(digits = it)) })
                ToggleRow("Symbols (!@#…)", o.symbols, { set(o.copy(symbols = it)) })
                ToggleRow("Avoid ambiguous characters", o.avoidAmbiguous, { set(o.copy(avoidAmbiguous = it)) }, help = "Leaves out characters that look alike, such as l, 1, O and 0.")
            }
        }
    }
}

/** A slider over whole numbers; screen readers hear its name and the number, not a percentage. */
@Composable
private fun CountSlider(label: String, value: Int, range: IntRange, onChange: (Int) -> Unit) = Slider(
    value.toFloat(), { v -> v.roundToInt().let { if (it != value) onChange(it) } },
    colors = SliderDefaults.colors(thumbColor = PassAuthTheme.colors.fill, activeTrackColor = PassAuthTheme.colors.fill),
    valueRange = range.first.toFloat()..range.last.toFloat(),
    modifier = Modifier.semantics { contentDescription = label; stateDescription = "$value" },
)
