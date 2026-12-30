package io.passauth.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ButtonColors
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.passauth.app.ui.theme.PassAuthTheme
import io.passauth.app.ui.theme.Radius
import androidx.compose.material3.Button as MaterialButton
import androidx.compose.material3.DropdownMenu as MaterialDropdownMenu
import androidx.compose.material3.OutlinedButton as MaterialOutlinedButton
import androidx.compose.material3.Scaffold as MaterialScaffold

// Material's controls in PassAuth's colours, under Material's names: screens import these instead.

/** A page (or the app around it): see-through, the field of colour is drawn once at the root. */
@Composable
fun Scaffold(
    modifier: Modifier = Modifier,
    topBar: @Composable () -> Unit = {},
    bottomBar: @Composable () -> Unit = {},
    snackbarHost: @Composable () -> Unit = {},
    /** [bottomBar] shows a [BottomBar] now: the page runs on behind its rounded corners ([LocalUnderBar]). */
    hasBar: Boolean = false,
    content: @Composable (PaddingValues) -> Unit,
) = MaterialScaffold(
    modifier = modifier, topBar = topBar, bottomBar = bottomBar, snackbarHost = snackbarHost,
    containerColor = Color.Transparent, contentColor = MaterialTheme.colorScheme.onBackground,
) { padding ->
    if (hasBar) {
        val under = PaddingValues(top = padding.calculateTopPadding(), bottom = (padding.calculateBottomPadding() - Radius.sheet).coerceAtLeast(0.dp))
        CompositionLocalProvider(LocalUnderBar provides Radius.sheet) { content(under) }
    } else {
        content(padding)
    }
}

/** How much of a page's end lies behind the bottom bar's rounded corners: scrolling pages add it to their bottom padding. */
val LocalUnderBar = compositionLocalOf { 0.dp }

/** The fine edge of a menu: in dark mode its colour alone is too close to the panel under it. */
@Composable
internal fun menuBorder() = BorderStroke(1.dp, PassAuthTheme.colors.sheetLine)

/** A menu with [menuBorder]. */
@Composable
fun DropdownMenu(expanded: Boolean, onDismissRequest: () -> Unit, content: @Composable ColumnScope.() -> Unit) =
    MaterialDropdownMenu(expanded = expanded, onDismissRequest = onDismissRequest, border = menuBorder(), content = content)

/** The filled button: the brand blue with white text in light and dark mode. */
@Composable
fun Button(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    colors: ButtonColors = ButtonDefaults.buttonColors(containerColor = PassAuthTheme.colors.fill, contentColor = PassAuthTheme.colors.onFill),
    content: @Composable RowScope.() -> Unit,
) = MaterialButton(onClick = onClick, modifier = modifier, enabled = enabled, colors = colors, content = content)

/** The second button: a clear pill with a border. */
@Composable
fun OutlinedButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    colors: ButtonColors = ButtonDefaults.outlinedButtonColors(containerColor = PassAuthTheme.colors.card, contentColor = MaterialTheme.colorScheme.onSurface),
    border: BorderStroke? = BorderStroke(1.dp, if (enabled) MaterialTheme.colorScheme.outline else PassAuthTheme.colors.line),
    content: @Composable RowScope.() -> Unit,
) = MaterialOutlinedButton(onClick = onClick, modifier = modifier, enabled = enabled, colors = colors, border = border, content = content)

/** A text box that stands on the field by itself (search): a clear panel inside its border. */
@Composable
fun searchBoxColors() = PassAuthTheme.colors.card.let {
    OutlinedTextFieldDefaults.colors(focusedContainerColor = it, unfocusedContainerColor = it, disabledContainerColor = it, errorContainerColor = it)
}

/** Switches in the brand blue in light and dark mode. */
@Composable
fun switchColors() = SwitchDefaults.colors(checkedTrackColor = PassAuthTheme.colors.fill, checkedThumbColor = PassAuthTheme.colors.onFill)

/** A round button of the page header, in a full-size touch target. */
@Composable
fun BarButton(icon: ImageVector, description: String, onClick: () -> Unit, enabled: Boolean = true) {
    val c = PassAuthTheme.colors
    Surface(
        onClick = onClick, enabled = enabled, shape = CircleShape, color = c.card, border = BorderStroke(1.dp, c.edge),
        contentColor = if (enabled) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurface.copy(alpha = 0.38f),
        modifier = Modifier.minimumInteractiveComponentSize().size(40.dp).semantics { role = Role.Button },
    ) {
        Box(contentAlignment = Alignment.Center) { Icon(icon, description, Modifier.size(22.dp)) }
    }
}

/** The bar at the bottom of a page (navigation, an item's actions), rounded at the top. */
@Composable
fun BottomBar(content: @Composable () -> Unit) {
    val c = PassAuthTheme.colors
    Surface(
        shape = RoundedCornerShape(topStart = Radius.sheet, topEnd = Radius.sheet), color = c.bar,
        contentColor = MaterialTheme.colorScheme.onSurface, border = BorderStroke(1.dp, c.edge), content = content,
    )
}
