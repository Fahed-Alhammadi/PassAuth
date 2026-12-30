package io.passauth.app.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.LinearOutSlowInEasing
import androidx.compose.animation.core.MutableTransitionState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsBottomHeight
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Warning
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalBottomSheetProperties
import androidx.compose.material3.SheetValue
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.activity.compose.LocalActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.LayoutCoordinates
import androidx.compose.ui.layout.findRootCoordinates
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.paneTitle
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogWindowProvider
import io.passauth.app.SecureActivity
import io.passauth.app.ui.theme.PassAuthTheme
import io.passauth.app.ui.theme.Radius
import io.passauth.app.ui.theme.Space

// The anatomy every PassAuth prompt follows ("decision sheet"), in the Material idiom:
//   1. brand bar: the logo and "PassAuth" at the leading edge, close at the trailing edge
//      (prompts over other apps; a sheet inside the app has the drag handle instead);
//   2. context row (PromptHeader): what is being decided and for which site, leading-aligned;
//   3. choices: one grouped card of rows with a radio mark (ChoiceRow);
//   4. verification (master password) right above the actions;
//   5. actions: one filled button (PrimaryButton), quiet text buttons on a row beneath it
//      (QuietActions), errors just above them. The actions stay put while the content scrolls.

/** True inside a sheet: grouped cards and tiles use the sheet's colours. */
val LocalOnSheet = staticCompositionLocalOf { false }

/**
 * A Secret Key as it is shown: on one line, or in two with [large] text, broken between its groups. (Copied by hand
 * with the line break it still works: only letters and digits of a typed key count.)
 */
internal fun secretKeyLines(key: String, large: Boolean): String {
    val groups = key.split('-')
    if (!large || groups.size < 4) return key
    val half = (groups.size + 1) / 2
    return groups.take(half).joinToString("-") + "-\n" + groups.drop(half).joinToString("-")
}

/** The lines of [secretKeyLines] get smaller where they don't fit (a narrow phone, very large text); they are never cut. */
val SecretKeySize = androidx.compose.foundation.text.TextAutoSize.StepBased(minFontSize = 6.sp, maxFontSize = 16.sp, stepSize = 0.5.sp)

/** Large text: tiles and icons step aside so the words get the whole width. */
@Composable
fun largeText(): Boolean = LocalDensity.current.fontScale >= 1.5f

/** Words with one button: beside them, or under them with large text, so neither is squeezed. */
@Composable
fun WordsAndAction(modifier: Modifier = Modifier, action: @Composable () -> Unit, words: @Composable () -> Unit) {
    if (largeText()) {
        Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            words()
            action()
        }
    } else {
        Row(modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Box(Modifier.weight(1f)) { words() }
            action()
        }
    }
}

/** A rounded tile with a symbol, or the first letter of [text] (a site, an item); [globe]: a login while website icons are off. */
@Composable
fun Tile(text: String = "", icon: ImageVector? = null, size: Dp = 40.dp, onCard: Boolean = false, danger: Boolean = false, globe: Boolean = false) {
    val color = if (onCard && !LocalOnSheet.current) MaterialTheme.colorScheme.surfaceVariant else PassAuthTheme.colors.tile
    Box(Modifier.size(size).background(color, RoundedCornerShape(Radius.control)), contentAlignment = Alignment.Center) {
        if (icon != null) {
            Icon(icon, null, Modifier.size(size * 0.5f), tint = if (danger) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
        } else if (globe) {
            GlobeGlyph(size)
        } else {
            // Sized to the tile, not the font scale: it is a picture of the site, the name is next to it.
            val sp = with(LocalDensity.current) { (size * 0.42f).toSp() }
            Text(
                (text.trim().firstOrNull() ?: '?').uppercase(),
                color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold, fontSize = sp, lineHeight = sp * 1.3f, maxLines = 1,
            )
        }
    }
}

/** The context row of a prompt: tile, what is being decided, and the site or account beneath. */
@Composable
fun PromptHeader(title: String, subtitle: String? = null, modifier: Modifier = Modifier, tile: (@Composable () -> Unit)? = null) {
    Row(modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Space.m)) {
        if (tile != null && !largeText()) tile()
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold, modifier = Modifier.semantics { heading() })
            if (!subtitle.isNullOrEmpty()) {
                Text(
                    subtitle, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = if (largeText()) Int.MAX_VALUE else 2, overflow = TextOverflow.MiddleEllipsis,
                )
            }
        }
    }
}

/** A sentence-case label above a grouped card. */
@Composable
fun GroupLabel(text: String, modifier: Modifier = Modifier) {
    Text(
        text, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = modifier.padding(start = Space.xs).semantics { heading() },
    )
}

/** A grouped card: rows on one clear panel with a fine edge, no shadow. Rows bring their own padding. */
@Composable
fun GroupCard(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    val sheet = LocalOnSheet.current
    val c = PassAuthTheme.colors
    Surface(
        shape = RoundedCornerShape(Radius.card),
        color = if (sheet) c.sheetCard else c.card,
        border = BorderStroke(1.dp, if (sheet) c.sheetLine else c.edge),
        modifier = modifier.fillMaxWidth(),
    ) { Column(content = content) }
}

/** The hairline between two rows of a card, inset to the text column. */
@Composable
fun RowDivider(inset: Dp = Space.l) {
    val c = PassAuthTheme.colors
    HorizontalDivider(Modifier.padding(start = inset), color = if (LocalOnSheet.current) c.sheetLine else c.line)
}

/** The start of the text column of a row with a 40 dp tile (for [RowDivider]). */
val TileRowInset = Space.l + 40.dp + Space.m

/** A row of a choice list: tile, title, detail and the radio mark of the selected row. */
@Composable
fun ChoiceRow(
    title: String,
    detail: String,
    selected: Boolean,
    onClick: () -> Unit,
    enabled: Boolean = true,
    icon: ImageVector? = null,
    globe: Boolean = false,
    /** [detail] is a sentence that explains the choice, not a name or an address: never cut. */
    explains: Boolean = false,
) {
    val big = largeText()
    Row(
        Modifier.fillMaxWidth().heightIn(min = 56.dp)
            .selectable(selected = selected, enabled = enabled, role = Role.RadioButton, onClick = onClick)
            .padding(horizontal = Space.l, vertical = Space.s),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(Space.m),
    ) {
        if (!big) Tile(title, icon, onCard = true, globe = globe)
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge, maxLines = if (big) Int.MAX_VALUE else 1, overflow = TextOverflow.Ellipsis)
            if (detail.isNotEmpty()) {
                Text(
                    detail, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = if (big || explains) Int.MAX_VALUE else 1, overflow = TextOverflow.Ellipsis,
                )
            }
        }
        // The row is the control; the mark shows the state (never colour alone).
        RadioButton(selected = selected, onClick = null, enabled = enabled)
    }
}

/** The one filled button of a prompt. */
@Composable
fun PrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    busy: Boolean = false,
    danger: Boolean = false,
    icon: ImageVector? = null,
) {
    val colors = if (danger) {
        ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error, contentColor = MaterialTheme.colorScheme.onError)
    } else {
        ButtonDefaults.buttonColors(containerColor = PassAuthTheme.colors.fill, contentColor = PassAuthTheme.colors.onFill)
    }
    Button(onClick = onClick, enabled = enabled && !busy, colors = colors, modifier = modifier.fillMaxWidth().heightIn(min = 48.dp)) {
        if (busy) {
            CircularProgressIndicator(Modifier.size(18.dp), color = LocalContentColor.current, strokeWidth = 2.dp)
            Spacer(Modifier.size(Space.s))
        } else if (icon != null) {
            Icon(icon, null, Modifier.size(18.dp))
            Spacer(Modifier.size(Space.s))
        }
        Text(text)
    }
}

/** The quiet actions under the primary button: text buttons on one row (wrapping when large text doesn't fit). */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun QuietActions(modifier: Modifier = Modifier, content: @Composable RowScope.() -> Unit) {
    FlowRow(
        modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(Space.s, Alignment.CenterHorizontally),
        content = { content() },
    )
}

/** One quiet action: a text button with a full-size touch target. */
@Composable
fun QuietButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    icon: ImageVector? = null,
    danger: Boolean = false,
) {
    TextButton(
        onClick = onClick, enabled = enabled, modifier = modifier.heightIn(min = 48.dp),
        colors = if (danger) ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error) else ButtonDefaults.textButtonColors(),
    ) {
        if (icon != null) {
            Icon(icon, null, Modifier.size(18.dp))
            Spacer(Modifier.size(Space.s))
        }
        Text(text)
    }
}

/** The least height between the bars and the keyboard at which a sheet keeps its buttons in place and scrolls only what is above them. */
private val PINNED_ACTIONS_ROOM = 300.dp

/** Whether [room] is too low for a sheet's pinned parts: they left nothing of the password field on a phone held sideways with its keyboard open. */
internal fun scrollsWhole(room: Dp): Boolean = room < PINNED_ACTIONS_ROOM

/** [scrollsWhole] for this window now, with its keyboard. */
@Composable
private fun lowRoom(): Boolean {
    val density = LocalDensity.current
    val window = LocalWindowInfo.current
    val bars = WindowInsets.safeDrawing
    // Only the answer is read here, not every step of the keyboard's way up.
    val low by remember(density, window, bars) {
        derivedStateOf { scrollsWhole(with(density) { (window.containerSize.height - bars.getTop(this) - bars.getBottom(this)).toDp() }) }
    }
    return low
}

/** Scrolls while [on]; the same place in the page either way, so a field in it keeps its text and the keyboard. */
@Composable
private fun Modifier.scrollsIf(on: Boolean): Modifier = rememberScrollState().let { if (on) verticalScroll(it) else this }

/** On a sheet's content: once it scrolls as a whole ([low]), the field being typed in is scrolled into view. */
@Composable
private fun Modifier.keepsFocusInView(low: Boolean): Modifier {
    val requester = remember { BringIntoViewRequester() }
    val place = remember { arrayOfNulls<LayoutCoordinates>(1) }
    val view = LocalView.current
    LaunchedEffect(low) {
        if (!low) return@LaunchedEffect
        withFrameNanos { } // laid out with its new scrolling
        val content = place[0]?.takeIf { it.isAttached } ?: return@LaunchedEffect
        // Where the focus is in the window's Compose view; the whole view when nothing in it has the focus.
        val field = android.graphics.Rect().also(view::getFocusedRect)
        if (field.isEmpty || field.height() >= view.height) return@LaunchedEffect
        val start = content.localPositionOf(content.findRootCoordinates(), Offset(field.left.toFloat(), field.top.toFloat()))
        requester.bringIntoView(Rect(start, Size(field.width().toFloat(), field.height().toFloat())))
    }
    return bringIntoViewRequester(requester).onGloballyPositioned { place[0] = it }
}

/**
 * A prompt over another app (autofill, passkeys): a sheet anchored to the bottom of the
 * screen (centred on wide screens) above a scrim, with the brand bar, scrolling content and
 * pinned actions. Tapping the scrim or the close mark calls [onClose].
 */
@Composable
fun PromptSheet(
    onClose: () -> Unit,
    closeLabel: String = "Cancel",
    canClose: Boolean = true,
    error: String? = null,
    actions: @Composable ColumnScope.() -> Unit,
    content: @Composable ColumnScope.() -> Unit,
) {
    val c = PassAuthTheme.colors
    // Slides in once; "remove animations" in Android's settings turns this off (Compose follows it).
    val shown = remember { MutableTransitionState(false).apply { targetState = true } }
    val low = lowRoom()
    BoxWithConstraints(Modifier.fillMaxSize()) {
        val wide = maxWidth >= 600.dp
        AnimatedVisibility(shown, enter = fadeIn(tween(150)), exit = fadeOut(tween(120))) {
            Box(Modifier.fillMaxSize().background(c.scrim).pointerInput(canClose) { detectTapGestures { if (canClose) onClose() } })
        }
        Box(
            Modifier.fillMaxSize()
                .windowInsetsPadding(WindowInsets.safeDrawing.only(if (wide) WindowInsetsSides.Horizontal + WindowInsetsSides.Vertical else WindowInsetsSides.Horizontal + WindowInsetsSides.Top))
                .padding(top = if (low) Space.xs else Space.xl, bottom = if (!wide) 0.dp else if (low) Space.xs else Space.xl),
            contentAlignment = if (wide) Alignment.Center else Alignment.BottomCenter,
        ) {
            AnimatedVisibility(
                shown,
                enter = slideInVertically(tween(180, easing = LinearOutSlowInEasing)) { it / 4 } + fadeIn(tween(150)),
                exit = fadeOut(tween(120)),
            ) {
                Surface(
                    color = c.sheet,
                    contentColor = MaterialTheme.colorScheme.onSurface,
                    shape = if (wide) RoundedCornerShape(Radius.sheet) else RoundedCornerShape(topStart = Radius.sheet, topEnd = Radius.sheet),
                    shadowElevation = 8.dp,
                    modifier = Modifier.widthIn(max = 560.dp).fillMaxWidth().semantics { paneTitle = "PassAuth" },
                ) {
                    CompositionLocalProvider(LocalOnSheet provides true) {
                        AnnouncerHost { Column(Modifier.scrollsIf(low)) {
                            Row(
                                Modifier.fillMaxWidth().padding(start = Space.l, end = Space.xs, top = Space.xs).heightIn(min = 48.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                LogoMark(24.dp)
                                Spacer(Modifier.size(Space.s))
                                Text("PassAuth", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                                IconButton(onClick = onClose, enabled = canClose) { Icon(Icons.Outlined.Close, contentDescription = closeLabel) }
                            }
                            Column(
                                (if (low) Modifier else Modifier.weight(1f, fill = false)).scrollsIf(!low).keepsFocusInView(low).padding(horizontal = Space.l).padding(top = Space.s),
                                verticalArrangement = Arrangement.spacedBy(Space.l),
                                content = content,
                            )
                            Column(
                                Modifier.padding(start = Space.l, end = Space.l, top = Space.l, bottom = Space.s),
                                verticalArrangement = Arrangement.spacedBy(Space.xs),
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                if (error != null) {
                                    ErrorText(error)
                                    Spacer(Modifier.size(Space.s))
                                }
                                actions()
                            }
                            // The sheet's colour runs under the navigation bar and the keyboard; its content stays above them.
                            if (!wide) Spacer(Modifier.windowInsetsBottomHeight(WindowInsets.safeDrawing))
                        } }
                    }
                }
            }
        }
    }
}

/**
 * Keeps other apps' overlays off the screen while this is in the composition
 * ([SecureActivity.hideOverlays]): every decision sheet uses it, so nothing drawn over PassAuth can
 * hide what is being decided or pass a tap through to it.
 */
@Composable
fun HideOverlays() {
    val activity = LocalActivity.current as? SecureActivity
    DisposableEffect(activity) {
        activity?.hideOverlays(true)
        onDispose { activity?.hideOverlays(false) }
    }
}

/**
 * A decision inside the app (confirmations, pickers, re-entering the master password): a
 * Material bottom sheet with the context row, the content, and the actions beneath it.
 * [dismissable] false keeps it open while work is running. Other apps' overlays are hidden while
 * it shows ([HideOverlays]).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DecisionSheet(
    onDismiss: () -> Unit,
    title: String,
    subtitle: String? = null,
    tile: (@Composable () -> Unit)? = null,
    error: String? = null,
    dismissable: Boolean = true,
    actions: @Composable ColumnScope.() -> Unit,
    content: @Composable ColumnScope.() -> Unit = {},
) {
    HideOverlays()
    val c = PassAuthTheme.colors
    // While work is running the sheet can't be swiped, tapped or backed away.
    val open = rememberUpdatedState(dismissable)
    val keep = remember { { v: SheetValue -> open.value || v != SheetValue.Hidden } }
    val state = rememberModalBottomSheetState(skipPartiallyExpanded = true, confirmValueChange = keep)
    ModalBottomSheet(
        onDismissRequest = { if (dismissable) onDismiss() },
        sheetState = state,
        sheetGesturesEnabled = dismissable,
        properties = ModalBottomSheetProperties(shouldDismissOnBackPress = dismissable),
        containerColor = c.sheet,
        contentColor = MaterialTheme.colorScheme.onSurface,
        scrimColor = c.scrim,
        tonalElevation = 0.dp,
    ) {
        // The sheet runs on under the navigation buttons, without Android's strip (as MainActivity's window).
        val window = (LocalView.current.parent as? DialogWindowProvider)?.window
        SideEffect { window?.isNavigationBarContrastEnforced = false }
        CompositionLocalProvider(LocalOnSheet provides true) {
            // Its own window: its messages are announced from here.
            val low = lowRoom()
            AnnouncerHost { Column(Modifier.pageWidth().scrollsIf(low)) {
                Column(
                    (if (low) Modifier else Modifier.weight(1f, fill = false)).scrollsIf(!low).keepsFocusInView(low).padding(horizontal = Space.l),
                    verticalArrangement = Arrangement.spacedBy(Space.l),
                ) {
                    PromptHeader(title, subtitle, tile = tile)
                    content()
                }
                Column(
                    Modifier.padding(start = Space.l, end = Space.l, top = Space.l, bottom = Space.s),
                    verticalArrangement = Arrangement.spacedBy(Space.xs),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    if (error != null) {
                        ErrorText(error)
                        Spacer(Modifier.size(Space.s))
                    }
                    actions()
                }
            } }
        }
    }
}

/** What a button of the open sheet did ("Copied…", "Saved."): the page's own notices are covered by the sheet. */
@Composable
fun SheetNote(text: String?) {
    Announce(text)
    if (text != null) Text(text, style = MaterialTheme.typography.bodyMedium, color = PassAuthTheme.colors.ok, modifier = Modifier.fillMaxWidth())
}

/** Body text of a prompt. */
@Composable
fun PromptText(text: String, modifier: Modifier = Modifier) {
    Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = modifier)
}

/**
 * A warning about the current choice (e.g. a login in a shared vault): icon and text in the
 * error colour, announced when it appears.
 */
@Composable
fun WarningNote(text: String, modifier: Modifier = Modifier) {
    Row(
        modifier.fillMaxWidth().semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
        horizontalArrangement = Arrangement.spacedBy(Space.s),
    ) {
        Icon(Icons.Outlined.Warning, contentDescription = "Warning", tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(20.dp))
        Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error, modifier = Modifier.weight(1f))
    }
}
