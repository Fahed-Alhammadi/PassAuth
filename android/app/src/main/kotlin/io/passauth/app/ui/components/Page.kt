package io.passauth.app.ui.components

import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ScaffoldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.passauth.app.ui.theme.Space

/** The widest a page's content gets (tablets, unfolded phones): lines stay readable and actions near their values. */
val PAGE_WIDTH = 680.dp

/** The side padding that centres content of at most [PAGE_WIDTH] in [width], never below [least]. */
fun pageSide(width: Dp, least: Dp = Space.l): Dp = ((width - PAGE_WIDTH) / 2 + least).coerceAtLeast(least)

/** A Scaffold's inner [padding], then the keyboard: what's already padded isn't added again. */
fun Modifier.pageInsets(padding: PaddingValues): Modifier = padding(padding).consumeWindowInsets(padding).imePadding()

/** Content centred at a readable width; a scrolling area around it keeps the whole width. */
fun Modifier.pageWidth(): Modifier = fillMaxWidth().wrapContentWidth().widthIn(max = PAGE_WIDTH).fillMaxWidth()

/** A page's scrolling column: clear of the bars and the keyboard, its content at a readable width. */
@Composable
fun PageColumn(padding: PaddingValues, spacing: Dp = 16.dp, scroll: ScrollState = rememberScrollState(), content: @Composable ColumnScope.() -> Unit) {
    Column(
        Modifier.pageInsets(padding).fillMaxSize().verticalScroll(scroll).pageWidth().padding(16.dp).padding(bottom = LocalUnderBar.current),
        verticalArrangement = Arrangement.spacedBy(spacing),
        content = content,
    )
}

/** [pageSide] in this window, between a camera cutout and navigation buttons at the sides (a phone held sideways): where a [PageColumn]'s content starts. */
@Composable
fun pageSide(): Dp {
    val density = LocalDensity.current
    val direction = LocalLayoutDirection.current
    val bars = ScaffoldDefaults.contentWindowInsets
    val width = LocalWindowInfo.current.containerSize.width - bars.getLeft(density, direction) - bars.getRight(density, direction)
    return pageSide(with(density) { width.toDp() })
}

/** The content padding of a page's lazy list: as [PageColumn], and swipes at the sides still scroll. */
@Composable
fun pageListPadding(): PaddingValues =
    pageSide().let { PaddingValues(start = it, end = it, top = Space.l, bottom = Space.l + LocalUnderBar.current) }
