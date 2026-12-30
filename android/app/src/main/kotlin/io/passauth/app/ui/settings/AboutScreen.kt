package io.passauth.app.ui.settings

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Chat
import androidx.compose.material.icons.automirrored.outlined.HelpOutline
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material.icons.outlined.Code
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Gavel
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.NewReleases
import androidx.compose.material.icons.outlined.PrivacyTip
import androidx.compose.material.icons.outlined.StarOutline
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import io.passauth.app.ui.components.LocalUnderBar
import io.passauth.app.ui.components.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.passauth.app.BuildConfig
import io.passauth.app.ui.Route
import io.passauth.app.ui.UiCtx
import io.passauth.app.ui.components.CardSection
import io.passauth.app.ui.components.LogoMark
import io.passauth.app.ui.components.PageBar
import io.passauth.app.ui.theme.Brand
import io.passauth.app.ui.theme.PassAuthTheme
import io.passauth.app.ui.theme.Space
import java.time.Year

/** Settings sections of the texts opened from About (each one a page of bundled text, Back returns to About). */
const val ABOUT_LICENSE = "license"
const val ABOUT_NOTICES = "notices"
const val ABOUT_WHATS_NEW = "whats-new"

internal object AboutLinks {
    const val HELP = "https://fahed-alhammadi.github.io/PassAuth/support.html"
    const val FEEDBACK = "https://github.com/Fahed-Alhammadi/PassAuth/issues"
    const val RATE = "https://play.google.com/store/apps/details?id=io.passauth.app"
    const val WEBSITE = "https://fahed-alhammadi.github.io/PassAuth/"
    const val SOURCE = "https://github.com/Fahed-Alhammadi/PassAuth"
    const val PRIVACY = "https://fahed-alhammadi.github.io/PassAuth/privacy.html"
}

/** The page width on tablets and wide windows: the content stays centred at this width. */
private val MAX_WIDTH = 600.dp

/**
 * Settings → About PassAuth (the same layout in every PassAuth app): the brand panel (icon, name, version, developer),
 * then Support, Project and Legal, and only the copyright line at the bottom.
 */
@Composable
fun AboutScreen(ctx: UiCtx) {
    Scaffold(topBar = { PageBar("About PassAuth", onBack = { ctx.go(Route.Settings()) }) }) { padding ->
        Box(Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()), contentAlignment = Alignment.TopCenter) {
            Column(
                Modifier.widthIn(max = MAX_WIDTH).fillMaxWidth().padding(16.dp).padding(bottom = LocalUnderBar.current),
                verticalArrangement = Arrangement.spacedBy(Space.xl),
            ) {
                BrandPanel()
                CardSection("Support") {
                    LinkRow("Help and documentation", Icons.AutoMirrored.Outlined.HelpOutline) { ctx.openUrl(AboutLinks.HELP) }
                    LinkDivider()
                    LinkRow("Send feedback", Icons.AutoMirrored.Outlined.Chat) { ctx.openUrl(AboutLinks.FEEDBACK) }
                    LinkDivider()
                    LinkRow("Rate PassAuth", Icons.Outlined.StarOutline) { ctx.openUrl(AboutLinks.RATE) }
                }
                CardSection("Project") {
                    LinkRow("Official website", Icons.Outlined.Language) { ctx.openUrl(AboutLinks.WEBSITE) }
                    LinkDivider()
                    LinkRow("Source code", Icons.Outlined.Code) { ctx.openUrl(AboutLinks.SOURCE) }
                    LinkDivider()
                    PageLinkRow("What's new", Icons.Outlined.NewReleases) { ctx.go(Route.Settings(ABOUT_WHATS_NEW)) }
                }
                CardSection("Legal") {
                    LinkRow("Privacy policy", Icons.Outlined.PrivacyTip) { ctx.openUrl(AboutLinks.PRIVACY) }
                    LinkDivider()
                    PageLinkRow("Software license", Icons.Outlined.Gavel, detail = "MIT") { ctx.go(Route.Settings(ABOUT_LICENSE)) }
                    LinkDivider()
                    PageLinkRow("Third-party licenses", Icons.Outlined.Description) { ctx.go(Route.Settings(ABOUT_NOTICES)) }
                }
                Text(
                    "© ${Year.now().value} Fahed Alhammadi",
                    style = MaterialTheme.typography.bodySmall, color = PassAuthTheme.colors.muted,
                    textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }
}

/**
 * The one bold element: navy into the brand blue, a large faint shield behind (clipped), the app icon on its tile,
 * the name, the version capsule (tap to copy) and the developer line. Its height follows the content.
 */
@Composable
private fun BrandPanel() {
    val shape = RoundedCornerShape(24.dp)
    Box(Modifier.fillMaxWidth().clip(shape).background(Brush.linearGradient(listOf(Brand.Navy, Color(0xFF0A3FA8))))) {
        LogoMark(220.dp, Modifier.align(Alignment.BottomEnd).offset(x = 60.dp, y = 44.dp).alpha(0.04f).clearAndSetSemantics {})
        Column(
            Modifier.fillMaxWidth().padding(horizontal = Space.xl).padding(top = 24.dp, bottom = 22.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Box(
                Modifier.size(72.dp).shadow(12.dp, RoundedCornerShape(16.dp))
                    .clip(RoundedCornerShape(16.dp))
                    .background(Brush.verticalGradient(listOf(Color.White, Color(0xFFDCE7FD)))),
                contentAlignment = Alignment.Center,
            ) { LogoMark(46.dp) }
            Text(
                "PassAuth", color = Color.White, style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold,
                textAlign = TextAlign.Center, modifier = Modifier.padding(top = 12.dp),
            )
            VersionCapsule()
            Text(
                "Developed by Fahed Alhammadi",
                color = Color.White.copy(alpha = 0.75f), style = MaterialTheme.typography.bodySmall,
                textAlign = TextAlign.Center, modifier = Modifier.padding(top = 10.dp),
            )
        }
    }
}

/**
 * "Version X.Y.Z" (the version name only, read at runtime). A tap copies it; Android (13 and later, so every version
 * PassAuth runs on) shows its own confirmation for every copy, so the app adds no second one.
 */
@Composable
private fun VersionCapsule() {
    val context = LocalContext.current
    val version = BuildConfig.VERSION_NAME
    val copy = {
        context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("PassAuth version", version))
        Unit
    }
    Box(
        Modifier.padding(top = 10.dp).heightIn(min = 48.dp)
            .clip(RoundedCornerShape(50))
            .clickable(role = Role.Button, onClickLabel = "Copy the version", onClick = copy),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            "Version $version",
            color = Brand.Cyan, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Medium,
            modifier = Modifier.clip(RoundedCornerShape(50)).background(Color.White.copy(alpha = 0.1f))
                .padding(horizontal = 12.dp, vertical = 5.dp),
        )
    }
}

@Composable
private fun LinkDivider() = HorizontalDivider(Modifier.padding(start = 24.dp + 14.dp), color = PassAuthTheme.colors.line)

/** A row that opens the browser or another app: accent symbol, title, and the ↗ arrow. */
@Composable
private fun LinkRow(title: String, icon: ImageVector, onClick: () -> Unit) =
    AboutRow(title, icon, null, "Open in the browser", onClick) {
        Icon(Icons.AutoMirrored.Outlined.OpenInNew, null, tint = PassAuthTheme.colors.muted, modifier = Modifier.size(18.dp))
    }

/** A row that opens a page inside the app: accent symbol, title, optional grey detail, and the › chevron. */
@Composable
private fun PageLinkRow(title: String, icon: ImageVector, detail: String? = null, onClick: () -> Unit) =
    AboutRow(title, icon, detail, null, onClick) {
        Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, null, tint = PassAuthTheme.colors.muted)
    }

@Composable
private fun AboutRow(
    title: String,
    icon: ImageVector,
    detail: String?,
    clickLabel: String?,
    onClick: () -> Unit,
    end: @Composable () -> Unit,
) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 52.dp).clickable(role = Role.Button, onClickLabel = clickLabel, onClick = onClick)
            .padding(vertical = Space.s),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Icon(icon, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(24.dp))
        Text(title, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
        if (detail != null) Text(detail, style = MaterialTheme.typography.bodyLarge, color = PassAuthTheme.colors.muted)
        end()
    }
}

/** Software license, third-party licenses and What's new: the bundled text (assets/about/…), readable offline. */
@Composable
fun AboutTextScreen(ctx: UiCtx, section: String) {
    val (title, asset) = when (section) {
        ABOUT_LICENSE -> "Software license" to "about/LICENSE.txt"
        ABOUT_NOTICES -> "Third-party licenses" to "about/THIRD_PARTY_NOTICES.txt"
        else -> "What's new in ${BuildConfig.VERSION_NAME}" to "about/whatsnew.txt"
    }
    val context = LocalContext.current
    val text = remember(asset) {
        runCatching { context.assets.open(asset).bufferedReader().use { it.readText() } }.map(AboutText::reflow).getOrNull()
    }
    Scaffold(topBar = { PageBar(title, onBack = { ctx.go(Route.Settings("about")) }) }) { padding ->
        Box(Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()), contentAlignment = Alignment.TopCenter) {
            SelectionContainer(Modifier.widthIn(max = MAX_WIDTH).fillMaxWidth().padding(Space.l).padding(bottom = LocalUnderBar.current)) {
                Text(
                    text ?: "This text isn't available in this build.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (text == null) PassAuthTheme.colors.muted else MaterialTheme.colorScheme.onSurface,
                )
            }
        }
    }
}

/** Plain-text files wrapped at ~80 columns, reflowed so they read well on a narrow screen. */
object AboutText {
    private val BULLET = Regex("""^\s*([•*\-]|\d+[.)])\s""")

    /**
     * Paragraphs (blank-line separated) stay apart. Inside one, a line is joined to the one before when it has the same
     * indent; a different indent (a heading followed by its indented text) or a list item starts a new line.
     */
    fun reflow(text: String): String = text.replace("\r\n", "\n").trim('\n').split(Regex("\n[ \t]*\n+")).joinToString("\n\n") { para ->
        val out = StringBuilder()
        var lastIndent = -1
        for (line in para.lines()) {
            if (line.isBlank()) continue
            val indent = line.length - line.trimStart().length
            val trimmed = line.trim()
            if (out.isEmpty()) {
                out.append(trimmed)
            } else if (indent != lastIndent || BULLET.containsMatchIn(line)) {
                out.append('\n').append(trimmed)
            } else {
                out.append(' ').append(trimmed)
            }
            lastIndent = indent
        }
        out.toString()
    }
}
