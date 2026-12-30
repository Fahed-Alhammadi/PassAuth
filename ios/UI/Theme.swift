import PassAuthCore
import PassAuthKit
import SwiftUI
#if canImport(UIKit)
import UIKit
typealias PlatformColor = UIColor
#else
import AppKit
typealias PlatformColor = NSColor
#endif

// The glass look (approved 2026-12-30): a soft field of colour behind every screen (`PaGround`) and
// clear panels on it (`PanelFill`). The brand blue from assets/passauth-logo.svg is the only accent.
// Text pairs reach WCAG AA (≥4.5:1) on a panel and on the strongest colour of the field itself; the
// brand blue doesn't there, so text and text buttons use `paAccentInk` and `paAccent` is for symbols.
// Increase Contrast: a plain field, solid panels and stronger greys. Reduce Transparency: solid panels.
extension Color {
    /// Light and dark, with stronger ones for Increase Contrast where given.
    private static func dyn(_ light: UInt32, _ dark: UInt32, _ alpha: (CGFloat, CGFloat) = (1, 1), strong: (UInt32, UInt32)? = nil) -> Color {
        #if canImport(UIKit)
        Color(uiColor: UIColor { t in
            let isDark = t.userInterfaceStyle == .dark
            if let strong, t.accessibilityContrast == .high { return UIColor(hex: isDark ? strong.1 : strong.0) }
            return UIColor(hex: isDark ? dark : light).withAlphaComponent(isDark ? alpha.1 : alpha.0)
        })
        #else
        Color(nsColor: NSColor(name: nil) { a in
            a.bestMatch(from: [.darkAqua, .vibrantDark, .accessibilityHighContrastDarkAqua, .accessibilityHighContrastVibrantDark]) != nil
                ? NSColor(hex: dark).withAlphaComponent(alpha.1) : NSColor(hex: light).withAlphaComponent(alpha.0)
        })
        #endif
    }

    private static func fixed(_ hex: UInt32) -> Color {
        #if canImport(UIKit)
        Color(uiColor: UIColor(hex: hex))
        #else
        Color(nsColor: NSColor(hex: hex))
        #endif
    }

    /// Symbols and marks (≥3:1). Words in blue: `paAccentInk`.
    static let paAccent = dyn(0x0866ED, 0x3D8BFF, strong: (0x0650C4, 0x8CC0FF))
    /// Fill behind white text (filled buttons): the brand blue in both modes, since white on the
    /// lighter dark-mode accent is only 3.3:1 (this is 4.9:1).
    static let paAccentFill = fixed(0x0866ED)
    /// Fill behind white text for the one destructive action of a confirmation (5.6:1 in both modes).
    static let paDangerFill = fixed(0xC4251B)
    static let paAccentInk = dyn(0x0650C4, 0x8CC0FF, strong: (0x043C94, 0xB5D7FF))
    static let paAccentSoft = dyn(0x0866ED, 0x3D8BFF, (0.12, 0.20))
    /// The plain colour under the field of colour.
    static let paBackground = dyn(0xEAF1FC, 0x090E1C, strong: (0xFFFFFF, 0x000000))
    /// A clear panel on the field. For rows and cards use `PanelFill`, which turns solid when asked.
    static let paSurface = dyn(0xFFFFFF, 0x1E2A46, (0.72, 0.60), strong: (0xF1F5FC, 0x121A2D))
    /// A panel that lets nothing through.
    static let paSolid = dyn(0xFBFCFF, 0x121A2D, strong: (0xF1F5FC, 0x121A2D))
    /// A well in a panel: tiles, figures, text to copy.
    static let paSurface2 = dyn(0x18346E, 0xA0BEFF, (0.07, 0.10))
    static let paIconTile = dyn(0xF0F0F5, 0xE5E5EA)
    static let paInk = dyn(0x0F172A, 0xF8FAFC)
    static let paInk2 = dyn(0x3D4A64, 0xB9C5D9)
    static let paMuted = dyn(0x4A5873, 0xA6B3C9, strong: (0x2F3A52, 0xD3DCEA))
    static let paLine = dyn(0x18346E, 0xFFFFFF, (0.13, 0.11), strong: (0x5A667E, 0x9AA7C0))
    /// The outline of a text box (≥3:1).
    static let paStroke = dyn(0x6F7B92, 0x8391AD, strong: (0x2F3A52, 0xD3DCEA))
    static let paOk = dyn(0x1B6430, 0x5FE07A)
    static let paWarn = dyn(0x7C4A00, 0xFFC061)
    static let paDanger = dyn(0xA92019, 0xFF9A92)

    enum Brand {
        static let navy = Color.fixed(0x082052)
        static let blue = Color.fixed(0x0866ED)
        static let cyan = Color.fixed(0x23D5F4)
        /// The far end of the initials' circle: white letters stay readable on all of it.
        static let blueDeep = Color.fixed(0x0B6FB8)
    }

    /// Settings row tiles (white symbol on a coloured rounded square, like the Settings app): fixed, deep tones in
    /// light and dark mode so the white symbol keeps ≥3:1 contrast.
    enum Tile {
        static let blue = Color.fixed(0x0866ED)
        static let green = Color.fixed(0x248A3D)
        static let teal = Color.fixed(0x12869C)
        static let orange = Color.fixed(0xD96C00)
        static let red = Color.fixed(0xD7302A)
        static let indigo = Color.fixed(0x5856D6)
        static let purple = Color.fixed(0x9A45C9)
        static let pink = Color.fixed(0xD62D5A)
        static let gray = Color.fixed(0x7C7C82)
    }
}

extension PlatformColor {
    convenience init(hex: UInt32) {
        self.init(red: CGFloat((hex >> 16) & 0xff) / 255, green: CGFloat((hex >> 8) & 0xff) / 255, blue: CGFloat(hex & 0xff) / 255, alpha: 1)
    }
}

// MARK: Layout tokens

/// Spacing scale (4 / 8 / 12 / 16 / 24 / 32) and corner radii of PassAuth's own surfaces.
/// System lists, sheets and buttons keep the platform's own metrics.
enum PA {
    enum Space {
        static let xs: CGFloat = 4
        static let s: CGFloat = 8
        static let m: CGFloat = 12
        static let l: CGFloat = 16
        static let xl: CGFloat = 24
    }

    enum Radius {
        /// Text boxes, tiles, notices.
        static let control: CGFloat = 12
        /// Grouped cards.
        static let card: CGFloat = 16
        /// The panel of a sign-in screen.
        static let panel: CGFloat = 22
    }
}

// MARK: Screen chrome

/// The field of colour behind every screen: four soft lights on the page colour, always in the same
/// corners. It never moves, so what is written on a panel keeps its background while the panel scrolls.
struct PaGround: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast

    private struct Light: Hashable {
        let hex: UInt32
        var strength = 1.0
        let x: CGFloat, y: CGFloat, reach: CGFloat
    }

    private static let day = [
        Light(hex: 0xB4D6FF, x: 0.08, y: 0.04, reach: 0.375), Light(hex: 0xCDD3FF, x: 0.96, y: 0.02, reach: 0.353),
        Light(hex: 0xB2E6F2, x: 0.92, y: 0.98, reach: 0.375), Light(hex: 0xC2D8FF, x: 0.14, y: 1, reach: 0.353),
    ]
    private static let night = [
        Light(hex: 0x0866ED, strength: 0.30, x: 0.12, y: 0.06, reach: 0.367), Light(hex: 0x5C64F0, strength: 0.26, x: 0.90, y: 0.10, reach: 0.33),
        Light(hex: 0x23AAC8, strength: 0.20, x: 0.78, y: 0.96, reach: 0.34), Light(hex: 0x1450DC, strength: 0.22, x: 0.14, y: 0.98, reach: 0.306),
    ]

    private static let fade: [(CGFloat, Double)] = [(0, 1), (0.15, 0.93), (0.3, 0.76), (0.45, 0.53), (0.6, 0.31), (0.75, 0.13), (0.9, 0.02), (1, 0)]

    var body: some View {
        ZStack {
            Color.paBackground
            if contrast != .increased {
                ForEach(scheme == .dark ? Self.night : Self.day, id: \.self) { l in
                    let color = Color(red: Double(l.hex >> 16 & 0xFF) / 255, green: Double(l.hex >> 8 & 0xFF) / 255, blue: Double(l.hex & 0xFF) / 255)
                    // Eased, so that no edge shows where a light ends on a large screen.
                    EllipticalGradient(stops: Self.fade.map { .init(color: color.opacity(l.strength * $0.1), location: $0.0) },
                                       center: UnitPoint(x: l.x, y: l.y), startRadiusFraction: 0, endRadiusFraction: l.reach * 1.35)
                }
            }
        }
        .ignoresSafeArea()
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

#if os(iOS)
private struct GroundAreaKey: EnvironmentKey { static let defaultValue: CGRect? = nil }

extension EnvironmentValues {
    /// Where the one field behind the iPad's two columns lies in the window: each column paints its part.
    var groundArea: CGRect? {
        get { self[GroundAreaKey.self] }
        set { self[GroundAreaKey.self] = newValue }
    }
}

/// The field of a list, a form or a column. Sheets always bring a whole one of their own.
struct ScreenGround: View {
    @Environment(\.groundArea) private var area
    @Environment(\.isPresented) private var presented

    var body: some View {
        if let area, !presented {
            GeometryReader { g in
                let f = g.frame(in: .global)
                PaGround().frame(width: area.width, height: area.height).offset(x: area.minX - f.minX, y: area.minY - f.minY)
            }
            .clipped()
            .ignoresSafeArea()
            .allowsHitTesting(false)
        } else {
            PaGround()
        }
    }
}

/// One field of colour behind a split view: its columns have backgrounds of their own, so each is
/// told where the field lies and paints its part (`ScreenGround`).
struct SplitGround: ViewModifier {
    @State private var area: CGRect?

    func body(content: Content) -> some View {
        content
            .environment(\.groundArea, area)
            .background {
                // Until the first tab switch the columns start below the tab bar: no white band above them.
                PaGround()
                Color.clear
                    .onGeometryChange(for: CGRect.self) { $0.frame(in: .global) } action: { area = $0 }
                    .ignoresSafeArea()
            }
    }
}

/// Once rows scroll under the bar it gets a firm edge, so that they don't show through behind its
/// title and search field. Before iOS 26 the system's own bar does the same.
private struct FirmBar: ViewModifier {
    @State private var scrolled = false

    func body(content: Content) -> some View {
        if #available(iOS 26.0, *) {
            content
                .scrollEdgeEffectStyle(scrolled ? .hard : .automatic, for: .top)
                .onScrollGeometryChange(for: Bool.self) { $0.contentOffset.y + $0.contentInsets.top > 4 } action: { scrolled = $1 }
        } else {
            content
        }
    }
}

extension View {
    /// Section titles, footers and descriptions: the system's grey is too pale on the field of colour.
    func paNote() -> some View { foregroundStyle(Color.paMuted) }
}

/// A section with a title (`paNote`).
struct TitledSection<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    var body: some View {
        Section { content } header: { Text(title).paNote() }
    }
}
#endif

/// What a card or a row is made of: clear on the field of colour, solid with Reduce Transparency.
struct PanelFill: View {
    /// The row whose item is open beside the list.
    var selected = false
    @Environment(\.accessibilityReduceTransparency) private var solid

    var body: some View {
        ZStack {
            solid ? Color.paSolid : Color.paSurface
            if selected { Color.paAccentSoft }
        }
    }
}

extension View {
    #if os(iOS)
    /// Lists and forms on the field of colour, at a readable width on iPad. Their switches are brand
    /// blue and their buttons pills. `ground`: off where the screen paints the field itself (a prompt
    /// with its pinned actions).
    func paList(ground: Bool = true) -> some View {
        scrollContentBackground(.hidden).modifier(ReadableWidth()).paControls().modifier(FirmBar())
            // Also behind the keyboard: what it covered stayed white after it went.
            .background { if ground { ScreenGround() } }
    }

    /// The large title of a tab, in one line with its buttons. On iPad the tab bar is in that line.
    func tabTitle() -> some View {
        toolbarTitleDisplayMode(UIDevice.current.userInterfaceIdiom == .pad ? .inline : .inlineLarge)
    }

    /// The controls of a screen: brand blue switches, whatever the colour of its text buttons, and pills.
    func paControls() -> some View {
        toggleStyle(SwitchToggleStyle(tint: Color.paAccentFill)).buttonBorderShape(.capsule)
    }
    #else
    func paList() -> some View { scrollContentBackground(.hidden).background(Color.paBackground) }
    #endif

    /// A row (or a section's rows) on a card. Section titles keep their sentence case on the
    /// iOS versions that would capitalise them.
    func paRow(selected: Bool = false) -> some View {
        listRowBackground(PanelFill(selected: selected)).textCase(nil)
    }

    /// A panel of its own, outside of lists.
    func paPanel(radius: CGFloat = PA.Radius.panel) -> some View {
        background { PanelFill().clipShape(RoundedRectangle(cornerRadius: radius, style: .continuous)) }
            .overlay { RoundedRectangle(cornerRadius: radius, style: .continuous).strokeBorder(Color.paLine, lineWidth: 0.5) }
    }

    /// The label of an icon-only button: a 44 × 44 pt hit area (Human Interface Guidelines)
    /// around the glyph, which keeps its size.
    func iconTarget() -> some View {
        frame(minWidth: 44, minHeight: 44).contentShape(Rectangle())
    }
}

#if os(iOS)
/// Keeps a list or form at about 640 pt in wide iPad windows: a value stays near its label and its
/// buttons. Narrower ones, and iPhones, keep the list's own margins.
struct ReadableWidth: ViewModifier {
    static let content: CGFloat = 640

    /// The part of the list that can be seen, and what lies beside it (the vault list next to an item).
    private struct Room: Equatable {
        var width: CGFloat = 0
        var leading: CGFloat = 0
        var trailing: CGFloat = 0
    }

    @State private var room = Room()

    /// The margin on each side; nil: the list's own.
    static func margin(_ width: CGFloat, pad: Bool) -> CGFloat? { pad && width > content + 80 ? (width - content) / 2 : nil }

    func body(content: Content) -> some View {
        // Content margins count from the list's edge, which can lie under the column beside it.
        let margin = Self.margin(room.width, pad: UIDevice.current.userInterfaceIdiom == .pad)
        content
            .contentMargins(.leading, margin.map { $0 + room.leading }, for: .scrollContent)
            .contentMargins(.trailing, margin.map { $0 + room.trailing }, for: .scrollContent)
            .onGeometryChange(for: Room.self) { g in
                Room(width: g.size.width, leading: g.safeAreaInsets.leading, trailing: g.safeAreaInsets.trailing)
            } action: { room = $0 }
    }
}
#endif

// MARK: Logo

/// The PassAuth shield, drawn from assets/passauth-logo.svg (viewBox 128×144).
struct LogoMark: View {
    var height: CGFloat = 56

    var body: some View {
        Canvas { ctx, size in
            let s = size.height / 144
            func p(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: x * s, y: y * s) }
            var shield = Path()
            shield.move(to: p(64, 5))
            shield.addLine(to: p(111, 27))
            shield.addQuadCurve(to: p(117, 39), control: p(117, 30))
            shield.addLine(to: p(117, 82))
            shield.addQuadCurve(to: p(64, 139), control: p(117, 114))
            shield.addQuadCurve(to: p(11, 82), control: p(11, 114))
            shield.addLine(to: p(11, 39))
            shield.addQuadCurve(to: p(17, 27), control: p(11, 30))
            shield.closeSubpath()
            // Gradient x1=0 y1=1 → x2=1 y2=0 over the shield's bounding box.
            let box = shield.boundingRect
            ctx.fill(shield, with: .linearGradient(
                Gradient(stops: [.init(color: Color.Brand.navy, location: 0), .init(color: Color.Brand.blue, location: 0.52), .init(color: Color.Brand.cyan, location: 1)]),
                startPoint: CGPoint(x: box.minX, y: box.maxY), endPoint: CGPoint(x: box.maxX, y: box.minY)))
            var letter = Path()
            letter.move(to: p(42, 30))
            letter.addLine(to: p(70, 30))
            letter.addCurve(to: p(103, 62), control1: p(95, 30), control2: p(103, 45))
            letter.addCurve(to: p(66, 96), control1: p(103, 82), control2: p(89, 96))
            letter.addLine(to: p(55, 96))
            letter.addLine(to: p(55, 121))
            letter.addLine(to: p(38, 112))
            letter.addLine(to: p(38, 30))
            letter.closeSubpath()
            letter.move(to: p(55, 48))
            letter.addLine(to: p(55, 78))
            letter.addLine(to: p(67, 78))
            letter.addCurve(to: p(84, 63), control1: p(79, 78), control2: p(84, 72))
            letter.addCurve(to: p(67, 48), control1: p(84, 54), control2: p(79, 48))
            letter.closeSubpath()
            ctx.fill(letter, with: .color(.white), style: FillStyle(eoFill: true))
            ctx.fill(Path(ellipseIn: CGRect(x: 64 * s, y: 54 * s, width: 10 * s, height: 10 * s)), with: .color(Color.Brand.navy))
            var hole = Path()
            hole.move(to: p(66.8, 62))
            hole.addLine(to: p(71.2, 62))
            hole.addLine(to: p(74, 71))
            hole.addLine(to: p(64, 71))
            hole.closeSubpath()
            ctx.fill(hole, with: .color(Color.Brand.navy))
        }
        .frame(width: height * 128 / 144, height: height)
        .accessibilityHidden(true)
    }
}

/// "PassAuth" with "Auth" in the brand blue.
struct Wordmark: View {
    var size: CGFloat = 24
    var body: some View {
        (Text("Pass").foregroundColor(Color.paInk) + Text("Auth").foregroundColor(Color.paAccentInk))
            .font(.system(size: size, weight: .bold))
            .accessibilityLabel("PassAuth")
    }
}

// MARK: Avatars and icons

/// Initials from the profile name ("Fahed Alhammadi" → "FA"), else from the email.
func initials(_ name: String, _ email: String) -> String {
    let words = name.split(whereSeparator: \.isWhitespace)
    if words.count > 1, let f = words.first?.first, let l = words.last?.first { return "\(f)\(l)".uppercased() }
    if words.count == 1 { return String(words[0].prefix(2)).uppercased() }
    let local = email.split(separator: "@").first.map(String.init) ?? ""
    let parts = local.split(whereSeparator: { "._-".contains($0) })
    let s: String
    if parts.count > 1, let a = parts[0].first, let b = parts[1].first { s = "\(a)\(b)" } else { s = String(parts.first?.prefix(2) ?? "") }
    return (s.isEmpty ? "?" : s).uppercased()
}

/// The account's profile picture (aspect-fill circle) or, without one, its initials.
struct Avatar: View {
    let text: String
    var size: CGFloat = 32
    /// The profile picture; nil: initials.
    var image: Image? = nil

    var body: some View {
        Group {
            if let image {
                image.resizable().renderingMode(.original).scaledToFill()
                    .frame(width: size, height: size)
                    .clipShape(Circle())
            } else {
                Circle()
                    .fill(LinearGradient(colors: [Color.Brand.blue, Color.Brand.blueDeep], startPoint: .topLeading, endPoint: .bottomTrailing))
                    .frame(width: size, height: size)
                    .overlay(
                        // Sized to the circle, not the text size setting.
                        Text(text).font(.system(size: size * 0.38, weight: .semibold)).foregroundStyle(.white).lineLimit(1)
                    )
            }
        }
        .accessibilityHidden(true)
    }
}

/// A square tile for a site or login in lists and prompts: its first letter, or a symbol.
struct InitialTile: View {
    var text = ""
    var symbol: String? = nil
    @ScaledMetric(relativeTo: .body) var size: CGFloat = 36
    /// On the page itself (not on a card): the card colour, so the tile stands out.
    var onPage = false
    /// Website icons are turned off: every login shows the same neutral globe instead of its letter.
    var globe = false

    var body: some View {
        RoundedRectangle(cornerRadius: PA.Radius.control, style: .continuous)
            .fill(onPage ? Color.paSurface : Color.paSurface2)
            .frame(width: size, height: size)
            .overlay {
                if let symbol {
                    Image(systemName: symbol).font(.body.weight(.medium)).foregroundStyle(Color.paAccent)
                } else if globe {
                    Image(systemName: "globe").font(.body.weight(.medium)).foregroundStyle(Color.paMuted)
                } else {
                    Text(String(text.trimmingCharacters(in: .whitespaces).first ?? "?").uppercased())
                        .font(.body.weight(.semibold)).foregroundStyle(Color.paInk2)
                }
            }
            .accessibilityHidden(true)
    }
}

/// The radio mark at the end of a choice row: a filled check when selected, an empty ring
/// otherwise (shape and colour, never colour alone).
struct SelectionMark: View {
    let selected: Bool

    var body: some View {
        Image(systemName: selected ? "checkmark.circle.fill" : "circle")
            .font(.title3)
            .foregroundStyle(selected ? Color.paAccent : Color.paMuted)
            .accessibilityHidden(true)
    }
}

/// The context row of a prompt: what is being decided and for which site, leading-aligned.
struct PromptHeader: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    /// The site (its first letter is shown), unless `symbol` is set.
    var site = ""
    var symbol: String? = nil
    let title: String
    var subtitle: String? = nil
    #if os(macOS)
    private static let tile: CGFloat = 36
    /// The sheet's window colour is close to the card colour: the tile keeps its own grey.
    private static let onPage = false
    #else
    private static let tile: CGFloat = 44
    private static let onPage = true
    #endif

    var body: some View {
        HStack(alignment: .center, spacing: PA.Space.m) {
            // Large text: the words get the whole width.
            if !typeSize.isAccessibilitySize { InitialTile(text: site, symbol: symbol, size: Self.tile, onPage: Self.onPage) }
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.title3.weight(.semibold)).foregroundStyle(Color.paInk)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isHeader)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle).font(.subheadline).foregroundStyle(Color.paMuted)
                        .lineLimit(typeSize.isAccessibilitySize ? nil : 2).truncationMode(.middle)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 0)
        }
    }
}

/// The logo mark and "PassAuth", at the leading edge of a prompt's bar.
struct BrandMark: View {
    var body: some View {
        HStack(spacing: PA.Space.s) {
            LogoMark(height: 22)
            Text("PassAuth").font(.headline).foregroundStyle(Color.paInk).lineLimit(1)
        }
        .fixedSize()
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("PassAuth")
    }
}

/// Countdown for a verification code, drawn in the PassAuth shield gradient.
struct TotpRing: View {
    let remaining: Int
    let period: Int
    /// Grows with the text size setting, so the seconds stay readable.
    @ScaledMetric(relativeTo: .body) var size: CGFloat = 28

    var body: some View {
        let low = remaining <= 5
        let fraction = Double(remaining) / Double(max(period, 1))
        ZStack {
            Circle().stroke(Color.paLine, lineWidth: 3)
            Circle()
                .trim(from: 0, to: fraction)
                .stroke(low ? AnyShapeStyle(Color.paDanger) : AnyShapeStyle(LinearGradient(colors: [Color.Brand.blue, Color.Brand.cyan], startPoint: .top, endPoint: .bottom)),
                        style: StrokeStyle(lineWidth: 3, lineCap: .round))
                .rotationEffect(.degrees(-90))
            Text("\(remaining)").font(.system(size: size * 0.36, weight: .semibold).monospacedDigit()).foregroundStyle(low ? Color.paDanger : Color.paMuted)
        }
        .frame(width: size, height: size)
        .accessibilityElement()
        .accessibilityLabel("\(remaining) seconds left")
    }
}

/// Strength scales of the web vault: master passwords (`ui.tsx` `strength`: Weak < 50 bits,
/// Fair < 65, Good < 80, else Strong) and generated / item passwords (the generator's scale).
enum StrengthScale {
    case masterPassword, generated

    func level(_ bits: Double) -> (label: String, level: Int) {
        let (fair, good, strong): (Double, Double, Double) = self == .masterPassword ? (AccountSecurityLogic.weakBits, 65, 80) : (40, 60, 80)
        return bits < fair ? ("Weak", 1) : bits < good ? ("Fair", 2) : bits < strong ? ("Good", 3) : ("Strong", 4)
    }
}

/// Password strength from the core's estimate (bits of entropy), same thresholds as the web vault.
struct StrengthMeter: View {
    let password: String
    /// Keep the meter's height while empty (the layout doesn't jump on the first key).
    var reserveSpace = false
    var scale = StrengthScale.generated

    var body: some View {
        if password.isEmpty && reserveSpace {
            VStack(alignment: .leading, spacing: 4) {
                Capsule().fill(Color.paLine).frame(height: 4)
                Text("Strength").font(.caption).foregroundStyle(Color.paMuted)
            }
            .accessibilityHidden(true)
        } else if !password.isEmpty {
            let (label, level) = scale.level(estimateBits(password: password))
            let color: Color = level == 1 ? .paDanger : level == 2 ? (scale == .masterPassword ? .paWarn : .paAccent) : .paOk
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 4) {
                    ForEach(0..<4, id: \.self) { i in
                        Capsule().fill(i < level ? color : Color.paLine).frame(height: 4)
                    }
                }
                Text("Strength: \(label)").font(.caption).foregroundStyle(Color.paMuted)
            }
            .accessibilityElement(children: .combine)
        }
    }
}

// MARK: Inputs

#if os(iOS)
// The macOS AutoFill extension has its own inputs (desktop/macos/AutoFill/MacViews.swift).

/// A labelled text box: the label sits above the box, never inside it.
struct LabeledInput: View {
    let label: String
    @Binding var text: String
    var prompt: String? = nil
    var mono = false
    var keyboard: UIKeyboardType = .default
    var content: UITextContentType? = nil
    var autocap: TextInputAutocapitalization = .sentences
    /// No autocorrection (addresses, keys, user names).
    var plain: Bool { mono || keyboard == .URL || keyboard == .emailAddress || content == .username }
    var multiline = false
    var identifier: String? = nil
    /// Lets the screen put the keyboard focus here.
    var focus: FocusState<Bool>.Binding? = nil
    @FocusState private var ownFocus: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.caption).foregroundStyle(Color.paMuted)
            Group {
                if multiline {
                    TextField("", text: $text, prompt: prompt.map { Text($0) }, axis: .vertical).lineLimit(3...12)
                } else {
                    TextField("", text: $text, prompt: prompt.map { Text($0) })
                }
            }
            .font(mono ? .body.monospaced() : .body)
            .keyboardType(keyboard)
            .textContentType(content)
            .textInputAutocapitalization(autocap)
            .autocorrectionDisabled(plain)
            .focused(focus ?? $ownFocus)
            .accessibilityLabel(label)
            .accessibilityIdentifier(identifier ?? label)
        }
        .padding(.vertical, 2)
    }
}

/// Password-style input with reveal, optional generate button and the label above the box.
struct SecretInput: View {
    let label: String
    @Binding var text: String
    var mono = true
    var content: UITextContentType? = .password
    var onGenerate: (() -> Void)? = nil
    var identifier: String? = nil
    /// Return key (prompts: the field's own action).
    var submit: (() -> Void)? = nil
    /// Lets the screen put the keyboard focus here.
    var focus: FocusState<Bool>.Binding? = nil
    /// Starts readable (a field that is typed in for the first time).
    var startRevealed = false
    @State private var revealed: Bool?
    @FocusState private var ownFocus: Bool

    private var reveal: Bool { revealed ?? startRevealed }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.caption).foregroundStyle(Color.paMuted)
            // Small spacing: the icon buttons' 44 pt hit areas already keep them apart.
            HStack(spacing: 4) {
                Group {
                    if reveal {
                        TextField("", text: $text).font(mono ? .body.monospaced() : .body)
                    } else {
                        SecureField("", text: $text)
                    }
                }
                .textContentType(content)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .focused(focus ?? $ownFocus)
                .submitLabel(submit == nil ? .return : .go)
                .onSubmit { submit?() }
                .accessibilityLabel(label)
                .accessibilityIdentifier(identifier ?? label)
                Button { revealed = !reveal } label: {
                    Image(systemName: reveal ? "eye.slash" : "eye").iconTarget()
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(reveal ? "Hide \(label.lowercased())" : "Show \(label.lowercased())")
                if let onGenerate {
                    Button(action: onGenerate) { Image(systemName: "dice").iconTarget() }
                        .buttonStyle(.borderless)
                        .accessibilityLabel("Generate password")
                }
            }
        }
        .padding(.vertical, 2)
    }
}

/// The fields of the sign-in screens, for the keyboard focus.
enum AuthFocus: Hashable { case email, name, password, confirm, secretKey }

/// A boxed input for the sign-in screens (outside of forms). The Return key says what it does:
/// "next" moves on to the next field, "go" does the screen's action.
struct AuthField: View {
    let label: String
    @Binding var text: String
    var secure = false
    var mono = false
    var keyboard: UIKeyboardType = .default
    var content: UITextContentType? = nil
    var prompt: String? = nil
    var submit: (() -> Void)? = nil
    /// This field in the screen's focus, and the one Return moves on to (nil: Return submits).
    var focus: FocusState<AuthFocus?>.Binding? = nil
    var field: AuthFocus? = nil
    var next: AuthFocus? = nil
    @State private var reveal = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label).font(.subheadline.weight(.medium)).foregroundStyle(Color.paInk)
            HStack {
                Group {
                    if secure && !reveal {
                        SecureField("", text: $text, prompt: prompt.map { Text($0) })
                    } else {
                        TextField("", text: $text, prompt: prompt.map { Text($0) })
                            .font(mono ? .body.monospaced() : .body)
                    }
                }
                .keyboardType(keyboard)
                .textContentType(content)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(next != nil ? .next : submit != nil ? .go : .done)
                .onSubmit { if let next { focus?.wrappedValue = next } else { submit?() } }
                .modifier(FieldFocus(focus: focus, field: field))
                .accessibilityLabel(label)
                .accessibilityIdentifier(label)
                if secure {
                    Button { reveal.toggle() } label: { Image(systemName: reveal ? "eye.slash" : "eye").foregroundStyle(Color.paMuted).iconTarget() }
                        .accessibilityLabel(reveal ? "Hide \(label.lowercased())" : "Show \(label.lowercased())")
                }
            }
            .padding(.horizontal, PA.Space.m)
            .frame(minHeight: 48)
            .background(Color.paSurface, in: RoundedRectangle(cornerRadius: PA.Radius.control, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: PA.Radius.control, style: .continuous).stroke(Color.paStroke))
        }
    }
}

/// Ties a field to its screen's focus, where the screen has one.
private struct FieldFocus: ViewModifier {
    let focus: FocusState<AuthFocus?>.Binding?
    let field: AuthFocus?

    @ViewBuilder
    func body(content: Content) -> some View {
        if let focus, let field { content.focused(focus, equals: field) } else { content }
    }
}

#endif

/// The one filled button of a screen or prompt: full width, the brand blue (red when it
/// confirms something destructive).
struct PrimaryButton: View {
    let title: String
    var busy = false
    var enabled = true
    var destructive = false
    /// Never shortens its title (beside another button).
    var whole = false
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                if busy { ProgressView().tint(.white) }
                Text(title).fontWeight(.semibold).fixedSize(horizontal: whole, vertical: false)
            }
            .frame(maxWidth: .infinity, minHeight: 30)
        }
        .buttonStyle(.borderedProminent)
        .tint(destructive ? Color.paDangerFill : Color.paAccentFill)
        .controlSize(.large)
        #if os(iOS)
        .buttonBorderShape(.capsule)
        #endif
        .disabled(!enabled || busy)
    }
}

extension View {
    /// The tinted card of a notice, on a panel of its own: it can lie on the field of colour.
    func noticeFill(_ tint: Color) -> some View {
        background {
            ZStack { PanelFill(); tint }.clipShape(RoundedRectangle(cornerRadius: PA.Radius.card, style: .continuous))
        }
    }
}

struct Notice: View {
    enum Kind { case info, ok, error }
    let text: String
    var kind: Kind = .info

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: kind == .error ? "exclamationmark.triangle.fill" : kind == .ok ? "checkmark.circle.fill" : "info.circle.fill")
            Text(text).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .font(.subheadline)
        .foregroundStyle(kind == .error ? Color.paDanger : kind == .ok ? Color.paOk : Color.paAccentInk)
        .padding(PA.Space.m)
        .noticeFill(kind == .error ? Color.paDanger.opacity(0.12) : kind == .ok ? Color.paOk.opacity(0.12) : Color.paAccentSoft)
        .accessibilityElement(children: .combine)
    }
}

/// A warning about the current choice (e.g. a login in a shared vault): a warning sign and the
/// text in the danger colour; VoiceOver reads it as "Warning, …". Used by the iOS and the macOS
/// AutoFill sheets.
struct WarningNote: View {
    let text: String
    var identifier = "warning"

    var body: some View {
        Label {
            Text(text).fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: "exclamationmark.triangle.fill")
        }
        .font(.footnote.weight(.medium))
        .foregroundStyle(Color.paDanger)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Warning, \(text)")
        .accessibilityIdentifier(identifier)
    }
}

/// Error text under a form. VoiceOver speaks it when it appears and when it changes: screens
/// that show their error here announce nothing themselves.
struct ErrorText: View {
    let text: String?
    var body: some View {
        if let text {
            Text(text).font(.subheadline).foregroundStyle(Color.paDanger).frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityIdentifier("error")
                .onAppear { announce(text) }
                .onChange(of: text) { _, now in announce(now) }
        }
    }
}

/// Have VoiceOver say `text` now, without another announcement cutting it off.
@MainActor
func announce(_ text: String) {
    var spoken = AttributedString(text)
    spoken.accessibilitySpeechAnnouncementPriority = .high
    AccessibilityNotification.Announcement(spoken).post()
}

func hostOf(_ server: String) -> String { UrlMatcher.parse(server)?.host ?? server }

func formatDate(_ unixSeconds: Int64) -> String {
    Date(timeIntervalSince1970: TimeInterval(unixSeconds)).formatted(date: .abbreviated, time: .shortened)
}

func secondsLabel(_ s: Int) -> String {
    s < 60 ? "\(s) seconds" : "\(s / 60) minute\(s >= 120 ? "s" : "")"
}

/// Centered, scrollable column for the sign-in screens.
struct AuthFrame<Content: View>: View {
    let title: String
    var subtitle: String? = nil
    @ViewBuilder let content: Content

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                LogoMark(height: 60).padding(.top, 36)
                Text(title).font(.title2.weight(.semibold)).multilineTextAlignment(.center).foregroundStyle(Color.paInk)
                    .accessibilityAddTraits(.isHeader)
                if let subtitle {
                    Text(subtitle).font(.subheadline).foregroundStyle(Color.paMuted).multilineTextAlignment(.center)
                }
                VStack(spacing: 14) { content }
                    .padding(20)
                    .paPanel()
                    .padding(.top, 4)
            }
            .frame(maxWidth: 480)
            .padding(.horizontal, PA.Space.l)
            .padding(.bottom, 32)
            .frame(maxWidth: .infinity)
        }
        .scrollDismissesKeyboard(.interactively)
        #if os(iOS)
        .paControls()
        #endif
        .background { PaGround() }
    }
}
