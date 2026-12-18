import SwiftUI
#if canImport(UIKit)
import UIKit
/// The platform's bitmap image (UIImage on iOS, NSImage on macOS).
typealias PlatformImage = UIImage
typealias PlatformFont = UIFont
#else
import AppKit
typealias PlatformImage = NSImage
typealias PlatformFont = NSFont
#endif

// Small helpers so the screens shared by the iOS app and the native Mac app (desktop/macos) use
// one spelling for what differs between the two platforms. No behaviour change on iOS.

extension Image {
    init(platformImage: PlatformImage) {
        #if canImport(UIKit)
        self.init(uiImage: platformImage)
        #else
        self.init(nsImage: platformImage)
        #endif
    }
}

enum Platform {
    /// True in the Mac app (screens shared with iOS pick their wording with it).
    static var isMac: Bool {
        #if os(macOS)
        true
        #else
        false
        #endif
    }

    /// Opens a web address in the default browser.
    @available(iOSApplicationExtension, unavailable)
    @MainActor static func open(_ url: URL) {
        #if canImport(UIKit)
        UIApplication.shared.open(url)
        #else
        NSWorkspace.shared.open(url)
        #endif
    }

    /// Reads `text` to VoiceOver users (results, errors) without moving the focus.
    @MainActor static func announce(_ text: String?) {
        guard let text else { return }
        #if canImport(UIKit)
        UIAccessibility.post(notification: .announcement, argument: text)
        #else
        guard let window = NSApp.keyWindow ?? NSApp.mainWindow else { return }
        NSAccessibility.post(element: window, notification: .announcementRequested, userInfo: [
            .announcement: text, .priority: NSAccessibilityPriorityLevel.high.rawValue,
        ])
        #endif
    }

    /// Tells VoiceOver the screen's content changed (a new prompt was shown).
    @MainActor static func screenChanged() {
        #if canImport(UIKit)
        UIAccessibility.post(notification: .screenChanged, argument: nil)
        #else
        if let window = NSApp.keyWindow { NSAccessibility.post(element: window, notification: .layoutChanged) }
        #endif
    }

    /// PassAuth's page in Settings (iOS) or the Privacy & Security settings (macOS).
    @available(iOSApplicationExtension, unavailable)
    @MainActor static func openAppSettings() {
        #if canImport(UIKit)
        if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
        #else
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy") { NSWorkspace.shared.open(url) }
        #endif
    }

    /// Copies plain, non-secret text (a version number) to the clipboard.
    @MainActor static func copyPlain(_ text: String) {
        #if canImport(UIKit)
        UIPasteboard.general.string = text
        #else
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #endif
    }
}

extension PlatformImage {
    /// A bitmap image of `cg` at its pixel size.
    static func from(cgImage cg: CGImage) -> PlatformImage {
        #if canImport(UIKit)
        UIImage(cgImage: cg)
        #else
        NSImage(cgImage: cg, size: NSSize(width: cg.width, height: cg.height))
        #endif
    }
}

// Text input traits: the iOS keyboard, content type and capitalization. macOS has no on-screen
// keyboard or capitalization; content types map to NSTextContentType (AutoFill on the Mac).
#if os(iOS)
typealias PAKeyboard = UIKeyboardType
typealias PATextContent = UITextContentType
typealias PAAutocap = TextInputAutocapitalization
#else
enum PAKeyboard { case `default`, URL, emailAddress, numberPad, phonePad, asciiCapable }
typealias PATextContent = NSTextContentType
struct PAAutocap: Sendable {
    static let never = PAAutocap(), characters = PAAutocap(), sentences = PAAutocap(), words = PAAutocap()
}
#endif

extension View {
    /// The keyboard, content type and capitalization of a text field (iOS); the content type
    /// only on macOS.
    func paInput(keyboard: PAKeyboard = .default, content: PATextContent? = nil, autocap: PAAutocap? = nil) -> some View {
        #if os(iOS)
        keyboardType(keyboard).textContentType(content).textInputAutocapitalization(autocap)
        #else
        textContentType(content)
        #endif
    }
}

/// A grouped list of sections: a List on iOS (inset cards); in the Mac app a grouped Form, the
/// macOS look for sections of rows (System Settings), since a macOS List has no grouped style.
struct PAGroupedList<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        #if PA_MAC_APP
        Form { content }.formStyle(.grouped)
        #else
        List { content }
        #endif
    }
}

extension View {
    /// Grouped list: inset cards on iOS, the inset list style on macOS.
    func paGroupedList() -> some View {
        #if os(iOS)
        listStyle(.insetGrouped)
        #else
        listStyle(.inset)
        #endif
    }

    /// Sections close together (iOS); macOS lists have no section spacing setting.
    func paCompactSections() -> some View {
        #if os(iOS)
        listSectionSpacing(.compact)
        #else
        self
        #endif
    }

    /// A search field that is always shown: in the navigation bar on iOS, the toolbar on macOS.
    func paSearchable(text: Binding<String>, prompt: String) -> some View {
        #if os(iOS)
        searchable(text: text, placement: .navigationBarDrawer(displayMode: .always), prompt: prompt)
        #else
        searchable(text: text, placement: .toolbar, prompt: prompt)
        #endif
    }

    /// A picker with several choices: its own list page on iOS, a menu on macOS.
    func paChoicePicker() -> some View {
        #if os(iOS)
        pickerStyle(.navigationLink)
        #else
        pickerStyle(.menu)
        #endif
    }

    /// A sheet's size: iOS sizes sheets itself; a macOS sheet would shrink to its content.
    func paSheetSize() -> some View {
        #if os(iOS)
        self
        #elseif PA_MAC_APP
        frame(minWidth: 560, idealWidth: 620, minHeight: 460, idealHeight: 680)
        #else
        frame(minWidth: 480, idealWidth: 540, minHeight: 420, idealHeight: 580)
        #endif
    }

    /// A page's navigation title, except in the Mac app's item pane, where it would replace the
    /// window's title.
    func paPageTitle(_ title: String) -> some View {
        #if PA_MAC_APP
        self
        #else
        navigationTitle(title)
        #endif
    }

    /// ⌘S saves in the Mac app's editors.
    func paSaveShortcut() -> some View {
        #if PA_MAC_APP
        keyboardShortcut("s", modifiers: .command)
        #else
        self
        #endif
    }

    /// Small, inline navigation title on iOS; macOS windows have no large titles.
    func paInlineTitle() -> some View {
        #if os(iOS)
        navigationBarTitleDisplayMode(.inline)
        #else
        self
        #endif
    }
}

extension ToolbarItemPlacement {
    /// Leading side of the bar (iOS top bar; macOS navigation area).
    static var paLeading: ToolbarItemPlacement {
        #if os(iOS)
        .topBarLeading
        #else
        .navigation
        #endif
    }

    /// Trailing side of the bar (iOS top bar; macOS primary actions).
    static var paTrailing: ToolbarItemPlacement {
        #if os(iOS)
        .topBarTrailing
        #else
        .primaryAction
        #endif
    }
}
