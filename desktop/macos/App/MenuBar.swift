import AppKit
import PassAuthKit
import SwiftUI

/// The menu bar icon: the PassAuth shield; VoiceOver says whether the vault is open.
struct MenuBarLabel: View {
    let model: AppModel

    var body: some View {
        let open = model.state.loaded && model.state.status == .unlocked
        Image(nsImage: Self.icon)
            .accessibilityLabel(open ? "PassAuth, unlocked" : "PassAuth, locked")
    }

    /// The PassAuth shield as a template image (the menu bar tints it), 18 points high like the Tauri
    /// app's tray icon (App/Assets.xcassets/MenuBarIcon, the old icons/tray-template.png).
    private static let icon: NSImage = {
        guard let source = NSImage(named: "MenuBarIcon"), let image = source.copy() as? NSImage else {
            return NSImage(systemSymbolName: "lock.fill", accessibilityDescription: nil) ?? NSImage()
        }
        let height: CGFloat = 18
        image.size = NSSize(width: height * source.size.width / max(source.size.height, 1), height: height)
        image.isTemplate = true
        return image
    }()
}

/// The menu bar window: the vault's state, a search whose logins' user name, password and verification code
/// can be copied (the app's copy, cleared after the Clipboard setting), Lock, Open PassAuth and Quit.
/// Locked or signed out: Unlock / Sign in opens the window.
struct MenuBarContent: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings
    @Environment(\.dismiss) private var dismiss
    @State private var query = ""
    @FocusState private var searchFocused: Bool

    var body: some View {
        let s = model.state
        let unlocked = s.loaded && s.status == .unlocked && !s.twoStepRequired
        VStack(alignment: .leading, spacing: PA.Space.s) {
            header(s, unlocked: unlocked)
            if unlocked {
                TextField("Search vault", text: $query)
                    .textFieldStyle(.roundedBorder)
                    .focused($searchFocused)
                    .accessibilityIdentifier("menuBar.search")
                results()
            }
            if let notice = model.notice {
                Text(notice).font(.footnote).foregroundStyle(Color.paMuted)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            actions(s, unlocked: unlocked)
        }
        .padding(PA.Space.m)
        .frame(width: 320)
        .onAppear {
            query = ""
            searchFocused = unlocked
        }
    }

    private func header(_ s: AppState, unlocked: Bool) -> some View {
        HStack(spacing: PA.Space.s) {
            Image(systemName: unlocked ? "lock.open.fill" : "lock.fill")
                .foregroundStyle(unlocked ? Color.paAccent : Color.paMuted)
            VStack(alignment: .leading, spacing: 2) {
                Text("PassAuth").font(.headline)
                Text(statusText(s, unlocked: unlocked)).font(.footnote).foregroundStyle(Color.paMuted)
                    .lineLimit(1).truncationMode(.middle)
            }
            Spacer()
        }
    }

    private func statusText(_ s: AppState, unlocked: Bool) -> String {
        guard s.loaded else { return "Starting…" }
        switch s.status {
        case .unlocked: return unlocked ? "Unlocked · \(s.email)" : "Finish setting up two-step login"
        case .locked: return "Locked · \(s.email)"
        case .loggedOut, .setup: return "Not signed in"
        }
    }

    @ViewBuilder
    private func results() -> some View {
        let entries = MenuBarModel.results(model.repo.vault?.entries ?? [], query: query)
        if entries.isEmpty {
            Text(query.trimmingCharacters(in: .whitespaces).isEmpty ? "Search for a login to copy its details." : "No logins match.")
                .font(.footnote).foregroundStyle(Color.paMuted)
                .padding(.vertical, PA.Space.xs)
        } else {
            VStack(spacing: 2) {
                ForEach(entries) { e in MenuBarRow(entry: e) }
            }
        }
    }

    @ViewBuilder
    private func actions(_ s: AppState, unlocked: Bool) -> some View {
        if unlocked {
            menuButton("Lock PassAuth", "lock") { MacShell.shared.lockAll() }
                .accessibilityIdentifier("menuBar.lock")
        } else if s.loaded && s.status == .locked {
            menuButton("Unlock…", "lock.open") { openMainWindow() }
        } else if s.loaded && (s.status == .loggedOut || s.status == .setup) {
            menuButton("Sign In…", "person.crop.circle") { openMainWindow() }
        }
        menuButton("Open PassAuth", "macwindow") { openMainWindow() }
        menuButton("Settings…", "gearshape") {
            closePanel()
            // In front and with its Dock icon, or Settings opens behind the other apps.
            MacShell.shared.bringToFront()
            openSettings()
        }
        menuButton("Quit PassAuth", "power") { NSApp.terminate(nil) }
    }

    private func openMainWindow() {
        closePanel()
        MacShell.shared.showMainWindow(openWindow)
    }

    /// Closes this panel: it would stay open over the window it just opened.
    private func closePanel() {
        let panel = NSApp.keyWindow as? NSPanel
        dismiss()
        DispatchQueue.main.async {
            MainActor.assumeIsolated { if let panel, panel.isVisible { panel.orderOut(nil) } }
        }
    }

    private func menuButton(_ title: String, _ symbol: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Label(title, systemImage: symbol).frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
        }
        .buttonStyle(MenuRowStyle())
    }
}

/// A row of the menu bar panel: highlighted under the pointer, like a menu item.
private struct MenuRowStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        MenuRowBody(configuration: configuration)
    }

    private struct MenuRowBody: View {
        let configuration: ButtonStyleConfiguration
        @State private var hovering = false
        @Environment(\.isEnabled) private var enabled

        var body: some View {
            configuration.label
                .padding(.vertical, 4)
                .padding(.horizontal, 6)
                .foregroundStyle(hovering && enabled ? Color.white : Color.primary)
                .background(
                    RoundedRectangle(cornerRadius: 5, style: .continuous)
                        .fill(hovering && enabled ? Color.accentColor.opacity(configuration.isPressed ? 0.8 : 1) : .clear)
                )
                .onHover { hovering = $0 }
        }
    }
}

/// A login in the menu bar's search: its name and user name, and buttons to copy what it has.
private struct MenuBarRow: View {
    @Environment(AppModel.self) private var model
    let entry: Entry

    var body: some View {
        let s = ItemSummary(entry)
        let login = entry.item.login
        HStack(spacing: PA.Space.s) {
            VStack(alignment: .leading, spacing: 1) {
                Text(s.name).lineLimit(1)
                if !s.subtitle.isEmpty {
                    Text(s.subtitle).font(.footnote).foregroundStyle(Color.paMuted).lineLimit(1)
                }
            }
            Spacer(minLength: PA.Space.s)
            ForEach(MenuBarModel.copyActions(entry.item), id: \.self) { action in
                switch action {
                case .username:
                    copyButton("person", "Copy username") { model.copy(login?.username ?? "", "Username") }
                case .password:
                    copyButton("key", "Copy password") { model.copy(login?.password ?? "", "Password") }
                case .code:
                    copyButton("clock", "Copy verification code") { model.copyTotp(login?.totp ?? "") }
                }
            }
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .contain)
    }

    private func copyButton(_ symbol: String, _ help: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: symbol).frame(width: 24, height: 24).contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .help(help)
        .accessibilityLabel(help)
    }
}
