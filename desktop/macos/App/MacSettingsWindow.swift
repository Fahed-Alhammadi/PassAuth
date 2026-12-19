import PassAuthKit
import SwiftUI

/// The Settings window (⌘,): a sidebar of panes, each the iOS Settings page made for the Mac
/// (`SettingsPageView`), with AutoFill on this Mac in place of the iPhone's AutoFill page. Locked or
/// signed out, only Appearance and About; everything about the account needs the open vault.
struct MacSettingsWindow: View {
    @Environment(AppModel.self) private var model
    @State private var pane: MacSettingsPane? = .account

    var body: some View {
        let s = model.state
        let unlocked = s.loaded && s.status == .unlocked && !s.twoStepRequired
        let panes = MacSettingsPane.available(unlocked: unlocked)
        let shown = pane.flatMap { panes.contains($0) ? $0 : nil } ?? panes[0]
        NavigationSplitView {
            List(selection: $pane) {
                ForEach(panes, id: \.self) { p in
                    Label(p.title, systemImage: p.symbol).tag(p)
                        .accessibilityIdentifier("settingsPane.\(p.rawValue)")
                }
            }
            .listStyle(.sidebar)
            .safeAreaInset(edge: .bottom) {
                if !unlocked {
                    Text("Unlock PassAuth to change your account's settings.")
                        .font(.footnote).foregroundStyle(Color.paMuted)
                        .padding(PA.Space.m)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .navigationSplitViewColumnWidth(min: 190, ideal: 210, max: 260)
            // A settings window keeps its list of panes: no button to hide it.
            .toolbar(removing: .sidebarToggle)
        } detail: {
            NavigationStack {
                if shown == .thisMac {
                    // Start at login, the Dock icon (App/ThisMacSettings.swift): locked or signed out too.
                    ThisMacSettings()
                } else if shown == .updates {
                    // Sparkle (App/Updater.swift): works locked or signed out too.
                    Form { UpdateSettingsSection() }
                        .formStyle(.grouped)
                        .navigationTitle(MacSettingsPane.updates.title)
                } else {
                    SettingsPageView(page: page(shown))
                        .navigationDestination(for: SettingsPage.self) { SettingsPageView(page: $0) }
                }
            }
            // Another pane or account starts the page fresh (no pushed page of the last one).
            .id("\(shown.rawValue)|\(s.activeId)")
        }
        .frame(minWidth: 720, idealWidth: 780, minHeight: 520, idealHeight: 620)
        // Locked meanwhile: highlight the pane that is shown.
        .onChange(of: unlocked, initial: true) { _, now in
            if let p = pane, !MacSettingsPane.available(unlocked: now).contains(p) { pane = MacSettingsPane.available(unlocked: now).first }
        }
        .overlay(alignment: .bottom) { NoticeView() }
        // PassAuth → About PassAuth (App/MacCommands.swift): show that pane, open or not yet open.
        .onChange(of: MacSettingsRouter.shared.requested, initial: true) { _, wanted in
            guard let wanted else { return }
            pane = wanted
            MacSettingsRouter.shared.requested = nil
        }
    }

    private func page(_ p: MacSettingsPane) -> SettingsPage {
        switch p {
        case .account: .account
        case .security: .security
        case .autofill: .autofill
        case .vault: .vault
        case .appearance: .appearance
        case .about, .updates, .thisMac: .about
        }
    }
}
