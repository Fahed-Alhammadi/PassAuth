import PassAuthKit
import SwiftUI

/// Picks the screen for the active account's status (as the iOS `RootView`), plus the notice.
struct MacRootView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        let state = model.state
        ZStack {
            Color.paBackground.ignoresSafeArea()
            if !state.loaded {
                ProgressView()
            } else {
                Group {
                    switch state.status {
                    // The server requires two-step login and the account has none yet: only
                    // setting a method up (or signing out) until then.
                    case .locked where state.twoStepRequired, .unlocked where state.twoStepRequired:
                        NavigationStack { TwoStepRequiredView() }
                    case .setup: NavigationStack { SetupView() }.frame(maxWidth: 560)
                    case .loggedOut: NavigationStack { LoginView() }.frame(maxWidth: 560)
                    case .locked: NavigationStack { UnlockView() }.frame(maxWidth: 560)
                    case .unlocked: MainWindow()
                    }
                }
                // Switching accounts starts each screen fresh.
                .id(state.activeId + "|\(state.status)|\(state.twoStepRequired)")
            }
        }
        .overlay(alignment: .bottom) { NoticeView() }
        .onOpenURL { model.open($0) }
        .task { await model.repo.start() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active {
                // The AutoFill extension may have rotated tokens or saved a passkey meanwhile.
                model.repo.store.reload()
                Task { await model.repo.refreshIfStale() }
            }
        }
        // Live sync and sign-in requests from new devices: only with the active account unlocked.
        .onChange(of: "\(scenePhase == .active)|\(state.activeId)|\(state.status)|\(state.twoStepRequired)", initial: true) { _, _ in
            model.liveSync.update(foreground: scenePhase == .active)
            if state.status == .unlocked && !state.twoStepRequired {
                if scenePhase == .active { Task { await model.authRequests.refresh() } }
            } else {
                model.authRequests.clear()
            }
        }
        .onChange(of: state.settings.vaultTimeout) { _, _ in model.lockManager.settingsChanged() }
        .onChange(of: state.settings.theme, initial: true) { _, t in MacTheme.apply(t) }
        // The Safari and AutoFill extensions' sign-in hint (server, email, Secret Key; never tokens).
        .onChange(of: "\(state.loaded)|\(state.activeId)|\(state.status)|\(state.secretKeyStored)|\(state.accounts.map { "\($0.id):\($0.status)" })", initial: true) { _, _ in
            MacHandoff.update(model.repo)
        }
    }
}
