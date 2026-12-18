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
        // A start at login closes the window SwiftUI opens at launch (App/MacShell.swift).
        .onAppear { MacShell.shared.mainContentAppeared() }
        .onOpenURL { model.open($0) }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active {
                // The AutoFill extension may have rotated tokens or saved a passkey meanwhile.
                model.repo.store.reload()
                Task { await model.repo.refreshIfStale() }
            }
        }
        // Sign-in requests from new devices, listed when the window comes back. Live sync, the vault
        // timeout, the theme and the extensions' hand-off follow the state with or without a window
        // (App/MacShell.swift: PassAuth keeps running in the menu bar).
        .onChange(of: "\(scenePhase == .active)|\(state.activeId)|\(state.status)|\(state.twoStepRequired)", initial: true) { _, _ in
            if state.status == .unlocked && !state.twoStepRequired && scenePhase == .active {
                Task { await model.authRequests.refresh() }
            }
        }
    }
}
