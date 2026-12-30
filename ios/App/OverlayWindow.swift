import Combine
import PassAuthKit
import SwiftUI
import UIKit

/// The privacy cover and the notices, in a window of their own above everything the app shows.
/// Sheets and full-screen covers are presented over the root view, so an overlay there would sit
/// behind them: a password in an open editor would end up in the app switcher's picture, and an
/// error from a sheet would never be seen. The window takes no touches, is never the key window,
/// and is hidden while there is nothing to show.
@MainActor
final class OverlayWindow {
    private var window: UIWindow?
    private var keyboardWatch: AnyCancellable?

    func attach(to scene: UIWindowScene, model: AppModel) {
        guard window?.windowScene !== scene else { return }
        let host = UIHostingController(rootView: OverlayContent().environment(model).tint(Color.paAccentInk))
        host.view.backgroundColor = .clear
        let w = UIWindow(windowScene: scene)
        w.windowLevel = .alert + 1
        w.backgroundColor = .clear
        w.isUserInteractionEnabled = false
        w.rootViewController = host
        window = w
        // The keyboard belongs to another window, so SwiftUI doesn't move this one's content out of
        // its way; and this window is hidden most of the time, so the content can't watch for it.
        keyboardWatch = NotificationCenter.default.publisher(for: UIResponder.keyboardWillChangeFrameNotification).sink { [weak w, weak model] n in
            guard let end = (n.userInfo?[UIResponder.keyboardFrameEndUserInfoKey] as? NSValue)?.cgRectValue else { return }
            MainActor.assumeIsolated {
                guard let w, let model else { return }
                let frame = w.convert(end, from: w.screen.coordinateSpace)
                // A floating or undocked iPad keyboard covers no edge.
                model.keyboardHeight = frame.maxY >= w.bounds.maxY - 1 ? max(w.bounds.maxY - frame.minY, 0) : 0
            }
        }
        update(model)
    }

    func update(_ model: AppModel) {
        window?.isHidden = !model.covered && model.notice == nil
    }
}

private struct OverlayContent: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let keyboard = model.keyboardHeight
        GeometryReader { g in
            ZStack(alignment: .bottom) {
                Color.clear
                NoticeView()
                    .padding(.bottom, keyboard > 0 ? max(keyboard - 48, 0) : model.state.status == .unlocked ? 40 + g.safeAreaInsets.bottom : g.safeAreaInsets.bottom)
                if model.covered { PrivacyCover() }
            }
            .ignoresSafeArea()
        }
        .ignoresSafeArea(.keyboard)
    }
}

// MARK: Secrets shown once

/// A secret the server or the app gives only once (a new Secret Key, recovery codes), kept in
/// memory until the user says it is saved: if the vault locks meanwhile, it is shown again after
/// unlocking instead of being lost.
struct UnsavedSecret: Identifiable, Equatable {
    enum Kind: Equatable {
        case secretKey(String, email: String, server: String)
        case recoveryCodes([String])
    }
    let id = UUID()
    let accountId: String
    let kind: Kind
}

/// Shows the account's unsaved secret again when the screen that had it is gone.
private struct UnsavedSecretSheet: ViewModifier {
    @Environment(AppModel.self) private var model
    @State private var shown: UnsavedSecret?

    func body(content: Content) -> some View {
        content
            .task(id: model.unsavedSecret?.id) {
                // The page that made it normally shows it itself.
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled, !model.showsSecret, let u = model.unsavedSecret, u.accountId == model.state.activeId else { return }
                shown = u
            }
            .sheet(item: $shown) { u in
                switch u.kind {
                case .secretKey(let key, let email, let server):
                    NewSecretKeySheet(secretKey: key, email: email, server: server) { done() }
                case .recoveryCodes(let codes):
                    RecoveryCodesSheet(codes: codes) { done() }
                }
            }
    }

    private func done() {
        model.secretSaved()
        shown = nil
    }
}

extension View {
    func unsavedSecretSheet() -> some View { modifier(UnsavedSecretSheet()) }

    /// Selecting text copies it past `Clipboard` (Universal Clipboard, never cleared): not for secrets,
    /// which have a Copy button.
    @ViewBuilder
    func selectable(_ on: Bool) -> some View {
        if on { textSelection(.enabled) } else { textSelection(.disabled) }
    }
}
