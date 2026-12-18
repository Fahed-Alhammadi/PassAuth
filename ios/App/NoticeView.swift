import SwiftUI

// App-wide overlays shared by the iOS app (PassAuthApp.swift) and the Mac app.

struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Color.paBackground.ignoresSafeArea()
            VStack(spacing: 14) {
                LogoMark(height: 72)
                Wordmark(size: 24)
            }
        }
        .accessibilityHidden(true)
    }
}

/// Short notices at the bottom (copy confirmations, errors of quick actions).
struct NoticeView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        if let text = model.notice {
            Text(text)
                .font(.subheadline)
                .foregroundStyle(.white)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .background(Color(white: 0.12).opacity(0.94), in: Capsule())
                .padding(.horizontal, 24)
                .padding(.bottom, 64)
                .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
                .accessibilityIdentifier("notice")
                .allowsHitTesting(false)
        }
    }
}
