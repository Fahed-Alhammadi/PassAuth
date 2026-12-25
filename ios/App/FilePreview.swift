import PassAuthKit
import QuickLook
import SwiftUI
import UIKit

/// Shows a decrypted attachment inside the app with the system's preview (its own share button is
/// in the bar). The file is the protected temporary one the download made: it is deleted when the
/// preview closes, however it closes, and the preview goes when the vault does. A file shared from
/// the preview stays until then: the share sheet sits on top of it, so the preview can't close first.
@MainActor
enum FilePreview {
    /// The preview on screen and what to do once it is gone (run once).
    private static weak var shown: Preview?

    /// Whether the system can show this file; if not, it goes to the share sheet.
    static func canShow(_ url: URL) -> Bool { QLPreviewController.canPreview(url as NSURL) }

    static func present(_ url: URL, completion: @escaping () -> Void) {
        dismiss()
        guard let scene = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first(where: { $0.activationState == .foregroundActive }),
              var top = scene.keyWindow?.rootViewController else {
            completion()
            return
        }
        while let next = top.presentedViewController { top = next }
        let vc = Preview(url: url, completion: completion)
        // In a bar of our own: presented alone, the system opens pictures full screen without a
        // visible way out.
        let bar = UINavigationController(rootViewController: vc)
        bar.modalPresentationStyle = .fullScreen
        bar.view.tintColor = UIColor(Color.paAccent)
        shown = vc
        top.present(bar, animated: true)
    }

    /// Close the preview with everything on it (the vault closed) and delete its file.
    static func dismiss() {
        guard let vc = shown else { return }
        shown = nil
        (vc.navigationController ?? vc).presentingViewController?.dismiss(animated: false)
        vc.finish()
    }

    final class Preview: QLPreviewController, @preconcurrency QLPreviewControllerDataSource, @preconcurrency QLPreviewControllerDelegate {
        private let url: URL
        private var completion: (() -> Void)?

        init(url: URL, completion: @escaping () -> Void) {
            self.url = url
            self.completion = completion
            super.init(nibName: nil, bundle: nil)
            dataSource = self
            delegate = self
            let done = UIBarButtonItem(systemItem: .done, primaryAction: UIAction { [weak self] _ in self?.dismiss(animated: true) })
            done.accessibilityIdentifier = "preview.done"
            navigationItem.leftBarButtonItem = done
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) { fatalError("not used") }

        func finish() {
            completion?()
            completion = nil
        }

        func numberOfPreviewItems(in controller: QLPreviewController) -> Int { 1 }

        func previewController(_ controller: QLPreviewController, previewItemAt index: Int) -> QLPreviewItem { url as NSURL }

        /// Marking up would write another copy: the file on the server is the one that counts.
        func previewController(_ controller: QLPreviewController, editingModeFor previewItem: QLPreviewItem) -> QLPreviewItemEditingMode { .disabled }

        func previewControllerDidDismiss(_ controller: QLPreviewController) { finish() }

        /// Also when the screen below it was closed.
        override func viewDidDisappear(_ animated: Bool) {
            super.viewDidDisappear(animated)
            if isBeingDismissed || navigationController?.isBeingDismissed == true || presentingViewController == nil { finish() }
        }
    }
}
