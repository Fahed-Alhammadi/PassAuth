import AppKit
import UniformTypeIdentifiers

/// The Mac app's `ShareSheet` (the iOS share sheet in ios/App/SendViews.swift): a file (a
/// decrypted attachment) is saved where the user picks with a save panel; text (a Send link)
/// goes through the system share menu. The completion runs once the file was saved or the panel
/// closed, so a decrypted copy is deleted right after.
@MainActor
enum ShareSheet {
    private static var panel: NSSavePanel?
    private static var pending: (() -> Void)?

    static func present(items: [Any], completion: (() -> Void)? = nil) {
        dismissAll()
        if let file = items.first as? URL, file.isFileURL {
            let p = NSSavePanel()
            p.nameFieldStringValue = file.lastPathComponent
            p.canCreateDirectories = true
            panel = p
            pending = completion
            p.begin { response in
                if response == .OK, let dest = p.url {
                    try? FileManager.default.removeItem(at: dest)
                    try? FileManager.default.copyItem(at: file, to: dest)
                }
                finish(p)
            }
            return
        }
        defer { completion?() }
        guard let view = NSApp.keyWindow?.contentView else { return }
        NSSharingServicePicker(items: items).show(relativeTo: .zero, of: view, preferredEdge: .minY)
    }

    /// Close the save panel on screen, if any, and run its completion (deleting the file).
    static func dismissAll() {
        guard let p = panel else { return }
        p.cancel(nil)
        finish(p)
    }

    private static func finish(_ p: NSSavePanel) {
        guard panel === p else { return }
        panel = nil
        let done = pending
        pending = nil
        done?()
    }
}
