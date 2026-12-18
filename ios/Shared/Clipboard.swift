import Foundation
import os
import PassAuthCore
import UniformTypeIdentifiers
#if canImport(UIKit)
import UIKit
#else
import AppKit
#endif

/// Clipboard copies: this device only (no Universal Clipboard), expiring after the user's
/// clearing delay (seconds, 0 = never). Used by the app and the AutoFill extension.
public enum Clipboard {
    public static func copy(_ text: String, clearAfter: Int) {
        #if canImport(UIKit)
        var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
        if clearAfter > 0 { options[.expirationDate] = Date().addingTimeInterval(TimeInterval(clearAfter)) }
        UIPasteboard.general.setItems([[UTType.plainText.identifier: text]], options: options)
        #else
        // macOS: marked concealed and transient (clipboard managers and Universal Clipboard
        // skip it). The Mac app clears its copy after `clearAfter` seconds unless something newer
        // was copied meanwhile. In the AutoFill extension the process ends right after the request,
        // so the timer never fires there (its settings say the copy isn't cleared).
        let pb = NSPasteboard.general
        pb.clearContents()
        let item = NSPasteboardItem()
        item.setString(text, forType: .string)
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        pb.writeObjects([item])
        guard clearAfter > 0 else { return }
        let own = pb.changeCount
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(clearAfter))
            let pb = NSPasteboard.general
            if shouldClear(ownCount: own, currentCount: pb.changeCount) { pb.clearContents() }
        }
        #endif
    }

    #if os(macOS)
    /// Clear only PassAuth's own copy: any later copy (ours or anyone's) changes the count.
    public static func shouldClear(ownCount: Int, currentCount: Int) -> Bool { ownCount == currentCount }
    #endif

    /// The current code of an authenticator key, or nil if the key isn't valid.
    public static func totp(_ secret: String?, at date: Date = Date()) -> String? {
        guard let s = secret?.trimmingCharacters(in: .whitespaces), !s.isEmpty else { return nil }
        return try? totpCode(secret: s, unixSeconds: UInt64(date.timeIntervalSince1970)).code
    }
}

/// Process memory (AutoFill extensions have a hard limit).
public enum MemoryStats {
    /// Current and peak physical footprint in bytes (what the system's memory limit counts).
    public static func footprint() -> (current: UInt64, peak: UInt64) {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) }
        }
        guard kr == KERN_SUCCESS else { return (0, 0) }
        return (info.phys_footprint, UInt64(info.ledger_phys_footprint_peak))
    }

    /// Bytes this process can still allocate before reaching its limit; nil where the system
    /// doesn't say (the simulator, which has no extension memory limit).
    public static func available() -> UInt64? {
        #if os(iOS)
        let n = os_proc_available_memory()
        return n > 0 ? UInt64(n) : nil
        #else
        return nil
        #endif
    }

    public static func mb(_ bytes: UInt64) -> String { String(format: "%.1f MB", Double(bytes) / 1_048_576) }
}
