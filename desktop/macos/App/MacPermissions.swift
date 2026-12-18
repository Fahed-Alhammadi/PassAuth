import AppKit
import AuthenticationServices
import PassAuthKit

/// The Mac app's side of `PermissionCenter` (ios/App/PermissionsViews.swift on iOS): the same
/// calls the shared screens make. Nothing is asked before the user starts a feature.
@MainActor
final class PermissionCenter {
    init(repo: VaultRepository) {}

    /// macOS asks for the local network itself the first time the app connects to it.
    func ensureLocalNetwork(for server: String) async -> Bool { true }

    /// Turn on PassAuth for AutoFill: macOS 15's request, else the AutoFill settings.
    static func turnOnAutofill(_ repo: VaultRepository) async -> Bool? {
        if #available(macOS 15.0, *) {
            let on = await withCheckedContinuation { (c: CheckedContinuation<Bool, Never>) in
                ASSettingsHelper.requestToTurnOnCredentialProviderExtension { c.resume(returning: $0) }
            }
            if on {
                repo.identities.invalidate()
                repo.refreshIdentities()
            }
            return on
        }
        await openAutofillSettings()
        return nil
    }

    /// System Settings → General → AutoFill & Passwords.
    static func openAutofillSettings() async {
        do { try await ASSettingsHelper.openCredentialProviderAppSettings() } catch { await openAppSettings() }
    }

    static func openAppSettings() async { Platform.openAppSettings() }
}
