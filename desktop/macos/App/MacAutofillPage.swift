import AppKit
import PassAuthKit
import SwiftUI

/// Settings → AutoFill on this Mac: whether PassAuth is turned on as the Mac's AutoFill provider (with
/// the way to System Settings), and the AutoFill options shared with the AutoFill extension through
/// the Keychain item it reads on every request (`DesktopSettings`, as the desktop app's
/// Settings → This app → "AutoFill on this Mac" wrote them).
struct MacAutofillPage: View {
    @Environment(AppModel.self) private var model
    @State private var enabled: Bool?

    var body: some View {
        let s = model.state.settings
        Section {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: enabled == true ? "checkmark.circle.fill" : "key.viewfinder")
                    .font(.title2).foregroundStyle(enabled == true ? Color.paOk : Color.paAccent)
                VStack(alignment: .leading, spacing: 4) {
                    Text(enabled == true ? "PassAuth fills passwords and passkeys" : "Use PassAuth for AutoFill").font(.headline)
                    Text(enabled == true
                        ? "Your logins appear in Safari's AutoFill list and in apps, and PassAuth offers to save and use passkeys."
                        : "Turn on PassAuth in System Settings → General → AutoFill & Passwords to fill logins, passkeys and verification codes in Safari and other apps.")
                        .font(.subheadline).foregroundStyle(Color.paMuted)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.vertical, 4)
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("autofillStatus")
            .accessibilityValue(enabled == true ? "on" : enabled == false ? "off" : "unknown")
            HStack {
                if enabled == false, #available(macOS 15.0, *) {
                    Button("Turn on AutoFill…") {
                        Task { if let on = await PermissionCenter.turnOnAutofill(model.repo) { enabled = on } }
                    }
                }
                Button("Open AutoFill Settings…") {
                    Task { await PermissionCenter.openAutofillSettings() }
                }
            }
        } footer: {
            Text("PassAuth gives macOS only the website, user name and passkey ID of your logins for the suggestions; passwords and codes stay encrypted until you pick one.")
        }
        .task { await refreshState() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task { await refreshState() }
        }
        Section {
            Picker("Default URI match detection", selection: Binding(get: { s.defaultMatch }, set: { v in
                Task { await DesktopSettings.set(v, model.repo) }
            })) {
                ForEach(defaultMatches, id: \.0) { Text($0.1).tag($0.0) }
            }
            .accessibilityIdentifier("autofill.defaultMatch")
        } header: {
            Text("Filling")
        } footer: {
            Text("\(matchHelp(s.defaultMatch)) Applies to websites set to \"Default\" in an item. Also shown in the AutoFill sheet's settings; the most recent change applies.")
        }
        Section {
            Toggle("Suggest every login in Safari's AutoFill list", isOn: Binding(get: { s.suggestAllLogins }, set: { v in
                Task { await DesktopSettings.set(model.repo) { $0.suggestAllLogins = v; $0.suggestAllLoginsChosen = true } }
            }))
            .accessibilityIdentifier("autofill.suggestAll")
        } footer: {
            Text("Also suggest logins set to Host, Exact or Starts with, and logins that share a user name on one domain. Logins on a domain where you have logins on several addresses (such as radarr.example.com and cloudy.example.com) are never suggested by Safari: they are under \"PassAuth…\" in the list, with the login for the page first.")
        }
        Section {
            Toggle("Fill at once when one login matches", isOn: Binding(get: { s.fillSingleMatch }, set: { v in
                Task { await DesktopSettings.set(model.repo) { $0.fillSingleMatch = v } }
            }))
            .accessibilityIdentifier("autofill.fillSingle")
        } footer: {
            Text("When you choose \"PassAuth…\" in Safari's AutoFill list and only one login is saved for the page, it is filled without showing the list.")
        }
        Section {
            Toggle("Copy verification code after filling", isOn: Binding(get: { s.autoCopyTotp }, set: { v in
                Task { await model.repo.updateSettings { $0.autoCopyTotp = v } }
            }))
            Picker("Clear clipboard", selection: Binding(get: { s.clearClipboard }, set: { v in
                Task { await model.repo.updateSettings { $0.clearClipboard = v } }
            })) {
                Text("Never").tag(0)
                ForEach([10, 20, 30, 60, 120, 300], id: \.self) { Text("After \(secondsLabel($0))").tag($0) }
            }
        } header: {
            Text("Clipboard")
        } footer: {
            Text("After filling a login that has an authenticator key, the current code is copied so you can paste it. Everything PassAuth copies is marked as private, so clipboard history apps skip it. What you copy in this window is cleared after the time you choose, if it is still on the clipboard; the code copied after filling is not.")
        }
    }

    @MainActor
    private func refreshState() async {
        let on = await CredentialIdentitySync.isEnabled()
        if on && enabled != true {
            // Just turned on: write the identities again.
            model.repo.identities.invalidate()
            model.repo.refreshIdentities()
        }
        enabled = on
    }
}
