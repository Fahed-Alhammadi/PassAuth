import PassAuthKit
import SwiftUI

/// Logins whose websites were set to a fixed match (Base domain, Host, Starts with, Exact), by
/// site: set the chosen sites' websites to "Default" so they follow the match setting. Sites
/// whose logins are all "Base domain" start chosen (the web vault's Website matching page).
struct MatchingTool: View {
    @Environment(AppModel.self) private var model
    @State private var chosen: Set<String> = []
    @State private var started = false
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        let report = model.repo.matchReport()
        VStack(alignment: .leading, spacing: 12) {
            ToolNote(text: "These logins have websites set to a fixed match. Set them to Default so they follow your match setting.")
            if model.repo.vault?.offline == true { ToolNote(text: "You're offline. Changing logins needs a connection to your server.", warn: true) }
            if let error { ToolNote(text: error, warn: true) }
            List(report.groups) { g in
                Toggle(isOn: Binding(get: { chosen.contains(g.domain) }, set: { on in
                    if on { chosen.insert(g.domain) } else { chosen.remove(g.domain) }
                })) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(g.domain).font(.headline)
                        Text(g.logins.map { $0.entry.item.name.isEmpty ? "Untitled" : $0.entry.item.name }.joined(separator: ", "))
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                        Text(Set(g.logins.flatMap { $0.urls.map { WebsiteMatching.label($0.match) } }).sorted().joined(separator: ", "))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .overlay {
                if report.groups.isEmpty { ContentUnavailableView("Every website uses Default", systemImage: "checkmark.circle") }
            }
            if report.left > 0 {
                ToolNote(text: "\(report.left) websites keep their own rule (Regular expression or Never) and aren't listed.")
            }
            HStack {
                Spacer()
                Button("Set \(chosen.count) to Default") { apply(report) }
                    .disabled(chosen.isEmpty || busy)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding()
        .onAppear {
            guard !started else { return }
            started = true
            chosen = Set(report.groups.filter(\.onlyBaseDomain).map(\.domain))
        }
    }

    private func apply(_ report: MatchReport) {
        busy = true
        Task {
            defer { busy = false }
            do {
                let done = try await model.repo.applyDefaultMatch(report.groups, domains: chosen)
                error = nil
                chosen = []
                model.notify("\(done.websites) websites in \(done.logins) logins now use Default.")
            } catch {
                self.error = errorMessage(error)
            }
        }
    }
}
