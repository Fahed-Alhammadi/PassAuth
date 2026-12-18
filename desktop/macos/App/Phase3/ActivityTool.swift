import PassAuthKit
import SwiftUI

/// The account's activity log, or one vault's (owners and admins), newest first, by day,
/// with "Show older" paging (the web vault's Activity page).
struct ActivityTool: View {
    @Environment(AppModel.self) private var model
    /// nil: the account's own activity.
    @State private var vaultId: String?
    @State private var events: [ActivityEvent] = []
    @State private var next: String?
    @State private var loading = false
    @State private var error: String?
    @State private var available: Bool?

    var body: some View {
        let vaults = (model.repo.vault?.vaults ?? []).filter { $0.role == .owner || $0.role == .admin }
        VStack(alignment: .leading, spacing: 12) {
            if vaults.count > 0 {
                Picker("Show", selection: $vaultId) {
                    Text("Your account").tag(String?.none)
                    ForEach(vaults) { v in Text(v.name).tag(Optional(v.id)) }
                }
                .frame(maxWidth: 360)
            }
            if available == false {
                ToolNote(text: "Your server doesn't keep an activity log. Update your PassAuth server to see it.")
            }
            if let error { ToolNote(text: error, warn: true) }
            List {
                ForEach(days, id: \.day) { group in
                    Section(group.day) {
                        ForEach(group.events) { e in row(e) }
                    }
                }
                if next != nil {
                    Button(loading ? "Loading…" : "Show older") { Task { await load(more: true) } }
                        .disabled(loading)
                }
            }
            .overlay {
                if events.isEmpty && !loading && error == nil && available != false {
                    ContentUnavailableView("No activity yet", systemImage: "clock")
                }
            }
        }
        .padding()
        .task(id: vaultId) { await load(more: false) }
    }

    private var days: [(day: String, events: [ActivityEvent])] {
        var out: [(day: String, events: [ActivityEvent])] = []
        for e in ActivityLog.collapseMoves(events) {
            let d = ToolDate.day(e.at)
            if out.last?.day == d { out[out.count - 1].events.append(e) } else { out.append((d, [e])) }
        }
        return out
    }

    private func row(_ e: ActivityEvent) -> some View {
        let vault = model.repo.vault
        let ctx = ActivityContext(me: model.repo.activeUserId, vault: vaultId,
                                  vaultName: { id in vault?.vaults.first { $0.id == id }?.name },
                                  itemName: { id in vault?.entries.first { $0.id == id }?.item.name })
        let t = ActivityLog.describe(e, ctx)
        return VStack(alignment: .leading, spacing: 2) {
            HStack(alignment: .firstTextBaseline) {
                if t.warn { Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange) }
                Text(t.text)
                Spacer()
                Text(Date(timeIntervalSince1970: TimeInterval(e.at)).formatted(date: .omitted, time: .shortened))
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
            if let d = t.detail { Text(d).font(.caption).foregroundStyle(.secondary) }
        }
        .accessibilityElement(children: .combine)
    }

    private func load(more: Bool) async {
        if available == nil { available = await model.repo.hasActivityLog() }
        guard available == true else { return }
        if !more { events = []; next = nil }
        loading = true
        defer { loading = false }
        do {
            let page = try await model.repo.activityPage(vaultId: vaultId, before: more ? next : nil)
            error = nil
            events += page.events
            next = page.next
        } catch {
            self.error = errorMessage(error)
        }
    }
}
