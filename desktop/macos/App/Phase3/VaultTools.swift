import PassAuthKit
import SwiftUI

/// The vault tools of the Mac app (the web vault's Import, Activity, Password health tools,
/// Vaults and "Open a Send link"). The main window shows them from its Tools menu, one sheet at a time.
enum VaultTool: String, Identifiable, CaseIterable {
    case vaults, importFile, activity, duplicates, matching, openSend
    var id: String { rawValue }

    var title: String {
        switch self {
        case .vaults: "Vaults and sharing"
        case .importFile: "Import"
        case .activity: "Activity"
        case .duplicates: "Duplicate logins"
        case .matching: "Website matching"
        case .openSend: "Open a Send link"
        }
    }

    var symbol: String {
        switch self {
        case .vaults: "shippingbox"
        case .importFile: "square.and.arrow.down"
        case .activity: "clock.arrow.circlepath"
        case .duplicates: "rectangle.on.rectangle"
        case .matching: "globe"
        case .openSend: "paperplane"
        }
    }
}

/// What the main window's Tools menu opens: a tool, or the history of one item.
enum ToolSheet: Identifiable {
    case tool(VaultTool)
    case history(String)
    var id: String {
        switch self {
        case .tool(let t): t.rawValue
        case .history(let id): "history:\(id)"
        }
    }
}

/// The Tools menu of the main window's toolbar.
struct VaultToolsMenu: View {
    /// The item selected now (its history), if any.
    let itemId: String?
    @Binding var sheet: ToolSheet?

    var body: some View {
        Menu {
            ForEach(VaultTool.allCases) { t in
                Button { sheet = .tool(t) } label: { Label(t.title, systemImage: t.symbol) }
            }
            Divider()
            Button {
                if let itemId { sheet = .history(itemId) }
            } label: {
                Label("Item history", systemImage: "clock")
            }
            .disabled(itemId == nil)
        } label: {
            Label("Tools", systemImage: "wrench.and.screwdriver")
        }
        .help("Vault tools")
        .accessibilityIdentifier("vault.tools")
    }
}

/// The sheet behind the Tools menu: the tool with a title and a Done button.
struct ToolSheetView: View {
    let sheet: ToolSheet
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            content
                .navigationTitle(title)
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { dismiss() }
                    }
                }
        }
        .frame(minWidth: 560, idealWidth: 640, minHeight: 480, idealHeight: 620)
    }

    private var title: String {
        switch sheet {
        case .tool(let t): t.title
        case .history: "Item history"
        }
    }

    @ViewBuilder private var content: some View {
        switch sheet {
        case .tool(.vaults): VaultsTool()
        case .tool(.importFile): ImportTool()
        case .tool(.activity): ActivityTool()
        case .tool(.duplicates): DuplicatesTool()
        case .tool(.matching): MatchingTool()
        case .tool(.openSend): OpenSendTool()
        case .history(let id): HistoryTool(itemId: id)
        }
    }
}

/// A short line of help or status under a tool's heading.
struct ToolNote: View {
    let text: String
    var warn = false
    var body: some View {
        Text(text)
            .font(.callout)
            .foregroundStyle(warn ? Color.orange : Color.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// Dates as the tools show them ("18 Dec 2026 at 14:05").
enum ToolDate {
    static func text(_ unix: Int64) -> String {
        Date(timeIntervalSince1970: TimeInterval(unix)).formatted(date: .abbreviated, time: .shortened)
    }

    static func day(_ unix: Int64) -> String {
        Date(timeIntervalSince1970: TimeInterval(unix)).formatted(date: .complete, time: .omitted)
    }
}
