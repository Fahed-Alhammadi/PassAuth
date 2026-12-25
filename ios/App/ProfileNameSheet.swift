import PassAuthKit
import SwiftUI

/// Settings → Account → Name: the name shown to people who share vaults with the user.
struct ProfileNameSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name: String
    @State private var busy = false
    @State private var error: String?
    @FocusState private var focused: Bool

    init(name: String) { _name = State(initialValue: name) }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledInput(label: "Your name", text: $name, content: .name, autocap: .words, identifier: "profile.name", focus: $focused)
                    ErrorText(text: error)
                } footer: {
                    Text("People you share vaults with see it.")
                }
                .paRow()
            }
            .paList()
            .navigationTitle("Name")
            .navigationBarTitleDisplayMode(.inline)
            .paNavBar()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() }.disabled(busy) }
                ToolbarItem(placement: .confirmationAction) {
                    if busy { ProgressView() } else { Button("Save", action: save).fontWeight(.semibold).accessibilityIdentifier("profile.save") }
                }
            }
        }
        .presentationDetents([.medium, .large])
        .interactiveDismissDisabled(busy)
        .onAppear { focused = true }
    }

    private func save() {
        guard !busy else { return }
        busy = true
        error = nil
        Task {
            do {
                try await model.repo.setName(name)
                model.notify("Name saved.")
                dismiss()
            } catch {
                self.error = errorMessage(error)
            }
            busy = false
        }
    }
}
