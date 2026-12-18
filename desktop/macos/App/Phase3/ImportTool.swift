import AppKit
import PassAuthKit
import SwiftUI
import UniformTypeIdentifiers

/// Import an export file from another password manager or from PassAuth: the file is read on this
/// Mac by the core's importers, a preview says what it holds, then each item is saved into the
/// chosen vault as an ordinary new item (encrypted here, like every save).
struct ImportTool: View {
    @Environment(AppModel.self) private var model
    @State private var fileName: String?
    @State private var fileData: Data?
    @State private var needsPassword = false
    @State private var password = ""
    @State private var preview: ImportPreview?
    @State private var ids: [String] = []
    @State private var vaultId = ""
    @State private var done = 0
    @State private var saving = false
    @State private var finished = false
    @State private var error: String?

    var body: some View {
        let writable = (model.repo.vault?.vaults ?? []).filter { $0.role != .read && !$0.unopenable }
        Form {
            Section {
                HStack {
                    Text(fileName ?? "No file chosen").foregroundStyle(fileName == nil ? .secondary : .primary)
                    Spacer()
                    Button("Choose File…", action: choose).disabled(saving)
                }
            } footer: {
                Text("Supported: \(ImportPlan.formatLabels.values.sorted().joined(separator: ", ")). The file is read on this Mac and never sent anywhere.")
            }
            if needsPassword {
                Section("This file has a password") {
                    SecureField("File password", text: $password).onSubmit(read)
                    HStack {
                        Spacer()
                        Button("Open", action: read).disabled(password.isEmpty)
                    }
                }
            }
            if let error {
                Section { ToolNote(text: error, warn: true) }
            }
            if let preview {
                let s = ImportPlan.summary(preview.items)
                Section("\(ImportPlan.formatLabel(preview.format)): \(preview.items.count) items") {
                    ForEach(s.counts, id: \.kind) { c in LabeledContent(c.kind.label, value: "\(c.count)") }
                    if !s.folders.isEmpty {
                        LabeledContent("Folders", value: s.folders.joined(separator: ", "))
                    }
                    ForEach(preview.warnings, id: \.self) { w in ToolNote(text: w) }
                }
                if !finished {
                    Section {
                        Picker("Save into", selection: $vaultId) {
                            ForEach(writable) { v in Text(v.name).tag(v.id) }
                        }
                        if saving || done > 0 {
                            ProgressView(value: Double(done), total: Double(max(1, preview.items.count))) {
                                Text("\(done) of \(preview.items.count) saved")
                            }
                        }
                        HStack {
                            Spacer()
                            Button(done > 0 ? "Import the rest" : "Import \(preview.items.count) items", action: save)
                                .disabled(saving || vaultId.isEmpty || preview.items.isEmpty)
                                .keyboardShortcut(.defaultAction)
                        }
                    }
                } else {
                    Section { Label("\(done) items imported.", systemImage: "checkmark.circle") }
                }
            }
        }
        .formStyle(.grouped)
        .onAppear {
            if vaultId.isEmpty {
                vaultId = writable.first { $0.keyKind == VaultInfo.accountKeyKind && $0.role == .owner }?.id ?? writable.first?.id ?? ""
            }
        }
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = ImportPlan.extensions.compactMap { UTType(filenameExtension: $0) }
        panel.message = "Choose an export file to import."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        // Export files are small; refuse anything that can't be one rather than read it whole.
        guard let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize else {
            error = "PassAuth couldn't read this file."
            return
        }
        if size > 256 << 20 {
            error = "This file is too large to be an export file."
            return
        }
        do {
            fileData = try Data(contentsOf: url)
        } catch {
            self.error = "PassAuth couldn't read this file."
            return
        }
        fileName = url.lastPathComponent
        password = ""
        needsPassword = false
        preview = nil
        finished = false
        done = 0
        read()
    }

    private func read() {
        guard let fileData else { return }
        error = nil
        Task {
            do {
                switch try await ImportPlan.readFile(fileData, password: needsPassword ? password : nil) {
                case .needsPassword:
                    needsPassword = true
                case .preview(let p):
                    needsPassword = false
                    password = ""
                    self.fileData = nil
                    ids = try model.repo.newItemIds(p.items.count)
                    preview = p
                }
            } catch {
                self.error = errorMessage(error)
            }
        }
    }

    private func save() {
        guard let preview else { return }
        saving = true
        error = nil
        Task {
            defer { saving = false }
            do {
                done = try await model.repo.importItems(preview.items, ids: ids, into: vaultId, from: done) { n in done = n }
                finished = true
                model.notify("\(done) items imported.")
            } catch {
                self.error = errorMessage(error)
            }
        }
    }
}
