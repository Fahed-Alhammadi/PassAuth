import PassAuthCore
import PassAuthKit
import SwiftUI

enum GeneratorOptions {
    /// A password or passphrase by the user's options (the Generator tab and the item editor).
    static func generate(_ g: GeneratorSettings) -> String? {
        g.passphrase ? try? generatePassphrase(optionsJson: PasswordGeneration.passphraseJSON(g))
            : try? generatePassword(optionsJson: PasswordGeneration.passwordJSON(g))
    }

    private static let oldKeys = ["passphrase", "length", "upper", "lower", "digits", "symbols", "avoidAmbiguous", "words", "separator", "capitalize", "number"].map { "generator.\($0)" }

    /// Options from before they were shared with AutoFill (app-only user defaults), once, at the
    /// app's start: whatever generates a password next follows them.
    @MainActor
    static func migrate(_ repo: VaultRepository, from d: UserDefaults = .standard) async {
        guard repo.state.loaded, oldKeys.contains(where: { d.object(forKey: $0) != nil }) else { return }
        let old = migrated(repo.state.settings.generator, d)
        await repo.updateSettings { $0.generator = old }
        oldKeys.forEach(d.removeObject)
    }

    static func migrated(_ current: GeneratorSettings, _ d: UserDefaults) -> GeneratorSettings {
        var g = current
        if d.object(forKey: "generator.passphrase") != nil { g.passphrase = d.bool(forKey: "generator.passphrase") }
        if d.object(forKey: "generator.length") != nil { g.length = min(max(Int(d.double(forKey: "generator.length")), 8), 128) }
        if d.object(forKey: "generator.upper") != nil { g.uppercase = d.bool(forKey: "generator.upper") }
        if d.object(forKey: "generator.lower") != nil { g.lowercase = d.bool(forKey: "generator.lower") }
        if d.object(forKey: "generator.digits") != nil { g.digits = d.bool(forKey: "generator.digits") }
        if d.object(forKey: "generator.symbols") != nil { g.symbols = d.bool(forKey: "generator.symbols") }
        if d.object(forKey: "generator.avoidAmbiguous") != nil { g.avoidAmbiguous = d.bool(forKey: "generator.avoidAmbiguous") }
        if d.object(forKey: "generator.words") != nil { g.words = min(max(Int(d.double(forKey: "generator.words")), 3), 20) }
        if let s = d.string(forKey: "generator.separator") { g.separator = String(s.prefix(3)) }
        if d.object(forKey: "generator.capitalize") != nil { g.capitalize = d.bool(forKey: "generator.capitalize") }
        if d.object(forKey: "generator.number") != nil { g.includeNumber = d.bool(forKey: "generator.number") }
        return g
    }
}

/// Password and passphrase generator (options go to the core as JSON). The options are kept in the
/// shared settings (`Settings.generator`): the item editor and AutoFill generate by them too.
struct GeneratorTab: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var g = GeneratorSettings()
    @State private var loaded = false
    @State private var value = ""
    @State private var seed = 0

    private var passphrase: Bool { g.passphrase }

    private var options: String {
        passphrase ? PasswordGeneration.passphraseJSON(g) : PasswordGeneration.passwordJSON(g)
    }

    private var lengthValue: Binding<Double> {
        Binding(get: { Double(g.length) }, set: { g.length = Int($0) })
    }

    private var wordsValue: Binding<Double> {
        Binding(get: { Double(g.words) }, set: { g.words = Int($0) })
    }

    /// The filled action (copy) and the outlined one (regenerate) side by side; under each other
    /// where the text size leaves no room.
    private var actions: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: PA.Space.m) { copyButton(whole: true); regenerateButton(whole: true) }
            // Here a title may take two lines: at the largest text it is wider than the panel.
            VStack(spacing: PA.Space.s) { copyButton(whole: false); regenerateButton(whole: false) }
        }
    }

    private func copyButton(whole: Bool) -> some View {
        PrimaryButton(title: passphrase ? "Copy passphrase" : "Copy password", whole: whole) { model.copy(value, passphrase ? "Passphrase" : "Password") }
            .accessibilityIdentifier("generator.copy")
    }

    private func regenerateButton(whole: Bool) -> some View {
        Button { seed += 1 } label: {
            HStack(spacing: 6) {
                // One word: on a small phone at the largest text it gets a little smaller, not a hyphen.
                if !typeSize.isAccessibilitySize { Image(systemName: "arrow.clockwise") }
                Text("Regenerate").lineLimit(1).minimumScaleFactor(whole ? 1 : 0.7).fixedSize(horizontal: whole, vertical: false)
            }
            .fontWeight(.medium)
            .frame(maxWidth: .infinity, minHeight: 30)
        }
        .buttonStyle(.bordered)
        .controlSize(.large)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Picker("Type", selection: $g.passphrase) {
                        Text("Password").tag(false)
                        Text("Passphrase").tag(true)
                    }
                    .pickerStyle(.segmented)
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets())
                }
                Section {
                    Text(value)
                        .speechSpellsOutCharacters()
                        .font(.system(.title2, design: .monospaced))
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 12)
                        .accessibilityIdentifier("generated")
                        .listRowSeparator(.hidden)
                    StrengthMeter(password: value)
                    actions
                        .listRowSeparator(.hidden, edges: .top)
                }
                .paRow()
                TitledSection("Options") {
                    if passphrase {
                        VStack(alignment: .leading) {
                            Text("Words: \(g.words)").accessibilityHidden(true)
                            Slider(value: wordsValue, in: 3...12, step: 1).accessibilityLabel("Words").accessibilityValue("\(g.words) words")
                        }
                        LabeledInput(label: "Word separator", text: Binding(get: { g.separator }, set: { g.separator = String($0.prefix(3)) }), autocap: .never)
                        Toggle("Capitalize words", isOn: $g.capitalize)
                        Toggle("Include a number", isOn: $g.includeNumber)
                    } else {
                        VStack(alignment: .leading) {
                            Text("Length: \(g.length)").accessibilityHidden(true)
                            Slider(value: lengthValue, in: 8...64, step: 1).accessibilityLabel("Length").accessibilityValue("\(g.length) characters")
                        }
                        Toggle("Uppercase (A-Z)", isOn: guarded(\.uppercase))
                        Toggle("Lowercase (a-z)", isOn: guarded(\.lowercase))
                        Toggle("Numbers (0-9)", isOn: guarded(\.digits))
                        Toggle("Symbols (!@#…)", isOn: guarded(\.symbols))
                        Toggle(isOn: $g.avoidAmbiguous) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Avoid ambiguous characters")
                                Text("Leaves out characters that look alike, such as l, 1, O and 0.").font(.footnote).foregroundStyle(Color.paMuted)
                            }
                        }
                    }
                }
                .paRow()
            }
            .paList()
            .navigationTitle("Generator")
            .tabTitle()
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) { AccountMenu() }
            }
            .task(id: "\(options)|\(seed)") { regenerate() }
            .task(id: g) { await persist() }
            .onAppear(perform: load)
        }
    }

    /// At least one character set stays on.
    private func guarded(_ key: WritableKeyPath<GeneratorSettings, Bool>) -> Binding<Bool> {
        Binding(get: { g[keyPath: key] }, set: { on in
            let others = [g.uppercase, g.lowercase, g.digits, g.symbols].filter { $0 }.count - (g[keyPath: key] ? 1 : 0)
            g[keyPath: key] = on || others == 0
        })
    }

    private func load() {
        guard !loaded else { return }
        loaded = true
        g = model.state.settings.generator
    }

    /// Saved shortly after the last change (a slider drag doesn't write the settings file each step).
    private func persist() async {
        guard loaded, g != model.state.settings.generator else { return }
        try? await Task.sleep(for: .milliseconds(400))
        guard !Task.isCancelled else { return }
        let next = g
        await model.repo.updateSettings { $0.generator = next }
    }

    private func regenerate() {
        value = GeneratorOptions.generate(g) ?? ""
    }
}
