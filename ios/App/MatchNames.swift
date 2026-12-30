import PassAuthKit
import SwiftUI

/// Website matching in the same words everywhere: the setting, the item editor and the help below them.
enum MatchNames {
    static let title = "Website matching"

    /// The choices of the setting, in order.
    static let choices: [UrlMatch] = [.domain, .host, .startsWith, .exact, .regex, .never]

    static func label(_ m: UrlMatch) -> String {
        switch m {
        case .default: "Default (app setting)"
        case .domain: "Base domain"
        case .host: "Host"
        case .startsWith: "Starts with"
        case .exact: "Exact"
        case .regex: "Regular expression"
        case .never: "Never"
        }
    }

    /// What it does, with an example.
    static func help(_ m: UrlMatch) -> String {
        switch m {
        case .default: "Uses the choice under Settings, AutoFill, Website matching."
        case .domain: "The same website with all its subdomains: example.com also matches login.example.com."
        case .host: "The same host name and port only: login.example.com doesn't match www.example.com."
        case .startsWith: "The page address must start with this one: https://example.com/team matches https://example.com/team/sign-in."
        case .exact: "The page address must be exactly this one: https://example.com/login and nothing else."
        case .regex: "For experts: the address is a pattern tested against the page address, such as ^https://example\\.com/. A plain address matches by base domain."
        case .never: "This address is never suggested or filled."
        }
    }
}

/// The choice of website matching. At the accessibility text sizes iOS shortens the chosen name of a
/// menu picker in the middle ("Defa…etting)"): there the name takes the lines it needs.
struct MatchPicker: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    @Binding var selection: UrlMatch
    let choices: [UrlMatch]

    var body: some View {
        if typeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: 4) {
                Text(MatchNames.title).foregroundStyle(Color.paInk).accessibilityHidden(true)
                Menu {
                    picker.pickerStyle(.inline)
                } label: {
                    HStack {
                        Text(MatchNames.label(selection)).multilineTextAlignment(.leading).fixedSize(horizontal: false, vertical: true)
                        Image(systemName: "chevron.up.chevron.down").imageScale(.small).accessibilityHidden(true)
                    }
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(MatchNames.title)
                .accessibilityValue(MatchNames.label(selection))
            }
        } else {
            picker
        }
    }

    private var picker: some View {
        Picker(MatchNames.title, selection: $selection) {
            ForEach(choices, id: \.self) { Text(MatchNames.label($0)).tag($0) }
        }
    }
}
