import PassAuthKit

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
