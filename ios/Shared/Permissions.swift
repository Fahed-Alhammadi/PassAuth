import Foundation

/// What PassAuth knows about one permission or system feature.
public enum PermissionStatus: String, Codable, Equatable, Sendable {
    case allowed, denied, notAsked, unavailable, unknown
}

/// What the app remembers about permissions (device-wide, in the shared settings): iOS has
/// no API for the local network permission and none for "was Face ID asked".
public struct PermissionMemory: Codable, Equatable, Sendable {
    /// Last result of the local network check (nil: never checked).
    public var localNetwork: PermissionStatus?

    public init() {}

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = PermissionMemory()
        localNetwork = c.lenient(.localNetwork, d.localNetwork)
    }
}

/// Pure rules for reading permissions (unit-tested).
public enum PermissionRules {
    /// Face ID / Touch ID from `LAContext.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)`:
    /// its result, the `LAError` code when it failed, whether the device has the hardware
    /// (`biometryType` is set even when the check fails), and whether it worked from the list.
    public static func biometrics(canEvaluate: Bool, errorCode: Int?, hasHardware: Bool, allowedBefore: Bool) -> PermissionStatus {
        if canEvaluate { return allowedBefore ? .allowed : .notAsked }
        guard hasHardware else { return .unavailable }
        switch errorCode {
        // biometryNotAvailable with the hardware present: the user said no to Face ID for PassAuth.
        case -6: return .denied
        // biometryLockout: too many failed attempts; the permission itself is unchanged.
        case -8: return allowedBefore ? .allowed : .notAsked
        // biometryNotEnrolled, passcodeNotSet and anything else: nothing to allow yet.
        default: return .unavailable
        }
    }

    /// What the local network browse showed.
    public enum ProbeEvent: Equatable, Sendable {
        case ready, policyDenied, waiting, failed
    }

    /// `kDNSServiceErr_PolicyDenied`: the local network permission is off for the app.
    public static let policyDeniedCode: Int32 = -65570

    /// A waiting or failed browser state, from its DNS-SD error code (nil: not a DNS error).
    public static func probeEvent(dnsError: Int32?, failed: Bool) -> ProbeEvent {
        if dnsError == policyDeniedCode { return .policyDenied }
        return failed ? .failed : .waiting
    }

    /// Local network from the browse's states. iOS reports a denial as the browser waiting
    /// with `kDNSServiceErr_PolicyDenied`; "ready" alone is trusted only once the prompt (if
    /// any) was answered. Anything else stays unknown.
    public static func localNetwork(_ events: [ProbeEvent], promptSettled: Bool) -> PermissionStatus {
        if events.contains(.policyDenied) { return .denied }
        if promptSettled && events.contains(.ready) && !events.contains(.failed) { return .allowed }
        return .unknown
    }

}
