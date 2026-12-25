import Foundation

/// Why "Connect" didn't reach a PassAuth server, in words that say what to look at. A certificate
/// problem is only named: PassAuth never offers to go on without a trusted one.
public enum ConnectProblem {
    public static let noServer = "No PassAuth server answered at that address."
    public static let offline = "You're offline. Connect to the internet or to your network, then try again."
    public static let certificate = "This device doesn't trust the server's certificate. Ask the server's admin to install a valid one."
    public static let certificateDate = "The server's certificate has expired or isn't valid yet. Check the date on this device, or ask the server's admin to renew the certificate."
    public static let secureConnection = "PassAuth couldn't make a secure connection to that address. The server may have no valid certificate, or it doesn't use https there."
    public static let name = "No server was found with that name. Check the spelling of the address."
    public static let slow = "The server didn't answer in time. Check that it can be reached from this network."
    public static let lost = "The connection was lost. Try again."
    public static let plainHttp = "iOS doesn't allow plain http to this address. Use an address that starts with https://."

    /// `error`: what the request itself threw (`ApiClient.probe`).
    public static func text(_ error: Error) -> String {
        guard let e = error as? URLError else { return noServer }
        switch e.code {
        case .notConnectedToInternet, .dataNotAllowed, .internationalRoamingOff: return offline
        case .serverCertificateHasBadDate, .serverCertificateNotYetValid: return certificateDate
        case .serverCertificateUntrusted, .serverCertificateHasUnknownRoot, .clientCertificateRejected, .clientCertificateRequired: return certificate
        case .secureConnectionFailed: return secureConnection
        case .cannotFindHost, .dnsLookupFailed: return name
        case .timedOut: return slow
        case .networkConnectionLost: return lost
        case .appTransportSecurityRequiresSecureConnection: return plainHttp
        default: return noServer
        }
    }
}
