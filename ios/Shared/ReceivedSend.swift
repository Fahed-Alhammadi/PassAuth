import Foundation
import PassAuthCore

/// Opening a Send link someone else made (`<server>/send/<id>#<key>`), as the web vault's public
/// Send page (`pages/SendView.tsx`, `lib/sends.ts`) does: the key after `#` never leaves this
/// device; the server gets only the id and, for a Send with a password, a verifier derived from
/// the password here (`sendPasswordKeys`, Argon2 with the Send's own settings, which the core
/// refuses above its visitor ceiling). The link may point at any PassAuth server, not only the
/// account's: no account or session is used, only a plain request without cookies.
public struct SendLinkParts: Equatable, Sendable {
    /// The server's address (scheme, host, port and any path before `/send/`).
    public let base: String
    public let id: String
    public let key: String
}

/// What `GET /api/public/sends/{id}` says before opening (never the text).
public struct PublicSendInfo: Equatable, Sendable {
    public let id: String
    /// Encrypted; nil while a password is needed.
    public let name: String?
    public let needsPassword: Bool
    public let accessSalt: String?
    public let expiresAt: Int64?
    public let deleteAt: Int64?
    /// The sender's email address, unless they chose to hide it.
    public let sender: String?
}

public struct OpenedSend: Equatable, Sendable {
    public let name: String
    public let text: String
}

public enum ReceivedSend {
    public static let badLink = "This link is incomplete. The part after # holds the key that opens the Send: ask the person who sent it for the whole link."
    public static let wrongKey = "This link doesn't open this Send. Part of the link may be missing or changed. Ask the person who sent it for the whole link, including the part after #."
    public static let unexpected = "The server sent an unexpected response. Try again."

    static func isId(_ s: Substring) -> Bool { s.count == 22 && s.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") } }
    static func isKey(_ s: Substring) -> Bool { s.count == 43 && s.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") } }

    /// The parts of a Send link; nil when it isn't one (https only, plain http only for this device
    /// and local network addresses, an id and a key of the right shape).
    public static func parse(_ link: String) -> SendLinkParts? {
        let s = link.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let c = URLComponents(string: s), let scheme = c.scheme?.lowercased(), let host = c.host, !host.isEmpty,
              scheme == "https" || (scheme == "http" && VaultRepository.isLocalHost(host)), c.user == nil, c.password == nil else { return nil }
        var path = c.percentEncodedPath
        while path.hasSuffix("/") { path.removeLast() }
        guard let r = path.range(of: "/send/", options: .backwards) else { return nil }
        let rawId = path[r.upperBound...]
        guard let id = String(rawId).removingPercentEncoding, isId(Substring(id)) else { return nil }
        // Only the fragment's first value counts: some apps append more.
        let fragment = c.fragment ?? ""
        let key = fragment.split(whereSeparator: { "&?# \t\n".contains($0) }).first ?? ""
        guard isKey(key) else { return nil }
        let port = c.port.map { ":\($0)" } ?? ""
        let hostPart = host.contains(":") ? "[\(host)]" : host
        return SendLinkParts(base: "\(scheme)://\(hostPart.lowercased())\(port)\(path[..<r.lowerBound])", id: id, key: String(key))
    }

    static func text(_ v: JSON?) -> String? {
        guard let s = v?.string, !s.isEmpty else { return nil }
        return s
    }

    public static func readInfo(_ j: JSON) -> PublicSendInfo? {
        guard let id = text(j["id"]) else { return nil }
        let needs = j["needs_password"] == .bool(true)
        let salt = text(j["access_salt"])
        if needs && salt == nil { return nil }
        return PublicSendInfo(id: id, name: text(j["name"]), needsPassword: needs, accessSalt: salt, expiresAt: j["expires_at"]?.number,
                              deleteAt: j["delete_at"]?.number, sender: text(j["sender"]))
    }

    public static func readOpened(_ j: JSON) -> (name: String, data: String)? {
        guard let name = text(j["name"]), let data = j["data"]?.string else { return nil }
        return (name, data)
    }

    /// What went wrong, by HTTP status and error code of the public API.
    public static func visitorError(_ status: Int, _ code: String?) -> String {
        if status == 404 { return "This Send doesn't exist, has expired or was used up. Ask the person who sent it for a new link." }
        if status == 401 || code == "wrong_password" { return "That password isn't right. Check it and try again." }
        if status == 429 { return "Too many attempts. Wait a minute, then try again." }
        return "PassAuth couldn't open this Send. Check your connection, then try again."
    }

    /// A plain request to the Send's server: no cookies, no cache, no account.
    /// Redirects are refused (as for every PassAuth request): following one would re-post the
    /// password verifier to another host.
    static let session: URLSession = makeSession()

    static func makeSession(protocols: [AnyClass] = []) -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.httpAdditionalHeaders = [ApiClient.clientHeaderName: ApiClient.clientHeader]
        config.timeoutIntervalForRequest = 30
        if !protocols.isEmpty { config.protocolClasses = protocols }
        return URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
    }

    /// The largest answer read from a Send's server (a text Send is far smaller): a hostile host
    /// can't fill memory.
    static let maxAnswerBytes = 1 << 20

    struct Failure: Error, LocalizedError {
        let status: Int
        let code: String?
        var errorDescription: String? { ReceivedSend.visitorError(status, code) }
    }

    static func request(_ parts: SendLinkParts, _ suffix: String, body: JSON?, session: URLSession = session) async throws -> JSON {
        let idPart = parts.id.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-_"))) ?? parts.id
        guard let url = URL(string: "\(parts.base)/api/public/sends/\(idPart)\(suffix)") else { throw UserError(badLink) }
        var req = URLRequest(url: url)
        if let body {
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = body.data
        }
        let (bytes, response) = try await session.bytes(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        // A redirect is refused by the session, which then hands back the 3xx itself.
        guard !(300..<400).contains(status) else { throw Failure(status: status, code: nil) }
        if response.expectedContentLength > Int64(maxAnswerBytes) { throw UserError(unexpected) }
        var data = Data()
        for try await byte in bytes {
            data.append(byte)
            if data.count > maxAnswerBytes { throw UserError(unexpected) }
        }
        let json = (try? JSON.parse(data)) ?? .null
        guard (200..<300).contains(status) else { throw Failure(status: status, code: json["error"]?.string) }
        return json
    }

    /// The Send's public information; for a Send without a password also its name, which proves
    /// the key fits before anything is opened.
    public static func fetch(_ parts: SendLinkParts) async throws -> (info: PublicSendInfo, name: String?) {
        guard let info = readInfo(try await request(parts, "", body: nil)) else { throw UserError(unexpected) }
        guard let encName = info.name else { return (info, nil) }
        do {
            return (info, try sendOpen(key: parts.key, contentKey: nil, field: "name", ciphertext: encName))
        } catch {
            throw UserError(wrongKey)
        }
    }

    /// Open the Send (this counts as a view): the password's keys derived here first when it has one.
    public static func open(_ parts: SendLinkParts, _ info: PublicSendInfo, password: String?) async throws -> OpenedSend {
        var body: JSON = [:]
        var contentKey: String?
        if info.needsPassword {
            guard let password, !password.isEmpty, let salt = info.accessSalt else { throw UserError("Enter the password the sender gave you.") }
            let key = parts.key
            let keys: SendPasswordKeys
            do {
                keys = try await Task.detached { try sendPasswordKeys(password: password, salt: salt, key: key) }.value
            } catch {
                throw UserError("This Send's password settings aren't ones PassAuth accepts. Ask the sender to make a new one.")
            }
            body = ["verifier": .string(keys.verifier)]
            contentKey = keys.contentKey
        }
        guard let opened = readOpened(try await request(parts, "/access", body: body)) else { throw UserError(unexpected) }
        do {
            return OpenedSend(name: try sendOpen(key: parts.key, contentKey: contentKey, field: "name", ciphertext: opened.name),
                              text: try sendOpen(key: parts.key, contentKey: contentKey, field: "data", ciphertext: opened.data))
        } catch {
            throw UserError(wrongKey)
        }
    }
}
