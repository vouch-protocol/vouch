import Foundation

/// The sidecar refused a request, or could not be reached (status 0).
public struct SidecarError: Error, CustomStringConvertible {
    public let status: Int
    public let reason: String
    public var description: String { status != 0 ? "sidecar answered \(status): \(reason)" : reason }
    /// What to do next, or nil.
    public var help: String? { Vouch.help(forReason: reason) }
    /// One fixed word when a grant is the reason, or nil.
    public var code: String? { Vouch.code(forReason: reason) }
}

/// Asks the signing sidecar to sign, so the key stays out of this program. A
/// token goes over https to any host, and over plain http only to a nearby
/// sidecar: this machine, a private or link-local address, or a one-word name
/// whose addresses are all filtered to those. No proxy is used and no redirect
/// is followed. An https sidecar needs ``VouchNetwork/tls``.
public struct SidecarClient {
    private let url: String
    private let token: String?
    private let fromFile: Bool
    private let timeoutSeconds: Double
    private let network: VouchNetwork
    private let problem: String?

    /// - Parameters:
    ///   - url: the sidecar's address. Left out, VOUCH_SIDECAR_URL, else http://127.0.0.1:8877.
    ///   - token: the bearer token; "" for none. Left out, VOUCH_SIDECAR_TOKEN,
    ///     else the saved token file, which is sent to this machine only.
    ///   - timeoutSeconds: how long one call may take.
    public init(url: String? = nil, token: String? = nil, timeoutSeconds: Double = 10,
                network: VouchNetwork = VouchNetwork()) {
        let environment = ProcessInfo.processInfo.environment
        var named = url ?? ""
        if named.isEmpty { named = environment["VOUCH_SIDECAR_URL"] ?? "" }
        if named.isEmpty { named = "http://127.0.0.1:8877" }
        while named.hasSuffix("/") { named.removeLast() }
        self.url = named
        self.timeoutSeconds = timeoutSeconds
        self.network = network
        var found = (token ?? environment["VOUCH_SIDECAR_TOKEN"])?.trimmingCharacters(in: .whitespacesAndNewlines)
        var saved = false
        var why: String?
        if token == nil, (found ?? "").isEmpty {
            do {
                found = try coreStore([Json.Member("fn", .string("sidecarToken"))])["token"]?.string
                saved = found != nil
            } catch {
                why = said(error)
            }
        }
        self.token = found
        self.fromFile = saved
        self.problem = why
    }

    /// Ask the sidecar to sign `intent` (JSON). Returns the credential, or the
    /// whole grant chain when the intent names a delegatee.
    public func sign(_ intent: String, validSeconds: Int? = nil, parentCredential: String? = nil,
                     reputationScore: Int? = nil, credentialStatus: String? = nil,
                     postQuantum: Bool = false) throws -> String {
        var body = [Json.Member("intent", try read(intent, "intent"))]
        if let validSeconds = validSeconds {
            body.append(Json.Member("validSeconds", .number(String(validSeconds))))
        }
        if let parent = parentCredential {
            body.append(Json.Member("parentCredential", try read(parent, "parent_credential")))
        }
        if let score = reputationScore { body.append(Json.Member("reputationScore", .number(String(score)))) }
        if let status = credentialStatus {
            body.append(Json.Member("credentialStatus", try read(status, "credential_status")))
        }
        return try call("POST", postQuantum ? "/sign/hybrid" : "/sign", .object(body))
    }

    /// Ask the sidecar to sign a piece of text.
    public func signContent(_ content: String) throws -> String {
        try call("POST", "/sign/content", .object([Json.Member("content", .string(content))]))
    }

    public func health() throws -> String { try call("GET", "/health", nil) }

    public func did() throws -> String { try call("GET", "/did", nil) }

    public func publicKeys() throws -> String { try call("GET", "/pubkey", nil) }

    private func read(_ json: String, _ name: String) throws -> Json {
        guard let value = try? JsonReader.read(json) else {
            throw SidecarError(status: 0, reason: "\(name) is not valid JSON")
        }
        return value
    }

    private func call(_ method: String, _ path: String, _ body: Json?) throws -> String {
        if let problem = problem { throw SidecarError(status: 0, reason: problem) }
        let unreachable = "cannot reach the sidecar at \(url): "
        var request: [Json.Member] = [
            Json.Member("fn", .string("sidecarRequest")), Json.Member("url", .string(url)),
            Json.Member("method", .string(method)), Json.Member("path", .string(path)),
            Json.Member("savedToken", .bool(fromFile)),
        ]
        if let body = body { request.append(Json.Member("body", body)) }
        if let token = token, !token.isEmpty { request.append(Json.Member("token", .string(token))) }
        let at: Json
        do {
            at = try coreRule(request)
        } catch {
            throw SidecarError(status: 0, reason: said(error))
        }
        if let why = at["refusal"]?.string { throw SidecarError(status: 0, reason: why) }
        do {
            guard let host = at["host"]?.string, case .number(let port)? = at["port"], let portNumber = Int(port),
                  let bytes = at["bytesB64"]?.string.flatMap({ Data(base64Encoded: $0) })
            else { throw SidecarError(status: 0, reason: unreachable + "the core gave an answer that cannot be read") }
            let deadline = Date(timeIntervalSinceNow: min(timeoutSeconds, 1e9))
            var found = try at["addresses"]?.strings ?? network.resolve(host)
            if let only = at["privateOnly"], !only.isNull {
                let kept = try coreRule([
                    Json.Member("fn", .string("nearbyAddresses")), Json.Member("ips", .array(found.map(Json.string))),
                    Json.Member("host", .string(host)),
                ])
                if let why = kept["refusal"]?.string { throw SidecarError(status: 0, reason: why) }
                guard let ips = kept["ips"]?.strings else {
                    throw SidecarError(status: 0, reason: unreachable + "the core gave an answer that cannot be read")
                }
                found = ips
            }
            var secure = false
            if case .bool(let tls)? = at["tls"] { secure = tls }
            let text = try network.exchange(found, portNumber, host, secure: secure, request: bytes,
                                            kind: "sidecar", deadline: deadline)
            guard (try? JsonReader.read(text)) != nil else {
                throw SidecarError(status: 0, reason: unreachable + "the answer cannot be read as JSON")
            }
            return text
        } catch let error as SafeFetchError {
            if error.status < 400 || error.status >= 600 {
                throw SidecarError(status: 0, reason: unreachable + error.message)
            }
            var why = error.message
            var tokenSent = false
            if case .bool(let sent)? = at["tokenSent"] { tokenSent = sent }
            if error.status == 401, !(token ?? "").isEmpty, !tokenSent {
                why += " (the token in ~/.vouch/sidecar-token is sent only to a sidecar on this machine: "
                    + "pass the token as token or VOUCH_SIDECAR_TOKEN)"
            }
            throw SidecarError(status: error.status, reason: why)
        } catch let error as SidecarError {
            throw error
        } catch {
            throw SidecarError(status: 0, reason: unreachable + said(error))
        }
    }
}
