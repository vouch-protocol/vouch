import Foundation

#if canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

/// The guard's extras: a revocation registry, authority epochs, SPIFFE
/// bindings and the Hasura webhook.

/// Where your own revocations are kept. ``MemoryRevocationStore`` keeps them in
/// this process. Write your own over Redis or a database to share them between
/// servers, or to keep them over a restart.
public protocol RevocationStore: Sendable {
    /// Whether a DID is revoked now. Throw when the store cannot say: the guard
    /// then refuses the call.
    func isRevoked(_ did: String) throws -> Bool
    /// Revoke a DID, at once or from a time on.
    func revoke(_ did: String, effectiveFrom: Date?) throws
    /// Take a DID off the list.
    func reinstate(_ did: String) throws
}

/// Revocations kept in this process. They are gone after a restart.
public final class MemoryRevocationStore: RevocationStore, @unchecked Sendable {
    private let lock = NSLock()
    /// By DID, the time from which the revocation counts.
    private var own: [[UInt8]: Date] = [:]
    private let clock: () -> Date

    public convenience init() { self.init(clock: { Date() }) }

    init(clock: @escaping () -> Date) { self.clock = clock }

    public func isRevoked(_ did: String) -> Bool {
        let now = Date(timeIntervalSince1970: clock().timeIntervalSince1970.rounded(.down))
        lock.lock()
        defer { lock.unlock() }
        return own[Array(did.utf8)].map { now >= $0 } ?? false
    }

    public func revoke(_ did: String, effectiveFrom: Date?) {
        lock.lock()
        defer { lock.unlock() }
        own[Array(did.utf8)] = effectiveFrom ?? Date.distantPast
    }

    public func reinstate(_ did: String) {
        lock.lock()
        defer { lock.unlock() }
        own[Array(did.utf8)] = nil
    }
}

/// DIDs you revoked, and the lists that domains publish about their own agents.
/// Give it to a guard with `Guard(policy, revocationRegistry: registry.isRevoked)`.
public final class RevocationRegistry: @unchecked Sendable {
    /// Gets one address over `https`, with no redirects and a time and size limit
    /// of its own.
    public typealias Fetch = (String) throws -> (status: Int, body: Data)

    private let own: any RevocationStore
    private let fetch: Fetch?
    private let clock: () -> Date

    /// - Parameters:
    ///   - domainLists: also asks the domain of a did:web or did:webvh for its
    ///     list at `/.well-known/did-revocations.json`.
    ///   - store: where your own revocations are kept: memory when left out.
    public convenience init(domainLists: Fetch? = nil, store: (any RevocationStore)? = nil) {
        self.init(domainLists: domainLists, store: store, clock: { Date() })
    }

    init(domainLists: Fetch?, store: (any RevocationStore)? = nil, clock: @escaping () -> Date) {
        fetch = domainLists
        self.clock = clock
        own = store ?? MemoryRevocationStore(clock: clock)
    }

    /// Revoke a DID, at once or from a time on.
    public func revoke(_ did: String, effectiveFrom: Date? = nil) throws {
        try own.revoke(did, effectiveFrom: effectiveFrom)
    }

    /// Take a DID off your own list. A domain's list is not changed.
    public func reinstate(_ did: String) throws {
        try own.reinstate(did)
    }

    /// Whether a DID is revoked. It throws when nobody can say.
    public func isRevoked(_ did: String) throws -> Bool {
        if try own.isRevoked(did) { return true }
        let now = Date(timeIntervalSince1970: clock().timeIntervalSince1970.rounded(.down))
        guard let fetch = fetch else { return false }
        let core = GuardCore()
        let address = try core.askGuard([Json.Member("fn", .string("registryAddress")), Json.Member("did", .string(did))])
        if address["url"]?.isNull == true { return false }
        guard let url = address["url"]?.string else { throw GuardExtraError.listUnusable }
        let got = try fetch(url)
        let read = try core.askGuard([
            Json.Member("fn", .string("registryRead")), Json.Member("did", .string(did)),
            Json.Member("status", .number(String(got.status))),
            Json.Member("body", .object([Json.Member("b64", .string(got.body.base64EncodedString()))])),
            Json.Member("now", .string(Guard.protocolTime(now))),
        ])
        guard case .bool(let revoked)? = read["revoked"] else { throw GuardExtraError.listUnusable }
        return revoked
    }
}

/// What the extras throw.
public enum GuardExtraError: Error {
    /// The revocation list cannot be used.
    case listUnusable
    /// The authority state does not verify under a trusted authority.
    case stateRefused
    /// A setting cannot be used. The text says why.
    case unusable(String)
}

/// The highest authority epoch verified for each DID, from the AuthorityStates
/// its trusted authorities publish. Give it to a guard with
/// `Guard(policy, authorityEpochs: epochs)`: each grant of a chain must then hold
/// its delegate's current epoch.
///
/// A state carries two signatures, Ed25519 and ML-DSA, and both are checked
/// (new in 5.1.0): give each authority's ML-DSA key, a "u" Multikey, as
/// `mldsaPublicKeys`. `requirePostQuantum: false` reads states of 5.0.0 or
/// older, which have one signature.
public final class AuthorityEpochs: @unchecked Sendable {
    private let lock = NSLock()
    private let trusted: Json
    private let requirePostQuantum: Bool
    private let clock: () -> Date
    /// Subject DID, then authority DID: the highest epoch it said.
    private var highest: [[UInt8]: [String: Int]] = [:]

    /// Trust these authorities: each DID and its base64 Ed25519 key, or nil for a
    /// did:key.
    public convenience init(
        trusted: [String: String?], mldsaPublicKeys: [String: String] = [:], requirePostQuantum: Bool = true
    ) throws {
        try Self.allTrusted(mldsaPublicKeys, Set(trusted.keys))
        let pins = trusted.map { did, key in
            Json.Member(
                did,
                mldsaPublicKeys[did].map { .object([Json.Member("ed25519", .text(key)), Json.Member("mldsa", .string($0))]) }
                    ?? .text(key))
        }
        try self.init(.object(pins), empty: trusted.isEmpty, requirePostQuantum: requirePostQuantum)
    }

    /// Trust these authorities by their did:key DIDs.
    public convenience init(
        trusted: [String], mldsaPublicKeys: [String: String] = [:], requirePostQuantum: Bool = true
    ) throws {
        if mldsaPublicKeys.isEmpty {
            try self.init(.array(trusted.map(Json.string)), empty: trusted.isEmpty, requirePostQuantum: requirePostQuantum)
            return
        }
        try self.init(
            trusted: Dictionary(trusted.map { ($0, String?.none) }, uniquingKeysWith: { first, _ in first }),
            mldsaPublicKeys: mldsaPublicKeys, requirePostQuantum: requirePostQuantum)
    }

    private static func allTrusted(_ mldsaPublicKeys: [String: String], _ trusted: Set<String>) throws {
        for did in mldsaPublicKeys.keys where !trusted.contains(did) {
            throw GuardExtraError.unusable("mldsaPublicKeys names \(did), which is not trusted")
        }
    }

    private init(_ trusted: Json, empty: Bool, requirePostQuantum: Bool) throws {
        self.requirePostQuantum = requirePostQuantum
        guard !empty else { throw GuardExtraError.unusable("trustedAuthorities is empty") }
        self.trusted = trusted
        clock = { Date() }
        _ = try verify("{}")  // a list that cannot be read is found now
    }

    private func verify(_ state: String) throws -> Json {
        let request = Json.object([
            Json.Member("trustedAuthorities", trusted),
            Json.Member("nowIso", .string(Guard.protocolTime(clock()))),
            Json.Member("clockSkewSeconds", .number("30")),
            Json.Member("requirePostQuantum", .bool(requirePostQuantum)),
        ])
        return try JsonReader.read(VouchCore.verifyAuthorityStateBound(credentialJson: state, requestJson: request.text))
    }

    /// Verify a state (JSON text) under a trusted authority and keep its epoch.
    /// Gives its subject's highest epoch, which never goes down.
    @discardableResult
    public func publish(_ state: String) throws -> Int {
        guard (try? JsonReader.read(state)) != nil, let answer = try? verify(state),
            case .bool(true)? = answer["valid"], let passport = answer["passport"],
            let subject = passport["subjectDid"]?.string, let issuer = passport["issuerDid"]?.string,
            case .number(let digits)? = passport["authorityEpoch"], let epoch = Int(digits)
        else { throw GuardExtraError.stateRefused }
        lock.lock()
        defer { lock.unlock() }
        var said = highest[Array(subject.utf8)] ?? [:]
        said[issuer] = max(said[issuer] ?? epoch, epoch)
        highest[Array(subject.utf8)] = said
        return said.values.max() ?? epoch
    }

    /// The highest epoch verified for `did`, or nil when none was.
    public func epoch(_ did: String) -> Int? { said(did).values.max() }

    /// What each authority said of `did`.
    func said(_ did: String) -> [String: Int] {
        lock.lock()
        defer { lock.unlock() }
        return highest[Array(did.utf8)] ?? [:]
    }
}

/// The SPIFFE bindings a guard accepts. Give it to a guard with
/// `Guard(policy, spiffe: bindings)`, and set ``Call/peerSpiffeId`` on each call.
public struct SpiffeBindings: Sendable {
    /// The largest bindings file read.
    private static let largest = 8 * 1024 * 1024

    private let bindings: [Json]
    private let file: String?
    private let trustDomains: [String]?
    private let acceptPresented: Bool
    private let clockSkewSeconds: Int

    /// - Parameters:
    ///   - bindings: the binding credentials, each as JSON text.
    ///   - file: the file that `vouch bind` writes. It is read at every check.
    ///   - trustDomains: the only trust domains accepted, or nil for any.
    ///   - acceptPresented: also accept a binding that comes with the call.
    ///   - clockSkewSeconds: the clock drift allowed for a binding's window.
    public init(
        bindings: [String] = [], file: String? = nil, trustDomains: [String]? = nil, acceptPresented: Bool = false,
        clockSkewSeconds: Int = 30
    ) throws {
        self.bindings = try bindings.map(JsonReader.read)
        self.file = file
        self.trustDomains = trustDomains
        self.acceptPresented = acceptPresented
        self.clockSkewSeconds = clockSkewSeconds
    }

    /// The bindings as the core takes them.
    var json: Json {
        // While the file cannot be used, nothing in it counts.
        let all = bindings + (file.map(SpiffeBindings.load) ?? [])
        return .object([
            Json.Member("bindings", .array(all)),
            Json.Member("trustDomains", trustDomains.map { .array($0.map(Json.string)) } ?? .null),
            Json.Member("acceptPresented", .bool(acceptPresented)),
            Json.Member("clockSkewSeconds", .number(String(clockSkewSeconds))),
        ])
    }

    private static func load(_ path: String) -> [Json] {
        // Not blocking, so that a pipe put in its place cannot hold the server.
        let descriptor = open(path, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)
        guard descriptor >= 0 else { return [] }
        defer { _ = close(descriptor) }
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return [] }
        var bytes: [UInt8] = []
        var part = [UInt8](repeating: 0, count: 65536)
        while bytes.count <= largest {
            let count = read(descriptor, &part, part.count)
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { return [] }
            if count == 0 { break }
            bytes += part[0..<count]
        }
        guard bytes.count <= largest else { return [] }
        while bytes.starts(with: [0xEF, 0xBB, 0xBF]) { bytes.removeFirst(3) }
        let text = String(decoding: bytes, as: UTF8.self)
        guard text.utf8.elementsEqual(bytes), let value = try? JsonReader.read(text) else { return [] }
        switch value {
        case .array(let all): return all
        case .object: return [value]
        default: return []
        }
    }
}

/// What the Hasura webhook answers a request with.
public struct HasuraResponse: Sendable {
    public let allowed: Bool
    /// 200 or 401.
    public let status: Int
    /// The JSON body: the session variables, or `{"error": reason}`.
    public let body: String
}

/// The auth webhook Hasura GraphQL Engine calls for each request. Serve
/// ``authenticate(_:)`` with the server of your choice.
public struct HasuraWebhook: Sendable {
    private let gate: Guard
    private let resource: String
    private let header: String?
    private let roles: Json

    /// - Parameters:
    ///   - resource: the GraphQL endpoint URL the agents sign for.
    ///   - roles: which signer has which Hasura role, as JSON: `{"didRoles",
    ///     "orgRoles", "orgPrefixRoles", "defaultRole", "delegatedRole"}`, or nil.
    ///   - header: the header that carries the credential, when it is not
    ///     `Vouch-Credential`.
    public init(_ gate: Guard, resource: String, roles: String? = nil, header: String? = nil) throws {
        guard !resource.isEmpty else {
            throw GuardExtraError.unusable("HasuraWebhook needs resource: the GraphQL endpoint URL agents sign for")
        }
        guard (try? JsonReader.read(gate.policy.json))?["target"]?.string?.isEmpty == false else {
            throw GuardExtraError.unusable("the policy has no target, the name callers sign for")
        }
        self.gate = gate
        self.resource = resource
        self.header = header
        self.roles = try roles.map(JsonReader.read) ?? .null
        // Roles that cannot be read are found now, not at the first request.
        _ = try session(.object([Json.Member("allowed", .bool(false)), Json.Member("reason", .null)]))
    }

    /// Decide one request from its header lines, one pair for each line.
    public func authenticate(_ headers: [(String, String)]) -> HasuraResponse {
        do {
            var request = [
                Json.Member("fn", .string("hasuraCall")),
                Json.Member("headers", .array(headers.map { .array([.string($0.0), .string($0.1)]) })),
                Json.Member("resource", .string(resource)),
                // The DIDs that have a role here: the guard then takes no key
                // for one of them that only a grant further down names.
                Json.Member("roles", roles),
            ]
            if let header = header { request.append(Json.Member("header", .string(header))) }
            let asked = try gate.core.askGuard(request)
            guard let call = asked["call"] else { return refused }
            let decision = gate.spanned("hasura", call) {
                gate.settled({ Guard.shown(call) }) { try gate.decide(asked["credential"]?.string, call) }
            }
            let answer = try session(
                .object([
                    Json.Member("allowed", .bool(decision.allowed)), Json.Member("reason", .text(decision.reason)),
                    Json.Member("passport", try decision.passport.map(JsonReader.read) ?? .null),
                ]))
            guard case .bool(let said)? = answer["allowed"], (decision.allowed && said) == decision.allowed,
                case .number(let digits)? = answer["status"], let status = Int(digits),
                let body = answer["body"]?.string
            else { return refused }
            return HasuraResponse(allowed: decision.allowed, status: status, body: body)
        } catch {
            return refused
        }
    }

    private var refused: HasuraResponse {
        let body = Json.object([Json.Member("error", .string(GuardReason.didNotVerify))])
        return HasuraResponse(allowed: false, status: 401, body: body.text)
    }

    private func session(_ decision: Json) throws -> Json {
        try gate.core.askGuard([
            Json.Member("fn", .string("hasuraSession")), Json.Member("decision", decision),
            Json.Member("roles", roles),
        ])
    }
}
