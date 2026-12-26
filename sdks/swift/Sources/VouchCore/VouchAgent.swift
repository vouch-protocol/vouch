import Foundation

/// Ergonomic developer-experience layer over ``Vouch``.
///
/// Mirrors the Agent helper in the Python and TypeScript SDKs: one value that
/// holds an identity and signs and verifies, so callers do not build credential
/// JSON or pass seeds and public keys around by hand. The credential body is
/// built in-language, the same way the other SDKs build it, and the crypto goes
/// through the Rust core. The wire format is unchanged.
///
/// ```swift
/// let agent = try VouchAgent.create(domain: "agent.example")
/// let signed = try agent.sign(action: "read", target: "did:web:files",
///                             resource: "https://files/x")
/// let ok = try agent.verify(signed)
/// ```
///
/// With a domain the identity is `did:web:<domain>`; without one it is a
/// self-certifying `did:key`.
public struct VouchAgent {
    public let did: String
    public let publicKey: Data
    private let seed: Data
    private let defaultExpirySeconds: Int64
    // Issuers this agent trusts and the credentials it has accepted, shared by
    // copies of this value.
    private let state = VerifierState()
    // Set when the keys given to load do not belong together. Nothing is then
    // signed or verified.
    private var refusal: CoreError?

    /// The clock the replay mark reads, for tests in this module.
    var markClock: () -> Double {
        get { state.markClock }
        nonmutating set { state.markClock = newValue }
    }

    /// The raw seed, for same-module ergonomic layers (e.g. ``VouchFleet``).
    var seedData: Data {
        get throws {
            if let refusal = refusal { throw refusal }
            return seed
        }
    }

    private init(did: String, seed: Data, publicKey: Data, defaultExpirySeconds: Int64) {
        self.did = did
        self.seed = seed
        self.publicKey = publicKey
        self.defaultExpirySeconds = defaultExpirySeconds
    }

    /// Mint a fresh identity. With a domain it is did:web, without one did:key.
    public static func create(
        domain: String? = nil,
        defaultExpirySeconds: Int64 = 300
    ) throws -> VouchAgent {
        let kp = try Vouch.generateEd25519()
        let did: String
        if let domain = domain, !domain.isEmpty {
            did = "did:web:\(domain)"
        } else {
            did = kp.didKey
        }
        return VouchAgent(
            did: did, seed: kp.seed, publicKey: kp.publicKey,
            defaultExpirySeconds: defaultExpirySeconds
        )
    }

    /// Rehydrate an agent from stored key material (no new identity is minted).
    /// The public key must be the seed's, and a did:key must be that key's own.
    /// If they are not, every ``sign(action:target:resource:validSeconds:)`` and
    /// ``verify(_:)`` of this agent throws. Any other DID is not compared with
    /// the key.
    public static func load(did: String, seed: Data, publicKey: Data) -> VouchAgent {
        var agent = VouchAgent(did: did, seed: seed, publicKey: publicKey, defaultExpirySeconds: 300)
        // An identity can check what it signs. The core refuses a did:key that is
        // another key's, and a public key that is not the seed's. Some DIDs the
        // core does not take as a trusted name (a did:web on an IP address, say):
        // for those the one-key check shows the public key is the seed's.
        let signed = try? agent.sign(action: "check", target: "self", resource: "self")
        let own = signed.map { credential in
            (try? agent.verify(credential, status: .byCaller))?.valid == true
                || (!did.hasPrefix("did:key:")
                    && (try? VouchAgent.verifyWith(credential, publicKey: publicKey)) == true)
        }
        if own != true {
            agent.refusal = .Core(message: "the DID, the seed and the public key do not belong together")
        }
        return agent
    }

    /// Sign an intent as a Vouch Protocol credential, returning the signed credential JSON.
    public func sign(
        action: String,
        target: String,
        resource: String,
        validSeconds: Int64? = nil
    ) throws -> String {
        let now = Date()
        let validFrom = VouchAgent.iso(now)
        let validUntil = VouchAgent.iso(now.addingTimeInterval(TimeInterval(validSeconds ?? defaultExpirySeconds)))
        let credentialId = "urn:uuid:\(UUID().uuidString.lowercased())"
        var signed: String?
        defer { Telemetry.signed(did: did, action: action, target: target, resource: resource, credential: signed) }
        let unsigned = try VouchCredentials.build(
            issuerDid: did, action: action, target: target, resource: resource,
            validFrom: validFrom, validUntil: validUntil, credentialId: credentialId
        )
        let credential = try Vouch.sign(
            unsigned, seed: seedData, verificationMethod: VouchAgent.signerMethod(did), created: validFrom
        )
        signed = credential
        return credential
    }

    /// Trust another issuer: its DID and its Ed25519 public key. Only this
    /// agent's own DID and the issuers named here are accepted; a did:key is
    /// accepted only once it is named here with its key.
    ///
    /// The DID must not be empty and the key must be 32 bytes. If they are not,
    /// nothing is trusted and every later ``verify(_:status:)`` of this agent
    /// throws.
    public func trust(did issuerDid: String, publicKey issuerKey: Data) {
        state.lock.lock()
        defer { state.lock.unlock() }
        guard !issuerDid.isEmpty, issuerKey.count == 32 else {
            state.refusal = .Core(message: "trust needs a DID and its 32-byte Ed25519 public key")
            return
        }
        state.trusted[issuerDid] = issuerKey
    }

    /// Verify a credential with the core's decision, the same rules as every
    /// other SDK. True only when all of this holds: the issuer is this agent or
    /// one it trusts (``trust(did:publicKey:)``), under the pinned key; the proof,
    /// the issuer binding, the validity window and any delegation chain hold; a
    /// short-lived credential is shown for the first time; and the credential
    /// names no status list. For one that does, use ``verify(_:status:)``. It does
    /// not compare the credential with the call you are about to run: read its
    /// action, target and resource for that.
    public func verify(_ credentialJson: String) throws -> Bool {
        try verify(credentialJson, status: .lists([:])).valid
    }

    /// The same, with the status lists you fetched (``StatusCheck/lists(_:)``) or
    /// with the status left to your own code (``StatusCheck/byCaller``), and with
    /// the reason of a refusal.
    public func verify(_ credentialJson: String, status: StatusCheck) throws -> VerifyOutcome {
        if let refusal = refusal { throw refusal }
        state.lock.lock()
        let trusted = state.trusted
        let trustRefusal = state.refusal
        state.lock.unlock()
        if let trustRefusal = trustRefusal { throw trustRefusal }
        var keys: [String: String] = [did: VouchAgent.jwkText(publicKey)]
        for (issuerDid, key) in trusted where issuerDid != did {
            keys[issuerDid] = VouchAgent.jwkText(key)
        }
        var checkStatus = false
        var lists: [String] = []
        if let given = status.statusLists {
            checkStatus = true
            // A list that cannot be read is left out, and for it the core says
            // status_unavailable.
            for (url, list) in given where VouchAgent.isReadableList(list) {
                lists.append("\(try VouchAgent.jsonText([url]).dropFirst().dropLast()):\(list)")
            }
        }
        let request = try VouchAgent.jsonText([
            "credential": credentialJson,
            "now": VouchAgent.iso(Date()),
            "clockSkewSeconds": 30,
            "trustedKeys": keys,
            "requireTrustedIssuer": true,
            "checkStatus": checkStatus,
        ] as [String: Any])
        do {
            let answer = try Vouch.verifyDecision(
                "\(request.dropLast()),\"statusLists\":{\(lists.joined(separator: ","))}}")
            let outcome = accept(answer)
            Telemetry.verified(
                answer: outcome.valid ? answer : nil, reason: outcome.reason, credential: credentialJson)
            return outcome
        } catch {
            var message: String?
            if case CoreError.Core(let said) = error { message = said }
            Telemetry.verified(answer: nil, reason: message, credential: credentialJson)
            if let message = message { return .refused(message) }
            return .refused()
        }
    }

    /// Read the core's answer to a verify request, and mark a credential for one
    /// use as used. Only a whole answer is a yes: a part that is missing, or is
    /// not what the core sends, is a refusal.
    func accept(_ answer: String) -> VerifyOutcome {
        guard VouchAgent.isOneJsonObject(answer),
              let decision = try? JSONDecoder().decode(CoreAnswer.self, from: Data(answer.utf8))
        else {
            return .refused()
        }
        guard decision.valid else { return .refused(decision.reason) }
        guard let replay = decision.replay, !replay.key.isEmpty, replay.expiresAt.isFinite else {
            return .refused()
        }
        state.lock.lock()
        defer { state.lock.unlock() }
        // Read once more here: a credential that ended while it was being
        // checked is refused.
        let now = state.markClock()
        if replay.expiresAt < now { return .refused() }
        guard replay.singleUse else { return .good }
        // The core keeps a key until validUntil plus the largest skew any
        // verifier may allow (120 s); this agent allows 30 s.
        let largestSkew = 120.0, skew = 30.0
        if replay.expiresAt - largestSkew + skew < now { return .refused() }
        if !state.seen.remember(replay.key, expires: replay.expiresAt, now: now) {
            return .refused("this credential was already used")
        }
        return .good
    }

    /// True when the core reads the text as one JSON object with no key named
    /// twice. The grant digest is the core's strictest reader, and only that
    /// read is wanted here, so the digest itself is dropped.
    static func isOneJsonObject(_ text: String) -> Bool {
        !text.contains("\0") && (try? Vouch.grantDigest(text)) != nil
    }

    /// True when a status list can go into a verify request: it is one JSON
    /// object (``isOneJsonObject(_:)``), and it still reads where it will sit in
    /// the request, two levels down, so a page too deep for the request is left
    /// out.
    static func isReadableList(_ text: String) -> Bool {
        isOneJsonObject(text) && isOneJsonObject("{\"a\":{\"b\":\(text)}}")
    }

    static func jsonText(_ value: Any) throws -> String {
        String(decoding: try JSONSerialization.data(withJSONObject: value), as: UTF8.self)
    }

    // An Ed25519 key as JWK text, the form trustedKeys takes.
    static func jwkText(_ key: Data) -> String {
        let x = key.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"\(x)\"}"
    }

    /// Check a credential's signature and validity window under one key, with no
    /// issuer check, no replay memory and no look at a status list. Prefer
    /// ``verify(_:)``, which pins the issuer.
    public static func verifyWith(_ credentialJson: String, publicKey: Data) throws -> Bool {
        let result = try Vouch.verify(
            credentialJson, publicKey: publicKey, now: iso(Date()), clockSkewSeconds: 30
        )
        return result.valid
    }

    /// Resolve the Ed25519 public key for a did:key issuer. Returns nil for
    /// non-did:key issuers, which need an explicit key or a DID-document lookup.
    public static func publicKeyForIssuer(_ issuer: String?) -> Data? {
        guard let issuer = issuer, issuer.hasPrefix("did:key:") else { return nil }
        return try? Vouch.ed25519(fromDidKey: issuer)
    }

    /// The verificationMethod an Ed25519 proof by `did` names: a did:key names
    /// its key the way the did:key method does, with the key value as the
    /// fragment (`did:key:<mb>#<mb>`); any other DID names `<did>#key-1`.
    public static func signerMethod(_ did: String) -> String {
        let prefix = "did:key:"
        if did.hasPrefix(prefix) {
            let mb = String(did.dropFirst(prefix.count))
            if !mb.isEmpty && !mb.contains("#") {
                return "\(did)#\(mb)"
            }
        }
        return "\(did)#key-1"
    }

    /// A date as the protocol writes it, 2026-12-04T13:05:09Z. ISO8601DateFormatter
    /// has no region: it always counts years the Gregorian way and writes the
    /// time with colons, whatever the computer's region is.
    static func iso(_ date: Date) -> String {
        let f = ISO8601DateFormatter()
        f.timeZone = TimeZone(identifier: "UTC")
        f.formatOptions = [.withInternetDateTime]
        return f.string(from: date)
    }
}

/// Another name for ``VouchAgent``, and the clearer one: it holds an identity
/// and signs with it. It is the same type (a type alias), so it works everywhere
/// a `VouchAgent` is taken, such as ``VouchFleet``, and code that uses
/// `VouchAgent` keeps working unchanged. The Python, TypeScript, C++, Swift,
/// .NET and Java SDKs all use this name.
public typealias AgentIdentity = VouchAgent

/// Builds the unsigned Vouch Protocol credential body in-language and reads it back. The
/// shape matches the Rust core and the Python/TypeScript/Go SDKs; only the crypto
/// goes through the core, so credentials verify identically across SDKs.
public enum VouchCredentials {
    public static let vcContextV2 = "https://www.w3.org/ns/credentials/v2"
    public static let vouchContextV1 = "https://vouch-protocol.com/contexts/v1"
    public static let protocolVersion = "1.0"

    /// Construct the unsigned credential JSON. Intent fields are required.
    public static func build(
        issuerDid: String,
        action: String,
        target: String,
        resource: String,
        validFrom: String,
        validUntil: String,
        credentialId: String
    ) throws -> String {
        try build(
            issuerDid: issuerDid, action: action, target: target, resource: resource,
            delegatee: nil, validFrom: validFrom, validUntil: validUntil, credentialId: credentialId
        )
    }

    /// Construct the unsigned credential JSON with an added intent.delegatee
    /// field, used to grant another DID scoped authority (cross-device
    /// delegation; see ``VouchFleet``). Pass nil to omit it.
    public static func build(
        issuerDid: String,
        action: String,
        target: String,
        resource: String,
        delegatee: String?,
        validFrom: String,
        validUntil: String,
        credentialId: String
    ) throws -> String {
        for (name, value) in [("action", action), ("target", target), ("resource", resource)] {
            if value.isEmpty {
                throw VouchAgentError.invalidIntent(
                    "intent.\(name) is required and must be a non-empty string")
            }
        }
        var intent: [String: Any] = ["action": action, "target": target, "resource": resource]
        if let delegatee = delegatee, !delegatee.isEmpty {
            intent["delegatee"] = delegatee
        }
        let subject: [String: Any] = [
            "id": issuerDid, "vouchVersion": protocolVersion, "intent": intent,
        ]
        let vc: [String: Any] = [
            "@context": [vcContextV2, vouchContextV1],
            "id": credentialId,
            "type": ["VerifiableCredential", "VouchCredential"],
            "issuer": issuerDid,
            "validFrom": validFrom,
            "validUntil": validUntil,
            "credentialSubject": subject,
        ]
        let data = try JSONSerialization.data(withJSONObject: vc, options: [.sortedKeys])
        guard let json = String(data: data, encoding: .utf8) else {
            throw VouchAgentError.invalidIntent("could not encode credential JSON")
        }
        return json
    }

    /// A read-friendly view over a credential JSON.
    public struct Credential {
        private let root: [String: Any]

        public init(_ credentialJson: String) {
            let data = credentialJson.data(using: .utf8) ?? Data()
            root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        }

        public var action: String? { intentField("action") }
        public var target: String? { intentField("target") }
        public var resource: String? { intentField("resource") }

        /// The delegatee DID, if this credential is a delegation grant, else nil.
        public var delegatee: String? { intentField("delegatee") }

        public var id: String? { root["id"] as? String }
        public var validFrom: String? { root["validFrom"] as? String }
        public var validUntil: String? { root["validUntil"] as? String }

        public var issuer: String? {
            if let s = root["issuer"] as? String { return s }
            if let a = root["issuer"] as? [String] { return a.first }
            return nil
        }

        private func intentField(_ key: String) -> String? {
            guard let subject = root["credentialSubject"] as? [String: Any],
                  let intent = subject["intent"] as? [String: Any]
            else { return nil }
            return intent[key] as? String
        }
    }
}

/// Errors from the ergonomic layer.
public enum VouchAgentError: Error {
    case invalidIntent(String)
}

/// The parts of the core's answer that decide. Decoding fails when one has the
/// wrong type.
private struct CoreAnswer: Decodable {
    struct Replay: Decodable {
        let key: String
        let expiresAt: Double
        let singleUse: Bool
    }
    let valid: Bool
    let reason: String?
    let replay: Replay?
}

/// The verifier state a ``VouchAgent`` keeps: trusted issuers and accepted
/// credentials (replay key to keep-until, epoch seconds).
final class VerifierState {
    let lock = NSLock()
    var trusted: [String: Data] = [:]
    // Set when trust was given a DID or a key it cannot take.
    var refusal: CoreError?
    var seen = ReplayMemory()
    // The clock the replay mark reads, in seconds since the epoch. Tests set
    // another one.
    var markClock: () -> Double = { Date().timeIntervalSince1970 }
}

/// The short-lived credentials a ``VouchAgent`` has accepted (replay key to
/// keep-until, epoch seconds), the same rule as the Python, TypeScript and Go
/// replay stores. An entry is kept two minutes after its end. When the clock is
/// set back to before the end of an entry that was dropped, it cannot say what
/// was used before, so it refuses until the clock is past that end. The caller
/// holds the lock.
struct ReplayMemory {
    /// Seconds an entry is kept after its end (the same in every language).
    static let keepEndedSeconds: Double = 120

    private var seen: [String: Double] = [:]
    // The latest end of any entry that is no longer held.
    private var dropped = -Double.infinity

    /// Record `key` until `expires`. True for a first use; false for a replay,
    /// or when the clock was set back and it cannot say.
    mutating func remember(_ key: String, expires: Double, now: Double) -> Bool {
        if let until = seen[key], now <= until { return false }
        if now <= dropped { return false }
        for (old, end) in seen where end < now - ReplayMemory.keepEndedSeconds {
            seen.removeValue(forKey: old)
            dropped = max(dropped, end)
        }
        seen[key] = max(seen[key] ?? expires, expires)
        return true
    }
}
