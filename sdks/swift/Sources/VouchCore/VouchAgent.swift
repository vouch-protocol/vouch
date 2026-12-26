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

    /// The clock the replay mark reads, for tests in this module.
    var markClock: () -> Double {
        get { state.markClock }
        nonmutating set { state.markClock = newValue }
    }

    /// The raw seed, for same-module ergonomic layers (e.g. ``VouchFleet``).
    var seedData: Data { seed }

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
    public static func load(did: String, seed: Data, publicKey: Data) -> VouchAgent {
        VouchAgent(did: did, seed: seed, publicKey: publicKey, defaultExpirySeconds: 300)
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
        let unsigned = try VouchCredentials.build(
            issuerDid: did, action: action, target: target, resource: resource,
            validFrom: validFrom, validUntil: validUntil, credentialId: credentialId
        )
        return try Vouch.sign(
            unsigned, seed: seed, verificationMethod: VouchAgent.signerMethod(did), created: validFrom
        )
    }

    /// Trust another issuer: its DID and its Ed25519 public key. Only this
    /// agent's own DID and the issuers named here are accepted; a did:key is
    /// accepted only once it is named here with its key.
    public func trust(did issuerDid: String, publicKey issuerKey: Data) {
        state.lock.lock()
        defer { state.lock.unlock() }
        state.trusted[issuerDid] = issuerKey
    }

    /// Verify a credential with the core's decision, the same rules as every
    /// other SDK: the issuer must be this agent or one it trusts (``trust(did:publicKey:)``),
    /// under the pinned key; the proof, the issuer binding and the validity
    /// window must hold; and a short-lived credential is accepted once.
    public func verify(_ credentialJson: String) throws -> Bool {
        state.lock.lock()
        defer { state.lock.unlock() }
        var keys: [String: String] = [did: VouchAgent.jwkText(publicKey)]
        for (issuerDid, key) in state.trusted where issuerDid != did {
            keys[issuerDid] = VouchAgent.jwkText(key)
        }
        let request: [String: Any] = [
            "credential": credentialJson,
            "now": VouchAgent.iso(Date()),
            "clockSkewSeconds": 30,
            "trustedKeys": keys,
            "requireTrustedIssuer": true,
            "checkStatus": false,
        ]
        let text = String(decoding: try JSONSerialization.data(withJSONObject: request), as: UTF8.self)
        guard let answer = try? Vouch.verifyDecision(text),
              let decision = try? JSONSerialization.jsonObject(with: Data(answer.utf8)) as? [String: Any],
              decision["valid"] as? Bool == true
        else { return false }
        guard let replay = decision["replay"] as? [String: Any],
              replay["singleUse"] as? Bool == true,
              let key = replay["key"] as? String,
              let expires = (replay["expiresAt"] as? NSNumber)?.doubleValue
        else { return true }
        // Read once more here: a credential that ended while it was being
        // checked is refused. The core keeps a key until validUntil plus the
        // largest skew any verifier may allow (120 s); this agent allows 30 s.
        let now = state.markClock()
        let largestSkew = 120.0, skew = 30.0
        if expires - largestSkew + skew < now { return false }
        return state.seen.remember(key, expires: expires, now: now)
    }

    // An Ed25519 key as JWK text, the form trustedKeys takes.
    static func jwkText(_ key: Data) -> String {
        let x = key.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"\(x)\"}"
    }

    /// Verify a credential against an explicit public key.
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

/// The verifier state a ``VouchAgent`` keeps: trusted issuers and accepted
/// credentials (replay key to keep-until, epoch seconds).
final class VerifierState {
    let lock = NSLock()
    var trusted: [String: Data] = [:]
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
