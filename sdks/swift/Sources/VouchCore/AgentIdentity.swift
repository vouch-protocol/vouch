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
/// let agent = try AgentIdentity.create(domain: "agent.example")
/// let signed = try agent.sign(action: "read", target: "did:web:files",
///                             resource: "https://files/x")
/// let ok = try agent.verify(signed)
/// ```
///
/// With a domain the identity is `did:web:<domain>`; without one it is a
/// self-certifying `did:key`.
public struct AgentIdentity {
    public let did: String
    public let publicKey: Data
    private let seed: Data
    private let defaultExpirySeconds: Int64
    // Issuers this agent trusts and the credentials it has accepted, shared by
    // copies of this value.
    private let state = VerifierState()
    // Set when the keys given to load do not belong together. Nothing is then
    // signed or verified.
    private var refusal: VouchError?
    // The post-quantum keys of a saved identity, and the function that signs
    // for a key held elsewhere.
    private var extra: [String: Any] = [:]
    private var backend: ((Data) throws -> Data)?
    /// True when the Ed25519 key is held elsewhere, so no seed is here.
    var keyHeldElsewhere: Bool { backend != nil }
    // The grant chain this identity works under (JSON text of a list, root
    // first): the one it was made with by ``helper(_:options:)`` or as a
    // replica, or the card it was first given. Shared by copies of this value.
    private let heldChainBox = HeldChain()
    var held: String? {
        get { heldChainBox.get() }
        nonmutating set { heldChainBox.set(newValue) }
    }

    /// Remember `chain` when this identity holds none yet.
    func keepChain(_ chain: Json) { heldChainBox.keepFirst(chain.text) }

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

    /// The 64-byte Ed25519 signature of `input`: the bytes a heartbeat rule or a
    /// limit record hands back to sign.
    public func signBytes(_ input: Data) throws -> Data {
        if let refusal = refusal { throw refusal }
        guard let backend = backend else { return try Vouch.sign(seed: seedData, message: input) }
        guard let signature = try? backend(input), signature.count == 64 else {
            throw VouchError.Core(message: "the signing backend did not sign")
        }
        return signature
    }

    private init(did: String, seed: Data, publicKey: Data, defaultExpirySeconds: Int64) {
        self.did = did
        self.seed = seed
        self.publicKey = publicKey
        self.defaultExpirySeconds = defaultExpirySeconds
    }

    /// Mint a fresh identity: an Ed25519 key, and an ML-DSA key for
    /// post-quantum signing. With a domain it is did:web, without one did:key.
    /// `postQuantumSuite` names the ML-DSA level: "mldsa44-jcs-2024" (ML-DSA-44,
    /// the default) or "mldsa65-jcs-2024" (ML-DSA-65). An empty one makes an
    /// identity with the Ed25519 key alone. The DID holds only the Ed25519
    /// key, so a verifier pins the ML-DSA key with
    /// ``trust(did:publicKey:mldsaPublicKey:)``.
    public static func create(
        domain: String? = nil,
        defaultExpirySeconds: Int64 = 300,
        postQuantumSuite: String = "mldsa44-jcs-2024"
    ) throws -> AgentIdentity {
        let suites = postQuantumSuite.isEmpty ? [] : [postQuantumSuite]
        guard var keys = try rules(["fn": "create", "postQuantumSuites": suites])["keys"]
                as? [String: Any],
              let didKey = keys["did"] as? String,
              let seed = (keys["ed25519Seed"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let publicKey = (keys["ed25519PublicKey"] as? String).flatMap({ Data(base64Encoded: $0) })
        else { throw VouchError.Core(message: "no identity was made") }
        for name in ["did", "ed25519Seed", "ed25519PublicKey"] { keys[name] = nil }
        var did = didKey
        if let domain = domain, !domain.isEmpty { did = "did:web:\(domain)" }
        var agent = AgentIdentity(
            did: did, seed: seed, publicKey: publicKey, defaultExpirySeconds: defaultExpirySeconds)
        agent.extra = keys
        return agent
    }

    /// Rehydrate an agent from stored key material (no new identity is minted).
    /// The public key must be the seed's, and a did:key must be that key's own.
    /// If they are not, every ``sign(action:target:resource:validSeconds:)`` and
    /// ``verify(_:)`` of this agent throws. Any other DID is not compared with
    /// the key.
    public static func load(did: String, seed: Data, publicKey: Data) -> AgentIdentity {
        var agent = AgentIdentity(did: did, seed: seed, publicKey: publicKey, defaultExpirySeconds: 300)
        // An identity can check what it signs. The core refuses a did:key that is
        // another key's, and a public key that is not the seed's. Some DIDs the
        // core does not take as a trusted name (a did:web on an IP address, say):
        // for those the one-key check shows the public key is the seed's.
        let signed = try? agent.signPlain(action: "check", target: "self", resource: "self", validSeconds: nil)
        let own = signed.map { credential in
            (try? agent.verify(credential, status: .byCaller, requirePostQuantum: false))?.valid == true
                || (!did.hasPrefix("did:key:")
                    // The one-key check signs with Ed25519 alone.
                    && (try? Vouch.verifyWithKeys(credential, publicKey: publicKey, requirePostQuantum: false))?.valid == true)
        }
        if own != true {
            agent.refusal = .Core(message: "the DID, the seed and the public key do not belong together")
        }
        return agent
    }

    /// Sign an intent as a Vouch Protocol credential, returning the signed
    /// credential JSON. It carries an Ed25519 proof and a post-quantum proof.
    public func sign(
        action: String,
        target: String,
        resource: String,
        validSeconds: Int64? = nil
    ) throws -> String {
        try sign(
            action: action, target: target, resource: resource,
            options: SignOptions(validSeconds: validSeconds))
    }

    /// This identity's ML-DSA public key, for a verifier to pin with
    /// ``trust(did:publicKey:mldsaPublicKey:)``. Nil when it holds none.
    public var mldsaPublicKey: Data? {
        (extra["mldsaPublicKey"] as? String).flatMap { Data(base64Encoded: $0) }
    }

    /// The line this agent hands to whoever gives it permission: its DID and, for a
    /// did:key, every post-quantum key it signs with, as public text
    /// (`did:key:z6Mk...=uZg...`). `vouch whoami --keys` prints the same line. Give
    /// it to ``delegate(to:action:target:resource:options:)`` as `to`, and a server
    /// that trusts the owner needs to be told nothing about this agent.
    public func agentLine() throws -> String {
        let answer = try AgentIdentity.rules(["fn": "agentLine", "keys": publicKeys()])
        guard let line = answer["line"] as? String else { throw VouchError.Core(message: "the core gave no line") }
        return line
    }

    // The keys without their secrets, as the core takes them.
    private func publicKeys() -> [String: Any] {
        var keys: [String: Any] = ["did": did, "ed25519PublicKey": publicKey.base64EncodedString()]
        for name in ["mldsaPublicKey", "slhdsa128PublicKey"] {
            if let value = extra[name] { keys[name] = value }
        }
        return keys
    }

    // Signs with the Ed25519 key alone and no grant: how load checks that the
    // keys belong together.
    private func signPlain(
        action: String, target: String, resource: String, validSeconds: Int64?
    ) throws -> String {
        let now = Date()
        let validFrom = AgentIdentity.iso(now)
        let validUntil = AgentIdentity.iso(now.addingTimeInterval(TimeInterval(validSeconds ?? defaultExpirySeconds)))
        let credentialId = "urn:uuid:\(UUID().uuidString.lowercased())"
        var signed: String?
        defer { Telemetry.signed(did: did, action: action, delegatee: nil, credential: signed) }
        let unsigned = try VouchCredentials.build(
            issuerDid: did, action: action, target: target, resource: resource,
            validFrom: validFrom, validUntil: validUntil, credentialId: credentialId
        )
        let credential = try Vouch.attachProof(
            unsigned, seed: seedData, verificationMethod: AgentIdentity.signerMethod(did), created: validFrom
        )
        signed = credential
        return credential
    }

    /// Trust another issuer: its DID and its Ed25519 public key. Only this
    /// agent's own DID and the issuers named here are accepted; a did:key is
    /// accepted only once it is named here with its key.
    ///
    /// `mldsaPublicKey` is the issuer's ML-DSA public key
    /// (``mldsaPublicKey``), when it signs post-quantum. A DID holds only the
    /// Ed25519 key, so a post-quantum proof is checked only with the ML-DSA
    /// key given here.
    ///
    /// The DID must not be empty, the key must be 32 bytes and the ML-DSA key
    /// an ML-DSA public key. If they are not, nothing is trusted and every
    /// later ``verify(_:status:)`` of this agent throws.
    public func trust(did issuerDid: String, publicKey issuerKey: Data, mldsaPublicKey: Data? = nil) {
        let multikey = mldsaPublicKey.flatMap { try? Multikey.encodeMldsaPublic($0) }
        state.lock.lock()
        defer { state.lock.unlock() }
        guard !issuerDid.isEmpty, issuerKey.count == 32 else {
            state.refusal = .Core(message: "trust needs a DID and its 32-byte Ed25519 public key")
            return
        }
        if mldsaPublicKey != nil && multikey == nil {
            state.refusal = .Core(
                message: "the ML-DSA key is not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 public key")
            return
        }
        state.trusted[issuerDid] = issuerKey
        if let key = mldsaPublicKey, let multikey = multikey {
            state.trustedMldsa[issuerDid] = (key, multikey)
        } else {
            state.trustedMldsa[issuerDid] = nil
        }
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
    /// the reason of a refusal. `requirePostQuantum` false accepts a credential
    /// with the Ed25519 proof alone while no ML-DSA key is known for its
    /// issuer. A known ML-DSA key (this identity's own, or one pinned with
    /// ``trust(did:publicKey:mldsaPublicKey:)``) always requires its proof.
    public func verify(
        _ credentialJson: String, status: StatusCheck, requirePostQuantum: Bool = true
    ) throws -> VerifyOutcome {
        if let refusal = refusal { throw refusal }
        state.lock.lock()
        let trusted = state.trusted
        let trustedMldsa = state.trustedMldsa
        let trustRefusal = state.refusal
        state.lock.unlock()
        if let trustRefusal = trustRefusal { throw trustRefusal }
        var keys: [String: String] = [did: AgentIdentity.jwkText(publicKey)]
        for (issuerDid, key) in trusted where issuerDid != did {
            keys[issuerDid] = AgentIdentity.jwkText(key)
        }
        // The ML-DSA keys, as Multikeys: this identity's own, and those pinned.
        // A key pinned for this identity's own DID counts too: its own key,
        // when it holds one, comes first.
        var mldsaKeys: [String: String] = [:]
        for (issuerDid, key) in trustedMldsa { mldsaKeys[issuerDid] = key.multikey }
        if let own = mldsaPublicKey { mldsaKeys[did] = try Multikey.encodeMldsaPublic(own) }
        var checkStatus = false
        var lists: [String] = []
        if let given = status.statusLists {
            checkStatus = true
            // A list that cannot be read is left out, and for it the core says
            // status_unavailable.
            for (url, list) in given where AgentIdentity.isReadableList(list) {
                lists.append("\(try AgentIdentity.jsonText([url]).dropFirst().dropLast()):\(list)")
            }
        }
        let request = try AgentIdentity.jsonText([
            "credential": credentialJson,
            "now": AgentIdentity.iso(Date()),
            "clockSkewSeconds": 30,
            "trustedKeys": keys,
            "mldsaKeys": mldsaKeys,
            "requirePostQuantum": requirePostQuantum,
            "requireTrustedIssuer": true,
            // No policy names anybody beside the trusted keys above.
            "callersByName": [String](),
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
            if case VouchError.Core(let said) = error { message = said }
            Telemetry.verified(answer: nil, reason: message, credential: credentialJson)
            if let message = message { return .refused(message) }
            return .refused()
        }
    }

    /// Read the core's answer to a verify request, and mark a credential for one
    /// use as used. Only a whole answer is a yes: a part that is missing, or is
    /// not what the core sends, is a refusal.
    func accept(_ answer: String) -> VerifyOutcome {
        guard AgentIdentity.isOneJsonObject(answer),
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

    /// Caller text that goes into a request as one member: exactly one JSON
    /// object, read strictly (no key named twice, nothing after it, no zero
    /// byte), or an error naming the member.
    static func objectPart(_ text: String, _ name: String) throws -> String {
        let first = text.unicodeScalars.first { !" \t\r\n".unicodeScalars.contains($0) }
        guard !text.unicodeScalars.contains("\u{0}"), first == "{",
              (try? VouchCore.checkJsonNoDuplicates(text: text)) != nil
        else { throw VouchError.Core(message: "\(name) must be a JSON object") }
        return text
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
    /// ``verify(_:)``, which pins the issuer. A credential with a post-quantum
    /// proof needs the issuer's `mldsaPublicKey`, and with it that proof is
    /// required. A post-quantum proof is required, so a credential signed with
    /// Ed25519 alone is not valid here: check one with `Vouch.verifyWithKeys`
    /// and `requirePostQuantum: false`.
    public static func verifyWith(
        _ credentialJson: String, publicKey: Data, mldsaPublicKey: Data? = nil
    ) throws -> Bool {
        if let mldsaPublicKey = mldsaPublicKey {
            return try Vouch.verifyWithKeys(
                credentialJson, publicKey: publicKey, mldsaPublicKey: mldsaPublicKey).valid
        }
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

    // One call of the core. A refusal is thrown.
    private static func call(
        _ run: (String) throws -> String, _ request: [String: Any]
    ) throws -> [String: Any] {
        let answer = try run(try jsonText(request))
        guard let object = try JSONSerialization.jsonObject(with: Data(answer.utf8)) as? [String: Any] else {
            throw VouchError.Core(message: "the core gave no answer")
        }
        if let refused = object["refusal"] as? String { throw VouchError.Core(message: refused) }
        return object
    }

    private static func rules(_ request: [String: Any]) throws -> [String: Any] {
        try call({ try identityRules(requestJson: $0) }, request)
    }

    // The keystore, VOUCH_KEY and VOUCH_GRANT. The core reads the environment.
    private static func store(_ request: [String: Any]) throws -> [String: Any] {
        try call({ try identityStore(requestJson: $0) }, request)
    }

    /// The identity this computer saved, the one `vouch init` made: the key
    /// VOUCH_KEY names, else the identity `did` (or VOUCH_DID) names in the
    /// keystore, else the only one saved there. A locked identity opens with
    /// VOUCH_KEY_PASSPHRASE. Several saved and none chosen throws.
    public static func load(did: String? = nil) throws -> AgentIdentity {
        var request: [String: Any] = ["fn": "load"]
        if let did = did { request["did"] = did }
        guard var keys = try store(request)["keys"] as? [String: Any],
              let identity = keys["did"] as? String,
              let seed = (keys["ed25519Seed"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let publicKey = (keys["ed25519PublicKey"] as? String).flatMap({ Data(base64Encoded: $0) })
        else { throw VouchError.Core(message: "the saved identity cannot be read") }
        for name in ["did", "ed25519Seed", "ed25519PublicKey"] { keys[name] = nil }
        var agent = AgentIdentity(did: identity, seed: seed, publicKey: publicKey, defaultExpirySeconds: 300)
        agent.extra = keys
        return agent
    }

    /// An identity whose Ed25519 key is held elsewhere (the Secure Enclave, a
    /// cloud key service) and never comes here. `publicKey` is a Multikey, a JWK
    /// or PEM text. `sign` gets the 64 bytes to sign and returns the 64-byte
    /// signature, which is checked before the credential is handed out. It
    /// signs, delegates and verifies; it cannot sign post-quantum or be saved.
    public static func fromBackend(
        did: String, publicKey: String, sign: @escaping (Data) throws -> Data
    ) throws -> AgentIdentity {
        guard let key = (try rules(["fn": "publicKey", "text": publicKey])["publicKey"] as? String)
            .flatMap({ Data(base64Encoded: $0) })
        else { throw VouchError.Core(message: "that is not an Ed25519 public key") }
        var agent = AgentIdentity(did: did, seed: Data(), publicKey: key, defaultExpirySeconds: 300)
        agent.backend = sign
        // The core judges the DID and the key as it will when it signs.
        _ = try agent.prepare(["action": "check", "target": "self", "resource": "self"])
        return agent
    }

    /// This identity's Ed25519 seed as hex, for the core to sign the owner's
    /// yes or stop of a job card.
    func ownerSeedHex() throws -> String {
        if let refusal = refusal { throw refusal }
        if backend != nil {
            throw VouchError.Core(
                message: "the key of \(did) is held elsewhere, so this identity cannot sign the owner's yes or stop here")
        }
        return seed.map { String(format: "%02x", $0) }.joined()
    }

    /// The ML-DSA key pair this identity keeps (base64), or nil. With one, a
    /// job card, its yes and its stop carry two proofs; the core decides by the card.
    func ownMldsa() -> (secret: String, publicKey: String)? {
        guard backend == nil, let secret = extra["mldsaSecretKey"] as? String,
            let publicKey = extra["mldsaPublicKey"] as? String
        else { return nil }
        return (secret, publicKey)
    }

    /// This identity's ML-DSA public key as a "u" Multikey, for the second
    /// signature of a live message. Refused when it holds none, saying how to
    /// add one or how to sign with one signature (`optOut`). It never signs
    /// with one on its own.
    func liveMldsaKey(_ what: String, _ optOut: String) throws -> String {
        if ownMldsa() != nil, let key = mldsaPublicKey { return try Multikey.encodeMldsaPublic(key) }
        if backend != nil {
            throw VouchError.Core(message: "\(what) has two signatures, and the key of \(did) is held elsewhere, "
                + "so this identity signs with the Ed25519 key alone: \(optOut)")
        }
        throw VouchError.Core(message: "\(what) has two signatures, and \(did) holds no ML-DSA key. Add one with "
            + "`vouch init --did \(did) --add-post-quantum-key`, then open it again with AgentIdentity.load, or "
            + "\(optOut) to sign with the Ed25519 key alone")
    }

    /// An agent's line (``agentLine()``) as its DID and ML-DSA Multikey.
    static func readAgentLine(_ line: String) throws -> (did: String, mldsa: String) {
        let read = try JsonReader.read(
            grantChainRules(
                requestJson: Json.object([
                    Json.Member("fn", .string("readAgentLine")), Json.Member("text", .string(line)),
                ]).text))
        if let error = read["error"]?.string { throw VouchError.Core(message: error) }
        guard let did = read["ok"]?["did"]?.string, let mldsa = read["ok"]?["delegateeKeys"]?["mldsa"]?.string else {
            throw VouchError.Core(
                message: "\(line) names no ML-DSA key: give the agent's line (vouch whoami --keys), or its key")
        }
        return (did, mldsa)
    }

    /// Save this identity in the keystore (~/.vouch/keys) or in `keyDir`, locked
    /// with `passphrase`. With none a random lock is made and kept in the OS
    /// vault (the macOS Keychain, Windows DPAPI, systemd-creds or the Secret
    /// Service on Linux), else VOUCH_KEY_PASSPHRASE locks it; with neither,
    /// nothing is saved and the error says what to do. Returns where.
    @discardableResult
    public func save(passphrase: String? = nil, keyDir: String? = nil) throws -> String {
        if let refusal = refusal { throw refusal }
        if backend != nil {
            throw VouchError.Core(message: "the key of \(did) is held elsewhere, so there is nothing here to save")
        }
        var request: [String: Any] = ["fn": "save", "keys": try keys()]
        if let passphrase = passphrase { request["passphrase"] = passphrase }
        if let keyDir = keyDir { request["keyDir"] = keyDir }
        guard let location = try AgentIdentity.store(request)["location"] as? String else {
            throw VouchError.Core(message: "the identity was not saved")
        }
        return location
    }

    /// Whether this identity's key is held elsewhere.
    var heldElsewhere: Bool { backend != nil }

    /// This identity's ML-DSA secret key, base64, or nil.
    var mldsaSecretKeyB64: String? { extra["mldsaSecretKey"] as? String }

    /// This identity with an ML-DSA key pair (standard base64) the caller
    /// holds, for tests that load a fixed person of a shared vector.
    func withMldsaKeys(secret: String, public publicKey: String) -> AgentIdentity {
        var out = self
        out.extra["mldsaSecretKey"] = secret
        out.extra["mldsaPublicKey"] = publicKey
        return out
    }

    /// Sign these bytes where the key is held.
    func signElsewhere(_ input: Data) throws -> Data {
        guard let backend = backend else { throw VouchError.Core(message: "the key of \(did) is held here") }
        return try backend(input)
    }

    // Sign a credential the core built (a trust credential, a fleet grant) with
    // this identity's keys: both proofs, or the Ed25519 one alone with
    // postQuantum false. optOut says how to opt out where the caller is.
    func signBuilt(_ credentialJson: String, created: String, postQuantum: Bool, optOut: String) throws -> String {
        if backend != nil {
            throw VouchError.Core(message: postQuantum
                ? "the key of \(did) is held elsewhere, so this identity signs with the Ed25519 key alone: "
                    + optOut + ", and sign it where the key is"
                : "the key of \(did) is held elsewhere: sign this credential where the key is")
        }
        let keysText = String(decoding: try JSONSerialization.data(withJSONObject: try keys(), options: [.sortedKeys]),
                              as: UTF8.self)
        let request = "{\"op\":\"sign\",\"credential\":\(credentialJson),\"keys\":\(keysText),"
            + "\"created\":\(Json.string(created).text),\"postQuantum\":\(postQuantum)}"
        let answer: String
        do {
            answer = try rootOfTrustRules(requestJson: request)
        } catch VouchError.Core(let message) where message.contains("holds no post-quantum key") {
            var words = message
            for prefix in ["json error: ", "crypto error: "] where words.hasPrefix(prefix) {
                words = String(words.dropFirst(prefix.count))
            }
            throw VouchError.Core(message: words + ": " + optOut + " to sign with the Ed25519 key alone")
        }
        guard let credential = try JsonReader.read(answer)["credential"] else {
            throw VouchError.Core(message: "nothing was signed")
        }
        return credential.text
    }

    private func keys() throws -> [String: Any] {
        var keys = extra
        keys["did"] = did
        keys["ed25519Seed"] = try seedData.base64EncodedString()
        keys["ed25519PublicKey"] = publicKey.base64EncodedString()
        return keys
    }

    /// Sign with an amount, under a grant, or with post-quantum proofs.
    public func sign(
        action: String, target: String, resource: String, options: SignOptions
    ) throws -> String {
        var what: [String: Any] = ["action": action, "target": target, "resource": resource]
        if let amount = options.amount { what["amount"] = try AgentIdentity.number(amount) }
        return try made(
            what, validSeconds: options.validSeconds, reputationScore: options.reputationScore,
            parentCredential: options.parentCredential, postQuantum: options.postQuantum)
    }

    /// Give another agent a permission: this action, at this service, on this and
    /// what is under it. Returns the grant, or under VOUCH_GRANT or the chain this
    /// identity was made with the whole chain, ready to hand on.
    ///
    /// `to` is the agent's line (``agentLine()``). The grant then names its
    /// post-quantum key, and a server that trusts you takes the agent's calls with
    /// nothing more to set up. A DID alone works too: a server must then have the
    /// agent's ML-DSA key in its policy.
    public func delegate(
        to: String, action: String, target: String, resource: String,
        options: DelegateOptions = DelegateOptions()
    ) throws -> String {
        var what: [String: Any] = ["action": action, "target": target, "resource": resource, "delegatee": to]
        if let most = options.maxSpend { what["maxSpend"] = try AgentIdentity.number(most) }
        return try made(
            what, validSeconds: options.validSeconds, reputationScore: options.reputationScore,
            parentCredential: options.parentCredential, postQuantum: options.postQuantum)
    }

    /// Sign an A2A Agent Card. `card` is the card as JSON text, as it will be
    /// served. What comes back is the card with this identity's credential on
    /// it: in the extension `Guard.a2aExtensionURI` when the card declares it,
    /// else as its `vouchCredential`. Whoever receives it checks it with
    /// `Guard.checkAgentCard`.
    ///
    /// Throws when an address in the card is not a plain https address, or does
    /// not belong to this identity. The error says which one, and what to do.
    public func signAgentCard(_ card: String, options: AgentCardOptions = AgentCardOptions()) throws -> String {
        if let refusal = refusal { throw refusal }
        let parent = options.parentCredential.flatMap { $0.isEmpty ? nil : $0 }
        var request = [
            Json.Member("fn", .string("signCard")), Json.Member("card", .string(card)),
            Json.Member("issuer", .string(did)),
        ]
        if let parent = parent {
            guard let read = try? JsonReader.read(parent) else {
                throw VouchError.Core(message: "parent_credential is not valid JSON")
            }
            request.append(Json.Member("parentCredential", read))
        }
        let core = GuardCore()
        let asked: Json
        do {
            asked = try core.askGuard(request)
        } catch VouchError.Core(let message) where message.hasPrefix("json error: ") {
            throw VouchError.Core(message: String(message.dropFirst("json error: ".count)))
        }
        guard let intent = asked["intent"],
              let what = try JSONSerialization.jsonObject(with: Data(intent.text.utf8)) as? [String: Any]
        else { throw VouchError.Core(message: "the core gave nothing to sign") }
        var lasts = options.validSeconds
        if lasts == nil, case .number(let seconds)? = asked["validSeconds"] { lasts = Int64(seconds) }
        let credential = try made(
            what, validSeconds: lasts, reputationScore: nil, parentCredential: parent,
            postQuantum: options.postQuantum, useHeld: false)
        let signed = try core.askGuard([
            Json.Member("fn", .string("signedCard")), Json.Member("card", .string(card)),
            Json.Member("credential", try JsonReader.read(credential)),
        ])
        guard let whole = signed["card"] else { throw VouchError.Core(message: "nothing was signed") }
        return whole.text
    }

    // A whole number as a whole number, so the credential reads the same in every language.
    private static func number(_ value: Double) throws -> Any {
        guard value.isFinite else { throw VouchError.Core(message: "an amount must be a finite number") }
        if value == value.rounded() && abs(value) <= 9007199254740991 { return Int64(value) }
        return value
    }

    private func prepare(_ sign: [String: Any]) throws -> [String: Any] {
        var what = sign
        if what["defaultValidSeconds"] == nil { what["defaultValidSeconds"] = defaultExpirySeconds }
        return try AgentIdentity.rules([
            "fn": "prepare", "did": did, "publicKey": publicKey.base64EncodedString(),
            "now": AgentIdentity.iso(Date()), "sign": what,
        ])
    }

    // A credential as JSON text, written as the other languages write it: a
    // "/" stays a "/".
    private static func jsonValue(_ value: Any) throws -> String {
        String(
            decoding: try JSONSerialization.data(withJSONObject: value, options: [.withoutEscapingSlashes]),
            as: UTF8.self)
    }

    // Sign `what` (the core's S): under the grant given, else the chain this
    // identity holds, else the one VOUCH_GRANT names, with this identity's key
    // or with the function that holds it. useHeld false: under the grant given
    // or none, never one it holds or the one VOUCH_GRANT names.
    func made(
        _ what: [String: Any], validSeconds: Int64?, reputationScore: Int?,
        parentCredential: String?, postQuantum: Bool, useHeld: Bool = true
    ) throws -> String {
        var signed: String?
        defer {
            Telemetry.signed(
                did: did, action: what["action"] as? String, delegatee: what["delegatee"] as? String,
                credential: signed)
        }
        let credential = try signing(
            what, validSeconds: validSeconds, reputationScore: reputationScore,
            parentCredential: parentCredential, postQuantum: postQuantum, useHeld: useHeld)
        signed = credential
        return credential
    }

    private func signing(
        _ what: [String: Any], validSeconds: Int64?, reputationScore: Int?,
        parentCredential: String?, postQuantum: Bool, useHeld: Bool
    ) throws -> String {
        if let refusal = refusal { throw refusal }
        var sign = what
        sign["defaultValidSeconds"] = defaultExpirySeconds
        if let validSeconds = validSeconds { sign["validSeconds"] = validSeconds }
        if let reputationScore = reputationScore { sign["reputationScore"] = reputationScore }
        let grant = sign["delegatee"] != nil
        let given = !(parentCredential ?? "").isEmpty
        var parent: Any?
        if given {
            guard let read = try? JSONSerialization.jsonObject(with: Data(parentCredential!.utf8)) else {
                throw VouchError.Core(message: "parent_credential is not valid JSON")
            }
            parent = read
        } else if !useHeld {
            parent = nil
        } else if let held = held {
            // The chain this identity was made with (helper or replica).
            parent = try JSONSerialization.jsonObject(with: Data(held.utf8))
        } else {
            let found = try AgentIdentity.store(["fn": "grant", "did": did])["parentCredential"]
            if let found = found, !(found is NSNull) { parent = found }
        }
        if let parent = parent { sign["parentCredential"] = parent }
        let credential: Any
        if let backend = backend {
            if postQuantum {
                throw VouchError.Core(message: "the key of \(did) is held elsewhere, so this identity signs with "
                    + "the Ed25519 key alone: a post-quantum proof set needs every key in this process. "
                    + "Set postQuantum: false in the options")
            }
            let prepared = try prepare(sign)
            guard let body = prepared["prepared"],
                  let input = (prepared["signingInput"] as? String).flatMap({ Data(base64Encoded: $0) })
            else { throw VouchError.Core(message: "the core gave nothing to sign") }
            let signature: Data
            do {
                signature = try backend(input)
            } catch {
                throw VouchError.Core(message: "the signing backend did not sign")
            }
            let attached = try AgentIdentity.rules([
                "fn": "attach", "prepared": body, "publicKey": publicKey.base64EncodedString(),
                "signature": signature.base64EncodedString(),
            ])
            guard let made = attached["credential"] else {
                throw VouchError.Core(message: "the signing backend did not sign")
            }
            credential = made
            // prepare gives the grant alone; a grant under VOUCH_GRANT goes on as the chain.
            if grant, !given, let parent = parent {
                let chain = try AgentIdentity.call(
                    { try grantChainRules(requestJson: $0) },
                    ["fn": "grantChain", "parent": parent, "grant": made])
                if let error = chain["error"] as? String { throw VouchError.Core(message: error) }
                guard let whole = chain["ok"] else { throw VouchError.Core(message: "the chain was not made") }
                return try AgentIdentity.jsonValue(whole)
            }
        } else {
            let answer = try signedByCore(sign, postQuantum: postQuantum)
            guard let made = answer["credential"] else { throw VouchError.Core(message: "nothing was signed") }
            credential = made
            // With the grant you named, the grant itself comes back, not the chain.
            if grant, given, let links = made as? [Any], let last = links.last {
                return try AgentIdentity.jsonValue(last)
            }
        }
        return try AgentIdentity.jsonValue(credential)
    }

    // The core signs with this identity's keys. An identity with no ML-DSA key
    // is told how to sign with the Ed25519 key alone, or how to add one.
    private func signedByCore(_ sign: [String: Any], postQuantum: Bool) throws -> [String: Any] {
        do {
            return try AgentIdentity.rules([
                "fn": "sign", "keys": try keys(), "now": AgentIdentity.iso(Date()), "sign": sign,
                "postQuantum": postQuantum,
            ])
        } catch VouchError.Core(let message) where message.contains("holds no post-quantum key") {
            throw VouchError.Core(message: message + ". To sign with the Ed25519 key alone, set postQuantum: "
                + "false in the options. To add an ML-DSA key to a saved identity, run `vouch init --did \(did) "
                + "--add-post-quantum-key`, then open it again with AgentIdentity.load. A new identity made "
                + "with AgentIdentity.create() holds one from the start.")
        }
    }

    /// The whole chain this identity works under, root first, as a JSON list:
    /// the one given, else the one it was made with, else the one VOUCH_GRANT
    /// names. Throws when there is none.
    func heldChain(_ given: String?) throws -> Json {
        if let refusal = refusal { throw refusal }
        var found: Json?
        if let given = given, !given.isEmpty {
            guard let read = try? JsonReader.read(given) else {
                throw VouchError.Core(message: "parent_credential is not valid JSON")
            }
            found = read
        } else if let held = held {
            found = try JsonReader.read(held)
        } else {
            let answer = try JsonReader.read(
                identityStore(
                    requestJson: Json.object([Json.Member("fn", .string("grant")), Json.Member("did", .string(did))])
                        .text))
            if let refused = answer["refusal"]?.string { throw VouchError.Core(message: refused) }
            found = answer["parentCredential"]
        }
        switch found {
        case .array(let grants)? where !grants.isEmpty && grants.allSatisfy({ $0.members != nil }):
            return .array(grants)
        case let grant? where grant.members != nil:
            return .array([grant])
        default:
            throw VouchError.Core(
                message: "this agent holds no job card. Give the card the owner signed for it once, as "
                    + "parentCredential, or run it under: vouch job")
        }
    }

    /// `chain` (a JSON list, root first) with `grant` added at its end, as the
    /// core's grant chain rule makes it: JSON text of the list.
    static func chained(_ chain: Json, _ grant: String) throws -> String {
        let answer = try JsonReader.read(
            grantChainRules(
                requestJson: Json.object([
                    Json.Member("fn", .string("grantChain")), Json.Member("parent", chain),
                    Json.Member("grant", try JsonReader.read(grant)),
                ]).text))
        if let error = answer["error"]?.string { throw VouchError.Core(message: error) }
        guard let whole = answer["ok"], case .array = whole else { throw VouchError.Core(message: "the chain was not made") }
        return whole.text
    }

    // Sign `what` (the core's S) with this identity alone: never under a
    // grant, not even the one VOUCH_GRANT names. A replica grant is made so.
    func signAlone(_ what: [String: Any], postQuantum: Bool) throws -> String {
        if let refusal = refusal { throw refusal }
        var sign = what
        sign["defaultValidSeconds"] = defaultExpirySeconds
        if let backend = backend {
            if postQuantum {
                throw VouchError.Core(message: "the key of \(did) is held elsewhere, so this identity signs with "
                    + "the Ed25519 key alone: a post-quantum proof set needs every key in this process. "
                    + "Set postQuantum: false in the options")
            }
            let prepared = try prepare(sign)
            guard let body = prepared["prepared"],
                  let input = (prepared["signingInput"] as? String).flatMap({ Data(base64Encoded: $0) })
            else { throw VouchError.Core(message: "the core gave nothing to sign") }
            let signature: Data
            do {
                signature = try backend(input)
            } catch {
                throw VouchError.Core(message: "the signing backend did not sign")
            }
            let attached = try AgentIdentity.rules([
                "fn": "attach", "prepared": body, "publicKey": publicKey.base64EncodedString(),
                "signature": signature.base64EncodedString(),
            ])
            guard let made = attached["credential"] else {
                throw VouchError.Core(message: "the signing backend did not sign")
            }
            return try AgentIdentity.jsonValue(made)
        }
        let answer = try signedByCore(sign, postQuantum: postQuantum)
        guard let made = answer["credential"] else { throw VouchError.Core(message: "nothing was signed") }
        return try AgentIdentity.jsonValue(made)
    }

    // Sign `intent` as a root grant: with this identity's key alone, never under
    // a grant, not even the one VOUCH_GRANT names. A job card is made so.
    func signRoot(intent: Json, now: String, validFrom: String, validSeconds: Json) throws -> String {
        if let refusal = refusal { throw refusal }
        var request = [
            Json.Member("issuer", .string(did)), Json.Member("intent", intent), Json.Member("now", .string(now)),
            Json.Member("validFrom", .string(validFrom)), Json.Member("validSeconds", validSeconds),
        ]
        guard let backend = backend else {
            request.append(Json.Member("ed25519Seed", .string(seed.base64EncodedString())))
            // Two proofs exactly when the card names the key. Only the ML-DSA key
            // is given, so the proofs are Ed25519 then ML-DSA-44.
            if intent["policy"]?["job"]?["mldsaPublicKey"] != nil, let own = ownMldsa() {
                request.append(Json.Member("postQuantum", .bool(true)))
                request.append(Json.Member("mldsaSecretKey", .string(own.secret)))
                request.append(Json.Member("mldsaPublicKey", .string(own.publicKey)))
            }
            return try VouchCore.issueCredential(requestJson: Json.object(request).text)
        }
        request.append(Json.Member("prepare", .bool(true)))
        let prepared = try JsonReader.read(try VouchCore.issueCredential(requestJson: Json.object(request).text))
        guard let unsigned = prepared["credential"], let proof = prepared["proof"],
            let input = prepared["signingInput"]?.string.flatMap({ Data(base64Encoded: $0) })
        else { throw VouchError.Core(message: "the core gave nothing to sign") }
        let signature: Data
        do {
            signature = try backend(input)
        } catch {
            throw VouchError.Core(message: "the signing backend did not sign")
        }
        let attached = try JsonReader.read(
            try identityRules(
                requestJson: Json.object([
                    Json.Member("fn", .string("attach")),
                    Json.Member("prepared", .object([Json.Member("credential", unsigned), Json.Member("proof", proof)])),
                    Json.Member("publicKey", .string(publicKey.base64EncodedString())),
                    Json.Member("signature", .string(signature.base64EncodedString())),
                ]).text))
        if let refused = attached["refusal"]?.string { throw VouchError.Core(message: refused) }
        guard let credential = attached["credential"], credential.members != nil else {
            throw VouchError.Core(message: "the signing backend did not sign")
        }
        return credential.text
    }

    /// Call `tool` on a guarded MCP server: sign exactly what the server
    /// publishes for it, then send it. `arguments` is a JSON object. Returns the
    /// result of tools/call; a refusal by the server comes back the same way.
    /// A call that is not sent throws ``CallNotSent``. The call carries the
    /// Ed25519 proof and the post-quantum proof, under a job card too, as
    /// `signCall` signs it, for a lead and a helper alike. A grant given comes first,
    /// then the one this identity holds, then the one VOUCH_GRANT names.
    public func call(_ session: McpSession, _ tool: String, arguments: String = "{}",
                     target: String? = nil, parentCredential: String? = nil) throws -> String {
        try callOnSession(session, tool, arguments: arguments, target: target, parentCredential: parentCredential,
                          postQuantum: nil)
    }

    /// ``call(_:_:arguments:target:parentCredential:)``, with `postQuantum:
    /// false` to sign with the Ed25519 key alone, as an identity with no ML-DSA
    /// key, or one whose key is held elsewhere, must. True signs with both,
    /// under a job card too.
    public func call(_ session: McpSession, _ tool: String, arguments: String = "{}",
                     target: String? = nil, parentCredential: String? = nil,
                     postQuantum: Bool) throws -> String {
        try callOnSession(session, tool, arguments: arguments, target: target, parentCredential: parentCredential,
                          postQuantum: postQuantum)
    }

    /// Verify with whom you trust named: a chain of grants must start at
    /// ``AgentVerifyOptions/trustedRoot``. One use, as ``verify(_:)`` is.
    public func verify(_ credentialJson: String, options: AgentVerifyOptions) throws -> VerifyOutcome {
        if let refusal = refusal { throw refusal }
        state.lock.lock()
        let pinned = state.trusted
        let pinnedMldsa = state.trustedMldsa
        let trustRefusal = state.refusal
        state.lock.unlock()
        if let trustRefusal = trustRefusal { throw trustRefusal }
        do {
            return try judge(credentialJson, options, pinned, pinnedMldsa)
        } catch VouchError.Core(let message) {
            return .refused(message)
        } catch {
            return .refused()
        }
    }

    private func judge(
        _ credentialJson: String, _ options: AgentVerifyOptions, _ pinned: [String: Data],
        _ pinnedMldsa: [String: (key: Data, multikey: String)]
    ) throws -> VerifyOutcome {
        var trusted: [String: Any] = [:]
        for (issuerDid, key) in pinned where issuerDid != did {
            var entry = ["ed25519": key.base64EncodedString()]
            if let ml = pinnedMldsa[issuerDid] { entry["mldsa"] = ml.key.base64EncodedString() }
            trusted[issuerDid] = entry
        }
        // The core takes this identity's own DID in `own` only, so an ML-DSA
        // key pinned for it goes there, when it holds none of its own.
        var own = publicKeys()
        if own["mldsaPublicKey"] == nil, let ml = pinnedMldsa[did] {
            own["mldsaPublicKey"] = ml.key.base64EncodedString()
        }
        var request: [String: Any] = [
            "fn": "verifyStep", "credential": credentialJson, "now": AgentIdentity.iso(Date()), "own": own,
            "trusted": trusted, "checkStatus": true, "requirePostQuantum": options.requirePostQuantum,
            "can": ["documents", "statusLists"],
        ]
        if !options.trustedRoot.isEmpty { request["trustedRoot"] = options.trustedRoot }
        if !options.requireSuites.isEmpty { request["requireSuites"] = options.requireSuites }
        if let resource = options.expectedResource { request["expectedResource"] = resource }
        var answers: [String: [String: Any]] = ["documents": [:], "statusLists": [:]]
        for _ in 0..<32 {
            request["answers"] = answers
            let reply = try AgentIdentity.rules(request)
            switch reply["next"] as? String {
            case "done":
                return AgentIdentity.outcome(reply["outcome"])
            case "mark":
                guard let replay = reply["replay"] as? [String: Any],
                      let key = replay["key"] as? String,
                      let until = (replay["expiresAt"] as? NSNumber)?.doubleValue
                else { return .refused() }
                state.lock.lock()
                let now = state.markClock()
                let first = until >= now && state.seen.remember(key, expires: until, now: now)
                state.lock.unlock()
                if until < now { return .refused() }
                return AgentIdentity.outcome(reply[first ? "ifFirst" : "ifUsed"])
            case "fetch":
                guard let wanted = reply["fetch"] as? [String: [String]] else { return .refused() }
                for (kind, names) in wanted {
                    let given = kind == "documents" ? options.documents
                        : kind == "statusLists" ? options.statusLists : [:]
                    var found = answers[kind] ?? [:]
                    for name in names { found[name] = given[name] ?? NSNull() }
                    answers[kind] = found
                }
            default:
                return .refused()
            }
        }
        return .refused()
    }

    private static func outcome(_ value: Any?) -> VerifyOutcome {
        let outcome = value as? [String: Any]
        if let number = outcome?["valid"] as? NSNumber, number.boolValue { return .good }
        return .refused(outcome?["reason"] as? String ?? "the credential did not verify")
    }

    /// Check a credential's shape and dates WITHOUT checking any signature. It
    /// never says who made the credential: anyone can write one that passes. Use
    /// it to reject junk early, never to trust one.
    public static func checkStructureOnly(
        _ credentialJson: String, expectedResource: String? = nil, clockSkewSeconds: Int = 30
    ) -> VerifyOutcome {
        guard isOneJsonObject(credentialJson) else { return .refused("the credential is not a JSON object") }
        var rest: [String: Any] = ["now": iso(Date()), "clockSkewSeconds": clockSkewSeconds]
        if let resource = expectedResource { rest["expectedResource"] = resource }
        do {
            // The credential goes in as the text the caller gave.
            let request = try jsonText(rest)
            let answer = try VouchCore.checkStructureOnly(
                requestJson: "\(request.dropLast()),\"credential\":\(credentialJson)}")
            guard let object = try JSONSerialization.jsonObject(with: Data(answer.utf8)) as? [String: Any],
                  let problem = object["problem"]
            else { return .refused("the credential is malformed") }
            if let said = problem as? String { return .refused(said) }
            return .good
        } catch {
            return .refused("the credential is malformed")
        }
    }
}

/// An agent signs the records a limit makes.
extension AgentIdentity: RecordSigner {
    /// The identity's ML-DSA key pair, base64, when it holds one here. Inside
    /// the module only, as the seed is.
    var mldsaKeys: (secret: String, publicKey: String)? {
        guard let secret = extra["mldsaSecretKey"] as? String, let publicKey = extra["mldsaPublicKey"] as? String
        else { return nil }
        return (secret, publicKey)
    }
}

/// What ``AgentIdentity/sign(action:target:resource:options:)`` can also say.
public struct SignOptions {
    /// What the action spends. Needed under a grant that caps spending.
    public var amount: Double?
    /// How long the credential lasts, in place of the identity's own default.
    public var validSeconds: Int64?
    /// This agent's own score, from 0 to 100.
    public var reputationScore: Int?
    /// The grant or grant chain you sign under, as JSON. Left out, it is the
    /// chain this identity was made with (``AgentIdentity/helper(_:options:)`` or a
    /// replica), else the one VOUCH_GRANT names, if any.
    public var parentCredential: String?
    /// A proof for each post-quantum key the identity holds, next to the
    /// Ed25519 proof. True when left out. False signs with the Ed25519 key
    /// alone. It never makes a key up.
    public var postQuantum: Bool

    public init(
        amount: Double? = nil, validSeconds: Int64? = nil, reputationScore: Int? = nil,
        parentCredential: String? = nil, postQuantum: Bool = true
    ) {
        self.amount = amount
        self.validSeconds = validSeconds
        self.reputationScore = reputationScore
        self.parentCredential = parentCredential
        self.postQuantum = postQuantum
    }
}

/// What ``AgentIdentity/signAgentCard(_:options:)`` can also say.
public struct AgentCardOptions {
    /// The grant, or the grant chain, to sign under, as JSON. Left out, the
    /// card is signed under none: the one VOUCH_GRANT names is for calls.
    public var parentCredential: String?
    /// How long the credential lasts. Left out, 30 days for a card that lists
    /// the extension (the most a guard takes by default), and the identity's own default
    /// for any other card.
    public var validSeconds: Int64?
    /// Sign the card with the post-quantum keys too. True when left out.
    /// False signs with the Ed25519 key alone.
    public var postQuantum: Bool

    public init(parentCredential: String? = nil, validSeconds: Int64? = nil, postQuantum: Bool = true) {
        self.parentCredential = parentCredential
        self.validSeconds = validSeconds
        self.postQuantum = postQuantum
    }
}

/// What ``AgentIdentity/delegate(to:action:target:resource:options:)`` can also say.
public struct DelegateOptions {
    /// The most one action under the grant may spend.
    public var maxSpend: Double?
    public var validSeconds: Int64?
    public var reputationScore: Int?
    /// The grant you hold, to pass on part of it. Left out, it is the chain
    /// this identity was made with, else the one VOUCH_GRANT names, if any.
    public var parentCredential: String?
    /// Sign the grant with the post-quantum keys too. True when left out.
    /// False signs with the Ed25519 key alone.
    public var postQuantum: Bool

    public init(
        maxSpend: Double? = nil, validSeconds: Int64? = nil, reputationScore: Int? = nil,
        parentCredential: String? = nil, postQuantum: Bool = true
    ) {
        self.maxSpend = maxSpend
        self.validSeconds = validSeconds
        self.reputationScore = reputationScore
        self.parentCredential = parentCredential
        self.postQuantum = postQuantum
    }
}

/// How ``AgentIdentity/verify(_:options:)`` judges a credential.
public struct AgentVerifyOptions {
    /// The DIDs that may start a chain of grants. Empty: this identity and the
    /// issuers it trusts.
    public var trustedRoot: [String]
    /// Refuse a credential with no post-quantum proof. True when left out.
    /// False accepts the Ed25519 proof alone while no ML-DSA key is known for
    /// the issuer; a known key always needs its proof.
    public var requirePostQuantum: Bool
    public var requireSuites: [String]
    public var expectedResource: String?
    /// DID documents you fetched: DID to JSON text. Nothing is fetched for you.
    public var documents: [String: String]
    /// Status lists you fetched: URL to JSON text. A list not given counts as a
    /// failed fetch.
    public var statusLists: [String: String]

    public init(
        trustedRoot: [String] = [], requirePostQuantum: Bool = true, requireSuites: [String] = [],
        expectedResource: String? = nil, documents: [String: String] = [:], statusLists: [String: String] = [:]
    ) {
        self.trustedRoot = trustedRoot
        self.requirePostQuantum = requirePostQuantum
        self.requireSuites = requireSuites
        self.expectedResource = expectedResource
        self.documents = documents
        self.statusLists = statusLists
    }
}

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
                throw AgentIdentityError.invalidIntent(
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
            throw AgentIdentityError.invalidIntent("could not encode credential JSON")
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
public enum AgentIdentityError: Error {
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

/// The verifier state a ``AgentIdentity`` keeps: trusted issuers and accepted
/// credentials (replay key to keep-until, epoch seconds).
/// The grant chain a ``AgentIdentity`` works under, shared by copies of it.
final class HeldChain {
    private let lock = NSLock()
    private var text: String?

    func get() -> String? {
        lock.lock()
        defer { lock.unlock() }
        return text
    }

    func set(_ value: String?) {
        lock.lock()
        defer { lock.unlock() }
        text = value
    }

    /// Keep `value` when nothing is held yet. A chain already held is kept.
    func keepFirst(_ value: String) {
        lock.lock()
        defer { lock.unlock() }
        if text == nil { text = value }
    }
}

final class VerifierState {
    let lock = NSLock()
    var trusted: [String: Data] = [:]
    // The ML-DSA keys pinned with trust: DID to the key and its Multikey.
    var trustedMldsa: [String: (key: Data, multikey: String)] = [:]
    // Set when trust was given a DID or a key it cannot take.
    var refusal: VouchError?
    var seen = ReplayMemory()
    // The clock the replay mark reads, in seconds since the epoch. Tests set
    // another one.
    var markClock: () -> Double = { Date().timeIntervalSince1970 }
}

/// The short-lived credentials a ``AgentIdentity`` has accepted (replay key to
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
