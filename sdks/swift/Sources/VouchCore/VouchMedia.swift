import Foundation

// Media, transport and signed tools.
//
// Your program opens files and decodes pictures and sound, and connects to the
// network. The core signs and checks the bytes it is given, and never decodes a
// codec. Every function takes the request's members, with the same names in
// every Vouch Protocol SDK, and gives back the core's answer. "now" is the
// current time unless you give it.

/// A rule's request members, or its answer, as a JSON object.
public typealias Members = [String: Any]

enum VouchRules {
    /// The request for one rule: your members, the rule's name, "now" when the
    /// rule reads the time, and each default you did not give.
    static func request(_ fn: String, _ members: Members, needsNow: Bool, defaults: Members = [:]) -> Members {
        var request = members.merging(defaults) { given, _ in given }
        request["fn"] = fn
        if needsNow && request["now"] == nil {
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions = [.withInternetDateTime]
            request["now"] = formatter.string(from: Date())
        }
        return request
    }

    static func text(_ request: Members) throws -> String {
        guard JSONSerialization.isValidJSONObject(request) else {
            throw VouchError.Core(message: "the members are not JSON values")
        }
        return String(decoding: try JSONSerialization.data(withJSONObject: request), as: UTF8.self)
    }

    static func read(_ answer: String) throws -> Members {
        guard let object = try JSONSerialization.jsonObject(with: Data(answer.utf8)) as? Members else {
            throw VouchError.Core(message: "the core's answer is not a JSON object")
        }
        return object
    }

    static func media(_ request: Members) throws -> Members { try read(mediaRules(requestJson: text(request))) }
    static func transport(_ request: Members) throws -> Members { try read(transportRules(requestJson: text(request))) }
    static func tool(_ request: Members) throws -> Members { try read(toolRules(requestJson: text(request))) }

    static func bytes(_ request: Members, _ data: Data) throws -> (Members, Data?) {
        let answer = try mediaBytes(requestJson: text(request), data: data)
        return (try read(answer.json), answer.data)
    }
}

/// Signed media, covenants, and who made what.
public enum VouchMedia {
    /// What only your program can do while a record is checked. With neither, a
    /// did:key signer of a format 3.2 record is checked offline.
    public struct MediaHost {
        /// The pixel digest of an older record (format 3 or 2), or nil.
        public var pixelDigest: ((Int) -> String?)?
        /// The DID document of a did:web signer as JSON text, or nil.
        public var fetchDocument: ((String) -> String?)?

        public init(pixelDigest: ((Int) -> String?)? = nil, fetchDocument: ((String) -> String?)? = nil) {
            self.pixelDigest = pixelDigest
            self.fetchDocument = fetchDocument
        }
    }

    private static func run(_ fn: String, _ members: Members, _ needsNow: Bool) throws -> Members {
        try VouchRules.media(VouchRules.request(fn, members, needsNow: needsNow))
    }

    /// The SHA-256 digest of a file's bytes, as a record holds it.
    public static func computeFileDigest(_ data: Data) throws -> String {
        guard let digest = try VouchRules.bytes(["fn": "fileDigest"], data).0["digest"] as? String else {
            throw VouchError.Core(message: "the core gave no digest")
        }
        return digest
    }

    /// Sign a file and get the record that goes beside it. `members` takes
    /// "did", "displayName" and, as you like, "email", "claim", "exif",
    /// "parent", "credentialType" and "credentials". The record carries two
    /// signatures: give the ML-DSA key as "mldsaSecretKey" and "mldsaPublicKey"
    /// (standard base64), or "postQuantum": false for the Ed25519 key alone.
    public static func signImageNative(_ data: Data, seed: Data, members: Members) throws -> Members {
        var all = members
        all["seedB64"] = seed.base64EncodedString()
        all["fileDigest"] = try computeFileDigest(data)
        return try run("recordSign", all, true)
    }

    /// Check the record that goes beside `data`. `members` takes "publicKey" to
    /// pin the signer's key, "mldsaPublicKey" (a "u" Multikey) for the second
    /// signature, "requirePostQuantum" false to read a record of 5.0.0, and
    /// "minVersion". The answer has "valid", "reason",
    /// "did", "claimed", "keySource" and "warning".
    public static func verifyImageNative(
        _ data: Data, record: String, members: Members = [:], host: MediaHost = MediaHost()
    ) throws -> Members {
        var request = VouchRules.request("recordStep", members, needsNow: true)
        request["record"] = record
        request["canFetch"] = host.fetchDocument != nil
        var digests = Members()
        var documents = Members()
        for _ in 0..<16 {
            request["answers"] = ["digests": digests, "documents": documents]
            let answer = try VouchRules.media(request)
            guard answer["next"] as? String == "need" else { return answer }
            if let version = answer["digest"] as? Int {
                let digest = version == 4 ? try computeFileDigest(data) : host.pixelDigest?(version)
                digests[String(version)] = digest.map { $0 as Any } ?? NSNull()
            }
            for did in answer["documents"] as? [String] ?? [] {
                documents[did] = host.fetchDocument?(did).map { $0 as Any } ?? NSNull()
            }
        }
        throw VouchError.Core(message: "the check did not finish")
    }

    public static func finishImageNative(_ m: Members) throws -> Members { try run("recordFinish", m, false) }
    public static func verifyMediaChain(_ m: Members) throws -> Members { try run("chain", m, false) }
    public static func suggestClaim(_ m: Members) throws -> Members { try run("suggestClaim", m, true) }
    public static func generateVerifyShortlink(_ m: Members) throws -> Members { try run("badge", m, false) }
    public static func signInferenceProvenance(_ m: Members) throws -> Members { try run("provenanceSign", m, true) }
    public static func verifyInferenceProvenance(_ m: Members) throws -> Members { try run("provenanceVerify", m, false) }
    public static func checkReplay(_ m: Members) throws -> Members { try run("replayCheck", m, false) }
    public static func outputDigest(_ m: Members) throws -> Members { try run("outputDigest", m, false) }
    public static func contextRoot(_ m: Members) throws -> Members { try run("contextRoot", m, false) }
    public static func observeAttribution(_ m: Members) throws -> Members { try run("attributionObserve", m, true) }
    public static func recordAttributionEdit(_ m: Members) throws -> Members { try run("attributionRecord", m, true) }
    public static func finalizeAttribution(_ m: Members) throws -> Members { try run("attributionFinalize", m, true) }
    public static func verifyAttributionManifest(_ m: Members) throws -> Members { try run("attributionVerify", m, false) }
    public static func blameAttribution(_ m: Members) throws -> Members { try run("attributionBlame", m, false) }
    public static func covenant(_ m: Members) throws -> Members { try run("covenant", m, false) }
    public static func checkCovenantCompliance(_ m: Members) throws -> Members { try run("covenantCheck", m, true) }
    /// What an identity signs for one file and its C2PA manifest. Its
    /// credential carries both proofs by default: give "seedB64" with the
    /// identity's ML-DSA key as "mldsaSecretKey" and "mldsaPublicKey"
    /// (standard base64). "postQuantum": false signs with the Ed25519 key
    /// alone. A key held elsewhere ("publicKeyB64") signs the Ed25519 proof
    /// alone, so it needs "postQuantum": false.
    public static func bindMediaIdentity(_ m: Members) throws -> Members { try run("identityBind", m, true) }

    /// The same for an identity you hold: its DID and keys go in for you. Both
    /// proofs by default; `postQuantum: false` signs with the Ed25519 key
    /// alone, as an identity whose key is held elsewhere must. That identity's
    /// key signs where it is held.
    public static func bindMediaIdentity(_ identity: AgentIdentity, _ m: Members, postQuantum: Bool = true) throws
        -> Members
    {
        var request = m
        request["did"] = identity.did
        request["postQuantum"] = postQuantum
        if request["now"] == nil {
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions = [.withInternetDateTime]
            request["now"] = formatter.string(from: Date())
        }
        if identity.heldElsewhere {
            request["publicKeyB64"] = identity.publicKey.base64EncodedString()
            let prepared = try bindMediaIdentity(request)
            guard let input = (prepared["signingInput"] as? String).flatMap({ Data(base64Encoded: $0) }) else {
                throw VouchError.Core(message: "the core gave nothing to sign")
            }
            request["issuedAt"] = prepared["issuedAt"]
            request["unsigned"] = prepared["unsigned"]
            request["signatureB64"] = try identity.signElsewhere(input).base64EncodedString()
            return try bindMediaIdentity(request)
        }
        request["seedB64"] = try identity.seedData.base64EncodedString()
        if postQuantum, let secret = identity.mldsaSecretKeyB64, let key = identity.mldsaPublicKey {
            request["mldsaSecretKey"] = secret
            request["mldsaPublicKey"] = key.base64EncodedString()
        }
        return try bindMediaIdentity(request)
    }
    public static func mediaManifest(_ m: Members) throws -> Members { try run("manifest", m, true) }
    public static func checkSignedMedia(_ m: Members) throws -> Members { try run("selfCheck", m, false) }
    /// One step of the check of a file's C2PA manifest. The identity needs its
    /// ML-DSA proof by default: pin each identity's ML-DSA key as "mldsaKeys"
    /// {DID: "u..." Multikey}. "requirePostQuantum": false accepts the Ed25519
    /// proof alone from an identity whose ML-DSA key is not pinned.
    public static func c2paStep(_ m: Members) throws -> Members { try run("c2paStep", m, true) }

    /// The C2PA store in the bytes of a PNG, JPEG, WAV or WebP file.
    public static func manifestStore(_ data: Data, mime: String) throws -> Members {
        try VouchRules.bytes(["fn": "manifestStore", "mime": mime], data).0
    }

    /// Put a mark people do not hear into 16-bit mono sound ("sampleRate",
    /// "did"). The answer comes with the marked sound.
    public static func embedWatermark(_ sound: Data, members: Members) throws -> (answer: Members, sound: Data) {
        let request = VouchRules.request("watermarkEmbed", members, needsNow: true)
        let (answer, marked) = try VouchRules.bytes(request, sound)
        guard let marked else { throw VouchError.Core(message: "the core gave no sound") }
        return (answer, marked)
    }

    /// Whether a sound holds a mark ("sampleRate"). A mark never names a signer.
    public static func detectWatermark(_ sound: Data, members: Members) throws -> Members {
        try VouchRules.bytes(VouchRules.request("watermarkDetect", members, needsNow: false), sound).0
    }
}

/// A failure of a transport. Any other error from it is noted and the next
/// transport is tried.
public enum TransportError: Error, Equatable {
    /// This transport cannot reach the peer: try the next one.
    case unavailable(String)
    /// The envelope no longer matches its seal: stop, send nothing.
    case payloadIntegrity(String)
    case failed(String)

    public var message: String {
        switch self {
        case .unavailable(let why), .payloadIntegrity(let why), .failed(let why): return why
        }
    }
}

/// One way to reach a peer. It is addressed by DID, never by place, and must
/// not change the wire text it is given.
public protocol Transport {
    /// A short lower-case name, such as `http`.
    var name: String { get }
    func canRoute(_ did: String) -> Bool
    /// Where to reach the DID, or nil to try the next transport.
    func resolve(_ did: String) throws -> String?
    func send(_ wire: String, to: String) throws -> String
}

/// What a dispatch did.
public struct DeliveryResult {
    public let transport: String
    public let locator: String
    public let envelopeId: String
    public let response: String
    /// Every transport tried, in order.
    public let attempts: [String]
}

/// Sends an envelope by the first transport that reaches the peer.
public struct TransportManager {
    private let transports: [Transport]

    public init(_ transports: [Transport]) throws {
        if transports.isEmpty {
            throw TransportError.failed("TransportManager requires at least one transport")
        }
        self.transports = transports
    }

    /// The seal is checked first: an altered envelope is never routed.
    public func dispatch(_ wire: String) throws -> DeliveryResult {
        let opened: Members
        do {
            opened = try VouchTransport.openEnvelope(wire)
        } catch TransportError.payloadIntegrity {
            throw TransportError.payloadIntegrity("envelope cargo no longer matches the digest it was sealed with")
        }
        let did = opened["to"] as? String ?? ""
        var attempts: [String] = []
        var last: String?
        for transport in transports where transport.canRoute(did) {
            attempts.append(transport.name)
            do {
                guard let to = try transport.resolve(did) else { continue }
                let reply = try transport.send(wire, to: to)
                return DeliveryResult(
                    transport: transport.name, locator: to,
                    envelopeId: opened["envelopeId"] as? String ?? "", response: reply, attempts: attempts)
            } catch let error as TransportError {
                if case .payloadIntegrity = error { throw error }
                last = error.message
            } catch {
                last = "\(transport.name): \(error)"
            }
        }
        let tried = attempts.isEmpty ? "none" : attempts.joined(separator: ", ")
        throw TransportError.failed(
            "no transport could deliver to \(did) (tried: \(tried))" + (last.map { ": \($0)" } ?? ""))
    }
}

/// Sealed envelopes and signed routes. Nothing here connects to anything.
public enum VouchTransport {
    private static func run(_ fn: String, _ members: Members, _ needsNow: Bool, _ defaults: Members = [:]) throws -> Members {
        try VouchRules.transport(VouchRules.request(fn, members, needsNow: needsNow, defaults: defaults))
    }

    /// Seal a credential ("from", "to", "payload" as JSON text, and as you like
    /// "attestations" and "provenance"). The answer has the "wire" text to send.
    public static func buildEnvelope(_ m: Members) throws -> Members { try run("envelopeSeal", m, true) }

    /// Read an envelope's wire text and check its seal.
    public static func openEnvelope(_ wire: String) throws -> Members {
        let answer = try run("envelopeOpen", ["wire": wire], false)
        if let reason = answer["refused"] as? String {
            if answer["altered"] as? Bool == true { throw TransportError.payloadIntegrity(reason) }
            throw TransportError.failed(reason)
        }
        return answer
    }

    public static func buildRouteRecord(_ m: Members) throws -> Members { try run("routeBuild", m, true, ["lastSeq": 0]) }
    public static func finishRouteRecord(_ m: Members) throws -> Members { try run("routeFinish", m, true) }
    public static func verifyRouteRecord(_ m: Members) throws -> Members { try run("routeVerify", m, true) }
    public static func acceptRouteRecord(_ m: Members) throws -> Members { try run("routeAccept", m, true, ["highestSeq": NSNull()]) }
    public static func announceRoute(_ m: Members) throws -> Members { try run("routeAnnounce", m, true, ["held": NSNull(), "floor": NSNull()]) }
    public static func routeFloor(_ m: Members) throws -> Members { try run("routeFloor", m, true) }

    private static func member(_ answer: Members, _ name: String) throws -> String {
        guard let text = answer[name] as? String else { throw VouchError.Core(message: "the core gave no \(name)") }
        return text
    }

    public static func routeFingerprint(_ did: String) throws -> String {
        try member(run("fingerprint", ["did": did], false), "fingerprint")
    }

    /// The udna:// address of a DID's lane.
    public static func udnaAddress(_ did: String, facet: String? = nil) throws -> String {
        var members: Members = ["did": did]
        if let facet { members["facet"] = facet }
        return try member(run("address", members, false), "address")
    }

    public static func parseUdnaAddress(_ address: String) throws -> Members { try run("address", ["address": address], false) }
    public static func inboxUrl(_ did: String) throws -> Members { try run("inbox", ["did": did], false) }
}

/// Signed tools, checks for a set of tools, and the key scan.
public enum VouchTools {
    private static func run(_ fn: String, _ members: Members, _ needsNow: Bool) throws -> Members {
        try VouchRules.tool(VouchRules.request(fn, members, needsNow: needsNow))
    }

    /// Sign a tool description with both keys: give the publisher's
    /// "mldsaSecretKey" and "mldsaPublicKey" beside its seed, or "postQuantum":
    /// false for the Ed25519 key alone.
    public static func signTool(_ m: Members) throws -> Members { try run("toolSign", m, true) }
    /// Check a signed tool. Both signatures are asked for: pin each publisher in
    /// "publishers" as {DID: {"ed25519": key, "mldsa": "u" Multikey}}.
    /// "requirePostQuantum": false reads a tool signed by 5.0.0 or older.
    public static func checkTool(_ m: Members) throws -> Members { try run("toolCheck", m, false) }

    /// Check a tool a person is approving. When allowed, keep its "digest" under its "name".
    public static func approveTool(_ m: Members) throws -> Members {
        var all = m
        all["approve"] = true
        return try run("toolCheck", all, false)
    }

    public static func toolDigest(_ m: Members) throws -> Members { try run("toolDigest", m, false) }

    /// Whether a set of tools can read private data, take in strange text and send things out
    /// ("capabilities", or a "credential": the JSON text of a credential, a grant or a grant chain).
    /// Throws when the credential cannot be read in full, or names nothing.
    public static func analyzeTrifecta(_ m: Members) throws -> Members { try run("trifecta", m, false) }

    /// Find private keys in a text. The answer never holds a letter of a key.
    public static func scanText(_ text: String) throws -> Members { try run("scanText", ["text": text], false) }
}
