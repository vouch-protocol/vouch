// Trust data: lists of cancelled credentials, narrowing checks, session
// live passes, the root of trust, did:key, multikey, protocol times and the rules
// asked alone. Every rule runs in the Rust core, so the answers are the ones
// every other Vouch Protocol SDK gives.

import Foundation

/// A key or a trust credential was refused.
public struct TrustError: Error, LocalizedError, CustomStringConvertible {
    public let message: String
    public var description: String { message }
    public var errorDescription: String? { message }
}

/// A protocol time, a clock or a clock skew is not acceptable.
public struct ProtocolTimeError: Error, LocalizedError, CustomStringConvertible {
    public let message: String
    public var description: String { message }
    public var errorDescription: String? { message }
}

/// A status list operation was refused.
public struct StatusListError: Error, LocalizedError, CustomStringConvertible {
    public let message: String
    public var description: String { message }
    public var errorDescription: String? { message }
}

/// A live pass or a threshold is not usable.
public struct TrustEntropyError: Error, LocalizedError, CustomStringConvertible {
    public let message: String
    public var description: String { message }
    public var errorDescription: String? { message }
}

private func coreMessage(_ error: Error) -> String {
    if case VouchError.Core(let message) = error { return message }
    return String(describing: error)
}

private extension Json {
    var bool: Bool? {
        if case .bool(let yes) = self { return yes }
        return nil
    }

    /// A whole number, as it was written.
    var whole: Int64? {
        if case .number(let digits) = self { return Int64(digits) }
        return nil
    }

    var double: Double? {
        if case .number(let digits) = self { return Double(digits) }
        return nil
    }

    var written: String { isNull ? "null" : text }
}

private func object(_ pairs: [(String, Json)]) -> Json {
    .object(pairs.map { Json.Member($0.0, $0.1) })
}

private func texts(_ values: [String]) -> Json { .array(values.map(Json.string)) }

/// Ask one rule of the core and read its answer.
private func askCore(_ rule: (String) throws -> String, _ request: Json) throws -> Json {
    try JsonReader.read(rule(request.text))
}

/// One JSON value read strictly (no name twice), or nil when it is not.
private func readValue(_ text: String) -> Json? {
    try? JsonReader.read(text)
}

/// A protocol time to the microsecond.
private func micros(_ date: Date) -> String {
    let at = date.timeIntervalSince1970
    let seconds = at.rounded(.down)
    let rest = min(999_999, Int((at - seconds) * 1_000_000))
    let whole = AgentIdentity.iso(Date(timeIntervalSince1970: seconds)).dropLast()
    return "\(whole).\(String(String(1_000_000 + rest).dropFirst()))Z"
}

// MARK: - Protocol times

/// An instant: whole seconds since 1970 (rounded down) and the nanoseconds past
/// that second.
public struct ProtocolInstant: Equatable, Sendable {
    public let epochSeconds: Int64
    public let nanos: Int
    public var date: Date {
        Date(timeIntervalSince1970: Double(epochSeconds) + Double(nanos) / 1_000_000_000)
    }
}

/// Read and write times the one way every language does.
public enum ProtocolTime {
    private static func rule(_ request: Json) throws -> Json {
        do {
            return try askCore({ try VouchCore.timeRules(requestJson: $0) }, request)
        } catch {
            throw ProtocolTimeError(message: coreMessage(error))
        }
    }

    /// Read "YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)" at full precision.
    public static func parseProtocolTime(_ value: String) throws -> ProtocolInstant {
        let answer = try rule(object([("op", .string("parse")), ("value", .string(value))]))
        guard let seconds = answer["epochSeconds"]?.whole, let nanos = answer["nanos"]?.whole else {
            throw ProtocolTimeError(message: "not a protocol time")
        }
        return ProtocolInstant(epochSeconds: seconds, nanos: Int(nanos))
    }

    public static func isProtocolTime(_ value: String) -> Bool {
        (try? parseProtocolTime(value)) != nil
    }

    /// The clock skew when it is allowed: 0 to 120 whole seconds.
    @discardableResult
    public static func checkClockSkew(_ seconds: Int64) throws -> Int64 {
        guard (0...120).contains(seconds) else {
            throw ProtocolTimeError(message: "clock skew must be between 0 and 120 seconds")
        }
        return seconds
    }

    /// "ok", "not_yet_valid", "expired" or "inverted". A nil bound is open.
    public static func windowState(
        now: String, validFrom: String?, validUntil: String?, clockSkewSeconds: Int64 = 0
    ) throws -> String {
        var pairs: [(String, Json)] = [
            ("op", .string("window")),
            ("clockSkewSeconds", .number(String(try checkClockSkew(clockSkewSeconds)))),
            ("now", .string(now)),
        ]
        if let from = validFrom { pairs.append(("validFrom", .string(from))) }
        if let until = validUntil { pairs.append(("validUntil", .string(until))) }
        return try rule(object(pairs))["state"]?.string ?? ""
    }

    /// "YYYY-MM-DDTHH:MM:SSZ", whole seconds, UTC.
    public static func formatProtocolTime(_ date: Date) -> String {
        AgentIdentity.iso(Date(timeIntervalSince1970: date.timeIntervalSince1970.rounded(.down)))
    }
}

// MARK: - Multikey and did:key

private func proofRule(_ pairs: [(String, Json)]) throws -> Json {
    do {
        return try askCore({ try VouchCore.proofRules(requestJson: $0) }, object(pairs))
    } catch {
        throw TrustError(message: coreMessage(error))
    }
}

/// A public key as one short text.
public enum Multikey {
    /// A decoded public key: "Ed25519", "ML-DSA-44" or "SLH-DSA-SHA2-128s".
    public struct Decoded: Sendable {
        public let algorithm: String
        public let publicKey: Data
    }

    private static func encode(_ algorithm: String, _ key: Data) throws -> String {
        try proofRule([
            ("op", .string("multikeyEncode")), ("algorithm", .string(algorithm)),
            ("publicKey", .string(key.base64EncodedString())),
        ])["multikey"]?.string ?? ""
    }

    public static func encodeEd25519Public(_ publicKey: Data) throws -> String {
        try encode("Ed25519", publicKey)
    }

    /// An ML-DSA public key as a Multikey. The key's length says its level:
    /// 1312 bytes is ML-DSA-44, 1952 ML-DSA-65 and 2592 ML-DSA-87.
    public static func encodeMldsaPublic(_ publicKey: Data) throws -> String {
        try encode(publicKey.count == 1952 ? "ML-DSA-65" : publicKey.count == 2592 ? "ML-DSA-87" : "ML-DSA-44", publicKey)
    }

    public static func encodeSlhdsa128Public(_ publicKey: Data) throws -> String {
        try encode("SLH-DSA-SHA2-128s", publicKey)
    }

    /// Read a public key. A private key, a wrong length or a weak Ed25519 key throws.
    public static func decode(_ multikey: String) throws -> Decoded {
        let answer = try proofRule([("op", .string("multikeyDecode")), ("multikey", .string(multikey))])
        guard let algorithm = answer["algorithm"]?.string,
            let key = answer["publicKey"]?.string.flatMap({ Data(base64Encoded: $0) })
        else { throw TrustError(message: "not a Multikey") }
        return Decoded(algorithm: algorithm, publicKey: key)
    }

    public static func algorithmOf(_ multikey: String) throws -> String {
        try decode(multikey).algorithm
    }
}

/// A did:key is the public key itself, so it needs no registry and no network.
public enum DidKey {
    public static func isDidKey(_ did: String) -> Bool { did.hasPrefix("did:key:") }

    /// The did:key of a 32-byte Ed25519 public key.
    public static func didKeyFromEd25519Public(_ publicKey: Data) throws -> String {
        guard publicKey.count == 32 else { throw TrustError(message: "Ed25519 public key must be 32 bytes") }
        let answer = try proofRule([
            ("op", .string("ed25519KeyProblem")), ("publicKey", .string(publicKey.base64EncodedString())),
        ])
        if let problem = answer["problem"]?.string { throw TrustError(message: problem) }
        return "did:key:" + (try Multikey.encodeEd25519Public(publicKey))
    }

    /// The Ed25519 public key a did:key carries.
    public static func ed25519PublicFromDidKey(_ did: String) throws -> Data {
        guard isDidKey(did) else { throw TrustError(message: "not a did:key identifier") }
        let decoded = try Multikey.decode(String(did.dropFirst("did:key:".count)))
        guard decoded.algorithm == "Ed25519" else {
            throw TrustError(message: "unsupported did:key algorithm: \(decoded.algorithm)")
        }
        return decoded.publicKey
    }
}

// MARK: - Status lists

private let statusPurposes = ["revocation", "suspension", "message"]

private func checkPurpose(_ purpose: String) throws {
    guard statusPurposes.contains(purpose) else {
        throw StatusListError(
            message: "status_purpose must be one of ('revocation', 'suspension', 'message'), got '\(purpose)'")
    }
}

private func statusRule(_ pairs: [(String, Json)]) throws -> Json {
    do {
        return try askCore({ try VouchCore.statusListRules(requestJson: $0) }, object(pairs))
    } catch {
        throw StatusListError(message: coreMessage(error))
    }
}

/// A list of bits, one per credential. A set bit means revoked, suspended or
/// message-bit-on. Bit i is the most significant bit first in byte i / 8.
public final class StatusList {
    public static let defaultLength = 131_072

    public let statusListId: String
    public let statusPurpose: String
    private var bits: [UInt8]
    private var next: Int64 = 0

    public init(_ statusListId: String, statusPurpose: String = "revocation", length: Int = StatusList.defaultLength)
        throws
    {
        try checkPurpose(statusPurpose)
        guard length >= StatusList.defaultLength else {
            throw StatusListError(
                message: "bitstring length must be at least 131072 per BitstringStatusList §4.2, got \(length)")
        }
        guard length % 8 == 0 else {
            throw StatusListError(message: "bitstring length must be a multiple of 8, got \(length)")
        }
        guard !statusListId.isEmpty else { throw StatusListError(message: "status_list_id is required") }
        self.statusListId = statusListId
        self.statusPurpose = statusPurpose
        self.bits = [UInt8](repeating: 0, count: length / 8)
    }

    public var length: Int64 { Int64(bits.count) * 8 }

    /// Read a list from its encodedList. Verify the list credential's proof first.
    public static func decode(_ encoded: String, statusListId: String, statusPurpose: String = "revocation")
        throws -> StatusList
    {
        let list = try StatusList(statusListId, statusPurpose: statusPurpose)
        guard !encoded.isEmpty else { throw StatusListError(message: "encodedList must be a non-empty string") }
        let answer = try statusRule([("op", .string("decode")), ("encodedList", .string(encoded))])
        guard let data = answer["bits"]?.string.flatMap({ Data(base64Encoded: $0) }) else {
            throw StatusListError(message: "encodedList did not decode")
        }
        list.bits = [UInt8](data)
        return list
    }

    public func allocateIndex() throws -> Int64 {
        guard next < length else {
            throw StatusListError(message: "status list exhausted: all \(length) indices allocated")
        }
        next += 1
        return next - 1
    }

    private func checkIndex(_ index: Int64) throws -> Int {
        guard index >= 0, index < length else {
            throw StatusListError(message: "index \(index) out of range [0, \(length))")
        }
        return Int(index)
    }

    public func setStatus(_ index: Int64, _ value: Bool = true) throws {
        let i = try checkIndex(index)
        let bit = UInt8(1) << (7 - i % 8)
        if value { bits[i / 8] |= bit } else { bits[i / 8] &= ~bit }
    }

    public func getStatus(_ index: Int64) throws -> Bool {
        let i = try checkIndex(index)
        return bits[i / 8] & (UInt8(1) << (7 - i % 8)) != 0
    }

    public func revoke(_ index: Int64) throws { try setStatus(index, true) }

    public func reinstate(_ index: Int64) throws { try setStatus(index, false) }

    public func isSet(_ index: Int64) throws -> Bool { try getStatus(index) }

    /// The encodedList text, the same in every language.
    public func encode() throws -> String {
        try statusRule([("op", .string("encode")), ("bits", .string(Data(bits).base64EncodedString()))])[
            "encodedList"]?.string ?? ""
    }

    /// Everything needed to build this list again (JSON), the next index included.
    public func toStateDict() throws -> String {
        object([
            ("version", .number("1")), ("status_list_id", .string(statusListId)),
            ("status_purpose", .string(statusPurpose)), ("length", .number(String(length))),
            ("next_index", .number(String(next))), ("encoded_list", .string(try encode())),
        ]).text
    }

    /// A list from ``toStateDict()``.
    public static func fromStateDict(_ stateJson: String) throws -> StatusList {
        guard let state = readValue(stateJson), state.members != nil else {
            throw StatusListError(message: "state must be a dict")
        }
        let missing = ["status_list_id", "status_purpose", "length", "next_index", "encoded_list"]
            .filter { state[$0] == nil }.map { "'\($0)'" }
        guard missing.isEmpty else {
            throw StatusListError(message: "state dict missing required keys: [\(missing.joined(separator: ", "))]")
        }
        let list = try decode(
            state["encoded_list"]?.string ?? "", statusListId: state["status_list_id"]?.string ?? "",
            statusPurpose: state["status_purpose"]?.string ?? "")
        let declared = state["length"] ?? .null
        guard declared.whole == list.length else {
            throw StatusListError(
                message: "length mismatch: state declares \(declared.written), decoded bitstring has \(list.length)")
        }
        guard let n = state["next_index"]?.whole else { throw StatusListError(message: "next_index must be an integer") }
        guard n >= 0, n <= list.length else {
            throw StatusListError(message: "next_index \(n) out of range [0, \(list.length)]")
        }
        list.next = n
        return list
    }
}

/// The unsigned BitstringStatusListCredential (JSON) for `list`, to be signed
/// with a Data Integrity proof. A nil `validFrom` is now.
public func buildStatusListCredential(
    issuerDid: String, statusList: StatusList, validSeconds: Int64 = 30 * 24 * 60 * 60, validFrom: Date? = nil,
    credentialId: String? = nil
) throws -> String {
    guard validSeconds > 0 else {
        throw StatusListError(message: "valid_seconds must be a whole number of seconds greater than zero")
    }
    let from = validFrom ?? Date()
    guard Double(validSeconds) <= 253_402_300_799 - from.timeIntervalSince1970 else {
        throw StatusListError(message: "date value out of range")
    }
    let id = credentialId.flatMap { $0.isEmpty ? nil : $0 } ?? statusList.statusListId
    return object([
        ("@context", texts(["https://www.w3.org/ns/credentials/v2"])),
        ("id", .string(id)),
        ("type", texts(["VerifiableCredential", "BitstringStatusListCredential"])),
        ("issuer", .string(issuerDid)),
        ("validFrom", .string(ProtocolTime.formatProtocolTime(from))),
        ("validUntil", .string(ProtocolTime.formatProtocolTime(from.addingTimeInterval(Double(validSeconds))))),
        (
            "credentialSubject",
            object([
                ("id", .string(id + "#list")), ("type", .string("BitstringStatusList")),
                ("statusPurpose", .string(statusList.statusPurpose)),
                ("encodedList", .string(try statusList.encode())),
            ])
        ),
    ]).text
}

/// The credentialStatus (JSON) of a credential that points at one bit of a
/// published list.
public func buildStatusListEntry(
    statusListCredential: String, statusListIndex: Int64, statusPurpose: String = "revocation", entryId: String? = nil
) throws -> String {
    try checkPurpose(statusPurpose)
    guard statusListIndex >= 0 else { throw StatusListError(message: "status_list_index must be non-negative") }
    guard !statusListCredential.isEmpty else {
        throw StatusListError(message: "status_list_credential URL is required")
    }
    let id = entryId.flatMap { $0.isEmpty ? nil : $0 } ?? "\(statusListCredential)#\(statusListIndex)"
    return object([
        ("id", .string(id)), ("type", .string("BitstringStatusListEntry")),
        ("statusPurpose", .string(statusPurpose)), ("statusListIndex", .string(String(statusListIndex))),
        ("statusListCredential", .string(statusListCredential)),
    ]).text
}

// MARK: - Narrowing

/// Check that each permission in a chain is no wider than the one before.
public enum Attenuation {
    /// What a chain is checked against.
    public struct Options {
        /// Nil: the caller anchors trust elsewhere. Empty: nobody.
        public var trustedRoot: [String]?
        public var revokedIndices: [Int64] = []
        public var maxDepth: Int64?
        public var maxCumulativeTtlSeconds: Int64?
        public var nowIso: String = ""
        public var clockSkewSeconds: Int64 = 30
        public init() {}
    }

    /// `code` is such as scope_exceeds_parent, nil when valid. `json` is the whole verdict.
    public struct Verdict {
        public let valid: Bool
        public let code: String?
        public let dimension: String?
        public let detail: String?
        public let json: String?
    }

    /// The same verdict text every language gives for a request (see the vectors).
    public static func validateChainJson(_ requestJson: String) -> String {
        VouchCore.validateDelegationChain(requestJson: requestJson)
    }

    private static func malformed(_ detail: String) -> Verdict {
        Verdict(valid: false, code: "malformed_delegation", dimension: nil, detail: "request json: \(detail)", json: nil)
    }

    /// Check a chain of links (each a JSON object), root first.
    public static func validateChain(_ chain: [String], options: Options = Options()) -> Verdict {
        var links: [Json] = []
        for link in chain {
            guard let value = readValue(link) else { return malformed("a link is not one JSON value") }
            links.append(value)
        }
        var pairs: [(String, Json)] = [("chain", .array(links))]
        if let roots = options.trustedRoot { pairs.append(("trustedRoot", texts(roots))) }
        if !options.revokedIndices.isEmpty {
            pairs.append(("revokedIndices", .array(options.revokedIndices.map { .number(String($0)) })))
        }
        if options.maxDepth != nil || options.maxCumulativeTtlSeconds != nil {
            var budget: [(String, Json)] = []
            if let depth = options.maxDepth { budget.append(("maxDepth", .number(String(depth)))) }
            if let ttl = options.maxCumulativeTtlSeconds {
                budget.append(("maxCumulativeTtlSeconds", .number(String(ttl))))
            }
            pairs.append(("budget", object(budget)))
        }
        pairs.append(("nowIso", .string(options.nowIso)))
        pairs.append(("clockSkewSeconds", .number(String(options.clockSkewSeconds))))
        let answer = validateChainJson(object(pairs).text)
        guard let verdict = readValue(answer) else { return malformed("no verdict") }
        return Verdict(
            valid: verdict["valid"]?.bool == true, code: verdict["code"]?.string,
            dimension: verdict["dimension"]?.string, detail: verdict["detail"]?.string, json: answer)
    }
}

// MARK: - Live passes

/// Verify live passes and work out how much trust is left in them.
public enum LivePass {
    /// `reason` is "live_pass_ok" when `ok`.
    public struct Check: Equatable, Sendable {
        public let ok: Bool
        public let reason: String
    }

    public struct TrustEvaluation: Sendable {
        public let trust: Double
        public let threshold: Double
        public let passed: Bool
        public let elapsedSeconds: Double
        public let initialTrust: Double
        public let decayLambda: Double
    }

    private static let malformed = Check(ok: false, reason: "live_pass_malformed:not plain JSON")

    /// Check that a live pass is authentic and inside its window. The vitals service
    /// key is a did:key, a Multikey or a JWK; nil means none was given.
    ///
    /// A live pass has two signatures (new in 5.1.0): give the service's ML-DSA
    /// key, a "u" Multikey, as `mldsaPublicKey`. One signature is refused as
    /// `post_quantum_required`, and no second key as `mldsa_key_missing`.
    /// `requirePostQuantum` false checks the Ed25519 signature alone, for a
    /// service on an older version.
    public static func verify(
        _ livePassJson: String, vitalsKey: String?, at: Date? = nil, clockSkewSeconds: Int64 = 30,
        allowSelfIssued: Bool = false, subjectPublicKey: String? = nil, mldsaPublicKey: String? = nil,
        requirePostQuantum: Bool = true
    ) throws -> Check {
        var key = Json.string(vitalsKey ?? "")
        if let ed25519 = vitalsKey, let mldsa = mldsaPublicKey { key = pin(ed25519, mldsa) }
        let check = try ask(
            [
                ("vitals", key), ("allowSelfIssued", .bool(allowSelfIssued)),
                ("requirePostQuantum", .bool(requirePostQuantum)),
            ], livePassJson, at, clockSkewSeconds, subjectPublicKey)
        if vitalsKey == nil, check.reason.hasPrefix("live_pass_unverified:") {
            return Check(ok: false, reason: "live_pass_unverified:no vitals service key supplied")
        }
        return check
    }

    /// At least `threshold` of the vitals services (did:key DIDs) signed the live pass.
    public static func verifyQuorum(
        _ livePassJson: String, vitalsServices: [String], threshold: Int, at: Date? = nil, clockSkewSeconds: Int64 = 30,
        subjectPublicKey: String? = nil, mldsaPublicKeys: [String: String] = [:], requirePostQuantum: Bool = true
    ) throws -> Check {
        var keys = texts(vitalsServices)
        if !mldsaPublicKeys.isEmpty {
            keys = object(vitalsServices.map { ($0, pin(nil, mldsaPublicKeys[$0])) })
        }
        return try quorum(
            livePassJson, keys, vitalsServices.count, threshold, at, clockSkewSeconds, subjectPublicKey,
            requirePostQuantum)
    }

    /// The same with a key for each vitals service DID.
    public static func verifyQuorum(
        _ livePassJson: String, vitalsKeys: [String: String], threshold: Int, at: Date? = nil,
        clockSkewSeconds: Int64 = 30, subjectPublicKey: String? = nil, mldsaPublicKeys: [String: String] = [:],
        requirePostQuantum: Bool = true
    ) throws -> Check {
        let keys = object(vitalsKeys.sorted { $0.key < $1.key }.map { did, key in
            (did, mldsaPublicKeys.isEmpty ? .string(key) : pin(key, mldsaPublicKeys[did]))
        })
        return try quorum(
            livePassJson, keys, vitalsKeys.count, threshold, at, clockSkewSeconds, subjectPublicKey,
            requirePostQuantum)
    }

    /// One service's two keys as the core reads them.
    private static func pin(_ ed25519: String?, _ mldsa: String?) -> Json {
        var members: [(String, Json)] = []
        if let ed25519 = ed25519 { members.append(("ed25519", .string(ed25519))) }
        if let mldsa = mldsa { members.append(("mldsa", .string(mldsa))) }
        return object(members)
    }

    /// How much trust is left in a live pass, against a threshold.
    public static func evaluateTrust(_ livePassJson: String, threshold: Double, at: Date? = nil) throws
        -> TrustEvaluation
    {
        guard threshold.isFinite else { throw TrustEntropyError(message: "the threshold is not a finite number") }
        guard let livePass = readValue(livePassJson), livePass.members != nil else {
            throw TrustEntropyError(message: "live_pass must be a dict")
        }
        let request = object([
            ("livePass", livePass), ("threshold", .number(String(threshold))), ("now", .string(micros(at ?? Date()))),
        ])
        let answer: Json
        do {
            answer = try askCore({ try VouchCore.evaluateTrust(requestJson: $0) }, request)
        } catch {
            throw TrustEntropyError(message: coreMessage(error))
        }
        func number(_ name: String) -> Double { answer[name]?.double ?? 0 }
        return TrustEvaluation(
            trust: number("trust"), threshold: threshold, passed: answer["passed"]?.bool == true,
            elapsedSeconds: number("elapsedSeconds"), initialTrust: number("initialTrust"),
            decayLambda: number("decayLambda"))
    }

    private static func quorum(
        _ livePassJson: String, _ vitalsServices: Json, _ count: Int, _ threshold: Int, _ at: Date?, _ skew: Int64,
        _ subject: String?, _ requirePostQuantum: Bool
    ) throws -> Check {
        guard threshold >= 1, threshold <= count else {
            throw TrustError(message: "threshold must be a whole number from 1 to \(count)")
        }
        return try ask(
            [
                ("vitals", vitalsServices), ("threshold", .number(String(threshold))),
                ("requirePostQuantum", .bool(requirePostQuantum)),
            ], livePassJson, at, skew, subject)
    }

    private static func ask(
        _ head: [(String, Json)], _ livePassJson: String, _ at: Date?, _ skew: Int64, _ subject: String?
    ) throws -> Check {
        let check = try judge(head, livePassJson, at, skew, subject)
        Telemetry.livePassChecked(ok: check.ok, reason: check.reason, livePass: livePassJson)
        return check
    }

    private static func judge(
        _ head: [(String, Json)], _ livePassJson: String, _ at: Date?, _ skew: Int64, _ subject: String?
    ) throws -> Check {
        try ProtocolTime.checkClockSkew(skew)
        guard let livePass = readValue(livePassJson) else { return malformed }
        var pairs = head
        pairs.append(("livePass", livePass))
        if let subject = subject { pairs.append(("subjectKey", .string(subject))) }
        pairs.append(("now", .string(micros(at ?? Date()))))
        pairs.append(("clockSkewSeconds", .number(String(skew))))
        do {
            let answer = try askCore({ try VouchCore.verifyLivePass(requestJson: $0) }, object(pairs))
            return Check(ok: answer["ok"]?.bool == true, reason: answer["reason"]?.string ?? "")
        } catch {
            // A live pass the core cannot read is a refusal, never an error.
            if coreMessage(error).hasPrefix("json:") { return malformed }
            throw TrustError(message: coreMessage(error))
        }
    }
}

// MARK: - Root of trust

/// Trust anchored in one pinned Vouch Protocol root: build the chain and walk it.
public enum RootOfTrust {
    public static let actionIssueAgentIdentity = "issueAgentIdentity"

    /// When a trust credential starts and how long it lasts.
    public struct BuildOptions {
        /// Nil: the default for the kind of credential.
        public var validSeconds: Int64?
        public var validFrom: Date?
        public var created: Date?
        public var credentialStatusJson: String?
        public var credentialId: String?
        /// Sign with the signer's ML-DSA key too. Default: true. False signs
        /// with the Ed25519 key alone, as a signer with no ML-DSA key must.
        public var postQuantum = true
        public init() {}
    }

    /// What a chain is checked with.
    public struct ChainOptions {
        public var actionCredential: String?
        public var rootCredential: String?
        public var requiredAction = RootOfTrust.actionIssueAgentIdentity
        /// DID to Ed25519 public key: the keys you already hold. A pinned key
        /// only finds a DID's key and never makes that DID trusted: a chain of
        /// grants the action carries must start at the trusted root.
        public var pinnedKeys: [String: Data] = [:]
        /// DID to ML-DSA public key, as ``AgentIdentity/mldsaPublicKey`` gives
        /// it. A did:key names only its Ed25519 key, so pin each ML-DSA key here.
        public var mldsaKeys: [String: Data] = [:]
        /// Default: true. False accepts the Ed25519 proof alone from a signer
        /// whose ML-DSA key is not pinned. A proof set is still checked in full.
        public var requirePostQuantum = true
        public var clockSkewSeconds: Int64 = 30
        public var isRevoked: ((String) -> Bool)?
        /// Where an accepted action is remembered. Nil: this process's.
        public var replayStore: ReplayStore?
        /// False to accept the same action credential again.
        public var replay = true
        public init() {}
    }

    public struct ChainResult {
        public let ok: Bool
        public let reason: String?
        public let agentDid: String?
        public let issuerDid: String?
        public let rootDid: String?
        public let attributesJson: String?
        public let actionJson: String?

        fileprivate static func refused(_ reason: String) -> ChainResult {
            ChainResult(
                ok: false, reason: reason, agentDid: nil, issuerDid: nil, rootDid: nil, attributesJson: nil,
                actionJson: nil)
        }
    }

    private static let used = MemoryReplayStore()

    /// A fresh did:key identity.
    public static func generateDidKeyIdentity() throws -> AgentIdentity {
        try AgentIdentity.create()
    }

    /// The root's own credential. A nil scope is ["ai-agent", "robot"].
    public static func buildRootOfTrust(
        _ root: AgentIdentity, name: String, scope: [String]? = nil, options: BuildOptions = BuildOptions()
    ) throws -> String {
        var pairs: [(String, Json)] = [("kind", .string("root")), ("name", .string(name))]
        if let scope = scope { pairs.append(("scope", texts(scope))) }
        return try build(root, pairs, options)
    }

    /// The root recognizes `issuerDid`. Nil actions is ["issueAgentIdentity"].
    public static func buildRecognizedIssuer(
        _ root: AgentIdentity, issuerDid: String, recognizedActions: [String]? = nil,
        options: BuildOptions = BuildOptions()
    ) throws -> String {
        var pairs: [(String, Json)] = [("kind", .string("recognizedIssuer")), ("subjectDid", .string(issuerDid))]
        if let actions = recognizedActions { pairs.append(("recognizedActions", texts(actions))) }
        return try build(root, pairs, options)
    }

    /// A recognized issuer binds an agent's DID to its attributes (a JSON object).
    public static func buildAgentIdentityCredential(
        _ issuer: AgentIdentity, subjectDid: String, attributesJson: String, options: BuildOptions = BuildOptions()
    ) throws -> String {
        guard let attributes = readValue(attributesJson) else {
            throw TrustError(message: "attributes must be a non-empty dict")
        }
        return try build(
            issuer,
            [("kind", .string("agentIdentity")), ("subjectDid", .string(subjectDid)), ("attributes", attributes)],
            options)
    }

    private static func rule(_ request: Json) throws -> Json {
        do {
            return try askCore({ try VouchCore.rootOfTrustRules(requestJson: $0) }, request)
        } catch {
            throw TrustError(message: coreMessage(error))
        }
    }

    // Build the unsigned credential in the core, then sign it: both proofs, or
    // the Ed25519 proof alone with postQuantum false.
    private static func build(_ signer: AgentIdentity, _ head: [(String, Json)], _ options: BuildOptions) throws -> String {
        var pairs = head
        pairs.append(("op", .string("build")))
        pairs.append(("issuerDid", .string(signer.did)))
        pairs.append(
            ("credentialId", .string(options.credentialId ?? "urn:uuid:\(UUID().uuidString.lowercased())")))
        pairs.append(("validFrom", .string(ProtocolTime.formatProtocolTime(options.validFrom ?? Date()))))
        if let seconds = options.validSeconds { pairs.append(("validSeconds", .number(String(seconds)))) }
        if let status = options.credentialStatusJson {
            guard let value = readValue(status) else { throw TrustError(message: "credential_status must be a dict") }
            pairs.append(("credentialStatus", value))
        }
        guard let credential = try rule(object(pairs))["credential"] else {
            throw TrustError(message: "no credential was built")
        }
        do {
            return try signer.signBuilt(
                credential.text, created: ProtocolTime.formatProtocolTime(options.created ?? Date()),
                postQuantum: options.postQuantum, optOut: "set postQuantum = false in the BuildOptions")
        } catch {
            throw TrustError(message: coreMessage(error))
        }
    }

    // The ML-DSA pins as the core takes them: DID to "u..." Multikey.
    private static func mldsaMultikeys(_ keys: [String: Data]) throws -> Json {
        try object(keys.sorted { $0.key < $1.key }.map { ($0.key, .string(try Multikey.encodeMldsaPublic($0.value))) })
    }

    private struct Used {
        let issuer: String
        let key: String
        let expiresAt: Double
        let singleUse: Bool
    }

    /// Verify an agent identity against one pinned Vouch Protocol root: the root
    /// recognizes the issuer, the issuer names the agent, and the action (when
    /// given) is the agent's own.
    public static func verifyIdentityChain(
        identityCredential: String, recognizedIssuerCredential: String, trustedRoot: String,
        options: ChainOptions = ChainOptions()
    ) throws -> ChainResult {
        try ProtocolTime.checkClockSkew(options.clockSkewSeconds)
        let mldsaKeys = try mldsaMultikeys(options.mldsaKeys)
        guard let identity = readValue(identityCredential), let recognized = readValue(recognizedIssuerCredential) else {
            return .refused("malformed_request")
        }
        var root: Json?
        if let text = options.rootCredential {
            guard let value = readValue(text) else { return .refused("malformed_request") }
            root = value
        }
        var keys: [Json] = []
        var revoked: [(String, Json)] = []
        var verdict: Json?
        var used: Used?
        var result: Json?
        for _ in 0..<16 where result == nil {
            var pairs: [(String, Json)] = [
                ("op", .string("verifyChain")), ("identity", identity), ("recognized", recognized),
                ("trustedRoot", .string(trustedRoot)),
                ("hasAction", .bool(options.actionCredential != nil)),
                ("requiredAction", .string(options.requiredAction)),
                ("clockSkewSeconds", .number(String(options.clockSkewSeconds))),
                ("keys", .array(keys)), ("checkRevoked", .bool(options.isRevoked != nil)),
                ("revoked", object(revoked)), ("now", .string(micros(Date()))),
                ("requirePostQuantum", .bool(options.requirePostQuantum)), ("mldsaKeys", mldsaKeys),
            ]
            if let root = root { pairs.append(("root", root)) }
            if let verdict = verdict { pairs.append(("action", verdict)) }
            let answer = try rule(object(pairs))
            if let done = answer["result"] {
                result = done
                break
            }
            let question = answer["ask"]
            switch question?["kind"]?.string {
            case "key":
                let did = question?["did"]?.string ?? ""
                let key = options.pinnedKeys[did] ?? AgentIdentity.publicKeyForIssuer(did)
                keys.append(
                    object([
                        ("did", .string(did)), ("vm", question?["vm"] ?? .null),
                        ("publicKey", .text(key?.base64EncodedString())),
                    ]))
            case "revoked" where options.isRevoked != nil:
                let which = question?["which"]?.string ?? ""
                let text = which == "identity" ? identityCredential : recognizedIssuerCredential
                revoked.append((which, .bool(options.isRevoked?(text) ?? false)))
            case "action" where options.actionCredential != nil:
                var refusal: String?
                used = decideAction(trustedRoot, options, mldsaKeys, &refusal)
                // The verifier's refusal goes with the verdict, so the core can tell a
                // chain that does not start at the trusted root from a bad signature.
                verdict = object([
                    ("valid", .bool(used != nil)), ("issuer", .text(used?.issuer)), ("reason", .text(refusal)),
                ])
            default:
                return .refused("malformed_request")
            }
        }
        guard let done = result else { return .refused("malformed_request") }
        guard done["ok"]?.bool == true else { return .refused(done["reason"]?.string ?? "") }

        // Answering took time: a credential that ended meanwhile no longer counts.
        let held: [(String, Json?)] = [("recognized_issuer_", recognized), ("identity_", identity), ("root_", root)]
        if let over = ended(held, options.clockSkewSeconds) { return .refused(over) }
        if let used = used, used.singleUse, options.replay {
            let store: ReplayStore = options.replayStore ?? RootOfTrust.used
            let first: Bool
            do {
                first = try store.checkAndMark(
                    key: used.key, expiresAt: Date(timeIntervalSince1970: used.expiresAt), now: Date())
            } catch {
                return .refused("the replay store could not answer")
            }
            guard first else { return .refused("this credential was already used") }
            if let over = ended(held, options.clockSkewSeconds) { return .refused(over) }
        }
        return ChainResult(
            ok: true, reason: nil, agentDid: done["agentDid"]?.string, issuerDid: done["issuerDid"]?.string,
            rootDid: done["rootDid"]?.string, attributesJson: done["attributes"]?.text,
            actionJson: options.actionCredential)
    }

    // The core's decision on the action credential, nil when it does not verify.
    // The pinned keys only find keys. A chain of grants the action carries must
    // start at trustedRoot, never at a DID that is only pinned; an action with
    // no chain is the agent's own and needs none.
    private static func decideAction(
        _ trustedRoot: String, _ options: ChainOptions, _ mldsaKeys: Json, _ refusal: inout String?
    ) -> Used? {
        var pairs: [(String, Json)] = [
            ("trustedRoot", .array([.string(trustedRoot)])), ("chainRequiredOutsideRoots", .bool(false)),
            ("credential", .text(options.actionCredential)), ("now", .string(micros(Date()))),
            ("clockSkewSeconds", .number(String(options.clockSkewSeconds))),
            ("statusLists", object([])), ("checkStatus", .bool(true)), ("callersByName", .array([])),
            ("requirePostQuantum", .bool(options.requirePostQuantum)), ("mldsaKeys", mldsaKeys),
        ]
        if !options.pinnedKeys.isEmpty {
            let keys = options.pinnedKeys.sorted { $0.key < $1.key }.map { entry -> (String, Json) in
                let x = entry.value.base64EncodedString()
                    .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
                    .replacingOccurrences(of: "=", with: "")
                return (entry.key, .string(object([("kty", .string("OKP")), ("crv", .string("Ed25519")), ("x", .string(x))]).text))
            }
            pairs.append(("trustedKeys", object(keys)))
        }
        guard let answer = try? askCore({ try VouchCore.verifyDecision(requestJson: $0) }, object(pairs)) else {
            return nil
        }
        if answer["valid"]?.bool != true {
            refusal = answer["reason"]?.string
            return nil
        }
        guard let issuer = answer["passport"]?["issuer"]?.string,
            let replay = answer["replay"], let key = replay["key"]?.string,
            let expires = replay["expiresAt"]?.double, let single = replay["singleUse"]?.bool
        else { return nil }
        return Used(issuer: issuer, key: key, expiresAt: expires, singleUse: single)
    }

    // The core's refusal for the first credential of the chain that has ended.
    private static func ended(_ held: [(String, Json?)], _ skew: Int64) -> String? {
        let now = Int64(Date().timeIntervalSince1970.rounded(.down))
        for (prefix, credential) in held {
            guard let credential = credential else { continue }
            let until = credential["validUntil"]?.string.flatMap { try? ProtocolTime.parseProtocolTime($0) }
            if until.map({ now - $0.epochSeconds > skew }) ?? true { return prefix + "expired" }
        }
        return nil
    }
}

// MARK: - The rules alone

public extension Policy {
    /// What the rules alone say about one call.
    public struct RuleDecision: Equatable, Sendable {
        public let allow: Bool
        public let reason: String?
        public let ruleId: String?
        public let tier: String?
    }

    /// Ask the rules alone whether a caller may do something. It checks no
    /// credential, so it never says that a call may run: only a ``Guard`` says
    /// that. `chain` is the DIDs of the caller's delegation chain, root first:
    /// empty when it has none, nil when it is not known.
    public func checkRules(did: String, action: String, target: String, resource: String, chain: [String]? = [])
        -> RuleDecision
    {
        let request = object([
            ("fn", .string("check")), ("policy", .string(text)), ("did", .string(did)), ("action", .string(action)),
            ("target", .string(target)), ("resource", .string(resource)), ("chain", chain.map(texts) ?? .null),
        ])
        guard let answer = try? GuardCore().policyRules(request.text), let value = readValue(answer) else {
            return RuleDecision(allow: false, reason: GuardReason.malformedRules, ruleId: nil, tier: nil)
        }
        return RuleDecision(
            allow: value["allow"]?.bool == true, reason: value["reason"]?.string, ruleId: value["ruleId"]?.string,
            tier: value["tier"]?.string)
    }
}
