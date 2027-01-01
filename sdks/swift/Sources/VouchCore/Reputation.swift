import Foundation

// An agent's reputation: a score kept in a store, signed receipts and the score
// worked out from them, and the checks a relying party runs. Records are JSON
// text. The Rust core holds every rule.
// A record carries two signatures, Ed25519 and ML-DSA, and a check asks for
// both (new in 5.1.0).
// New in 5.0.0.

// MARK: - The kept score

/// How a ``ReputationEngine`` moves a score. Leave a setting nil for its usual value.
public struct ReputationConfig: Sendable {
    public var baseScore: Double?
    public var maxScore: Double?
    public var minScore: Double?
    public var successReward: Double?
    public var failurePenalty: Double?
    public var decayRate: Double?
    public var decayThresholdDays: Double?
    public var defaultScore: Double?

    public init(
        baseScore: Double? = nil, maxScore: Double? = nil, minScore: Double? = nil, successReward: Double? = nil,
        failurePenalty: Double? = nil, decayRate: Double? = nil, decayThresholdDays: Double? = nil,
        defaultScore: Double? = nil
    ) {
        self.baseScore = baseScore
        self.maxScore = maxScore
        self.minScore = minScore
        self.successReward = successReward
        self.failurePenalty = failurePenalty
        self.decayRate = decayRate
        self.decayThresholdDays = decayThresholdDays
        self.defaultScore = defaultScore
    }

    var json: Json {
        let members: [(String, Double?)] = [
            ("baseScore", baseScore), ("maxScore", maxScore), ("minScore", minScore),
            ("successReward", successReward), ("failurePenalty", failurePenalty), ("decayRate", decayRate),
            ("decayThresholdDays", decayThresholdDays), ("defaultScore", defaultScore),
        ]
        return .object(Limits.object(members.map { ($0.0, Limits.number($0.1)) }))
    }
}

/// An agent's kept score.
public struct ReputationStanding: Sendable, Equatable {
    public let did: String
    public let score: Double
    public let totalActions: Int
    public let successRate: Double
    /// Seconds since 1970, or nil when there was no action.
    public let lastActionAt: Int?
    public let decayApplied: Bool
    /// Such as `neutral` or `trusted`.
    public let tier: String
}

/// Keeps one score for each agent in a ``LimitStore``. Every call throws
/// ``LimitRefused`` when the score is not known: that is never a middle score.
public struct ReputationEngine {
    private let store: LimitStore
    private let config: ReputationConfig?

    public init(_ store: LimitStore? = nil, config: ReputationConfig? = nil) {
        self.store = store ?? MemoryLimitStore.shared
        self.config = config
    }

    private func run(_ op: String, _ did: String, amount: Double? = nil, now: Date?) throws -> ReputationStanding {
        let answer = try Limits.run(
            store, "reputation.standing",
            [
                ("op", .string(op)), ("did", .string(did)), ("now", try Limits.time(now)),
                ("amount", Limits.number(amount)), ("config", config?.json),
            ])
        try Limits.mustAllow(answer)
        let numbers = try Limits.need(answer["numbers"])
        let last = try Limits.need(numbers["lastActionAt"])
        return ReputationStanding(
            did: did, score: try Limits.double(numbers["score"]),
            totalActions: try Limits.int(numbers["totalActions"]),
            successRate: try Limits.double(numbers["successRate"]),
            lastActionAt: last.isNull ? nil : try Limits.int(last),
            decayApplied: try Limits.flag(numbers["decayApplied"]), tier: try Limits.text(answer["tier"]))
    }

    /// Count a success, and give the new score.
    @discardableResult
    public func recordSuccess(_ did: String, now: Date? = nil) throws -> Double {
        try run("success", did, now: now).score
    }

    /// Count a failure, and give the new score.
    @discardableResult
    public func recordFailure(_ did: String, now: Date? = nil) throws -> Double {
        try run("failure", did, now: now).score
    }

    /// Take `amount` points for a serious violation, and give the new score.
    @discardableResult
    public func slash(_ did: String, amount: Double, now: Date? = nil) throws -> Double {
        try run("slash", did, amount: amount, now: now).score
    }

    /// Add `amount` points, and give the new score.
    @discardableResult
    public func boost(_ did: String, amount: Double, now: Date? = nil) throws -> Double {
        try run("boost", did, amount: amount, now: now).score
    }

    public func getScore(_ did: String, now: Date? = nil) throws -> ReputationStanding {
        try run("read", did, now: now)
    }

    /// Put the score back to the base score. For the person who runs the engine.
    public func reset(_ did: String, now: Date? = nil) throws {
        _ = try run("reset", did, now: now)
    }
}

// MARK: - Records

/// A score worked out from receipts.
public struct ReputationScore: Sendable, Equatable {
    public let version: String
    public let composite: Double
    public let dimensions: [String: Double]
    /// The weight of evidence behind each dimension.
    public let support: [String: Double]
    public let count: Int

    public init(
        version: String, composite: Double, dimensions: [String: Double], support: [String: Double] = [:],
        count: Int = 0
    ) {
        self.version = version
        self.composite = composite
        self.dimensions = dimensions
        self.support = support
        self.count = count
    }

    init(_ json: Json) throws {
        func numbers(_ value: Json?) throws -> [String: Double] {
            guard let members = value?.members else { throw Limits.noStep }
            var out: [String: Double] = [:]
            for member in members { out[member.name] = try Limits.double(member.value) }
            return out
        }
        self.init(
            version: try Limits.text(json["version"]), composite: try Limits.double(json["composite"]),
            dimensions: try numbers(json["dimensions"]), support: try numbers(json["support"]),
            count: try Limits.int(json["count"]))
    }

    /// What a signed record holds of a score.
    var json: Json {
        .object([
            Json.Member("version", .string(version)),
            Json.Member("composite", .number(String(composite))),
            Json.Member("dimensions", Limits.numbers(dimensions) ?? .null),
        ])
    }
}

/// What a check of a signed record found.
public struct ReputationVerification: Sendable, Equatable {
    public let ok: Bool
    public let reasons: [String]
    /// The record's `credentialSubject`, as JSON, when it is good.
    public let subject: String?
    /// The statements of a threshold proof, as JSON.
    public let assertions: String?
}

private func signedReputation(
    _ signer: RecordSigner, _ rule: String, _ members: [(String, Json?)], now: Date?, postQuantum: Bool
) throws -> String {
    let answer = try Limits.rule(
        rule, [("issuer", .string(signer.did)), ("now", try Limits.time(now))] + members)
    return try Limits.signed(
        signer, try Limits.need(answer["credential"]), now: now, postQuantum: postQuantum
    ).text
}

/// A relying party's signed receipt of one interaction. `result` is `success` or `failure`.
/// Both signatures, Ed25519 and ML-DSA (new in 5.1.0). `postQuantum: false`
/// signs with the Ed25519 key alone.
public func buildStateReceipt(
    _ relyingParty: RecordSigner, agent: String, interactionId: String, action: String, result: String,
    slaMet: Bool? = nil, now: Date? = nil, postQuantum: Bool = true
) throws -> String {
    try signedReputation(
        relyingParty, "reputation.receipt",
        [
            ("kind", .string("state")), ("agent", .string(agent)), ("interactionId", .string(interactionId)),
            ("action", .string(action)), ("result", .string(result)), ("slaMet", slaMet.map(Json.bool)),
        ], now: now, postQuantum: postQuantum)
}

/// An authority's signed receipt of a violation. `severity` is 0 to 1.
/// Both signatures, Ed25519 and ML-DSA (new in 5.1.0). `postQuantum: false`
/// signs with the Ed25519 key alone.
public func buildPenaltyReceipt(
    _ authority: RecordSigner, agent: String, interactionId: String, kind: String, severity: Double? = nil,
    dimension: String? = nil, now: Date? = nil, postQuantum: Bool = true
) throws -> String {
    try signedReputation(
        authority, "reputation.receipt",
        [
            ("kind", .string("penalty")), ("agent", .string(agent)), ("interactionId", .string(interactionId)),
            ("penaltyKind", .string(kind)), ("severity", Limits.number(severity)),
            ("dimension", Limits.string(dimension)),
        ], now: now, postQuantum: postQuantum)
}

/// A signed dispute of a receipt.
/// Both signatures, Ed25519 and ML-DSA (new in 5.1.0). `postQuantum: false`
/// signs with the Ed25519 key alone.
public func buildDispute(
    _ challenger: RecordSigner, receipt: String, reason: String, now: Date? = nil, postQuantum: Bool = true
) throws -> String {
    try signedReputation(
        challenger, "reputation.dispute", [("receipt", .string(receipt)), ("reason", .string(reason))], now: now, postQuantum: postQuantum)
}

/// An arbiter's signed answer to a dispute.
/// Both signatures, Ed25519 and ML-DSA (new in 5.1.0). `postQuantum: false`
/// signs with the Ed25519 key alone.
public func buildDisputeResolution(
    _ arbiter: RecordSigner, dispute: String, upheld: Bool, rationale: String? = nil, now: Date? = nil, postQuantum: Bool = true
) throws -> String {
    try signedReputation(
        arbiter, "reputation.resolution",
        [("dispute", .string(dispute)), ("upheld", .bool(upheld)), ("rationale", Limits.string(rationale))],
        now: now, postQuantum: postQuantum)
}

private func checkedRecord(
    _ type: String, _ record: String, _ publicKey: String, _ mldsaPublicKey: String?, _ requirePostQuantum: Bool,
    _ more: [(String, Json?)]
) throws -> ReputationVerification {
    let answer = try Limits.rule(
        "reputation.verify",
        [
            ("type", .string(type)), ("record", .string(record)), ("publicKey", .string(publicKey)),
            ("mldsaPublicKey", Limits.string(mldsaPublicKey)), ("requirePostQuantum", .bool(requirePostQuantum)),
        ] + more)
    func given(_ name: String) -> String? {
        answer[name].flatMap { $0.isNull ? nil : $0.text }
    }
    return ReputationVerification(
        ok: try Limits.allowed(answer), reasons: try Limits.reasons(answer), subject: given("subject"),
        assertions: given("assertions"))
}

/// Check a state receipt. `publicKey` is the signer's key, as Multikey text or a JWK.
/// Both signatures are checked (new in 5.1.0): give `mldsaPublicKey`, the
/// signer's ML-DSA key as a "u" Multikey. `requirePostQuantum: false` reads a
/// record of 5.0.0 or older, which has one signature.
public func verifyStateReceipt(
    _ receipt: String, publicKey: String, subject: String? = nil, mldsaPublicKey: String? = nil, requirePostQuantum: Bool = true
) throws -> ReputationVerification {
    try checkedRecord("state", receipt, publicKey,
        mldsaPublicKey, requirePostQuantum, [("subject", Limits.string(subject))])
}

/// Both signatures are checked (new in 5.1.0): give `mldsaPublicKey`, the
/// signer's ML-DSA key as a "u" Multikey. `requirePostQuantum: false` reads a
/// record of 5.0.0 or older, which has one signature.
public func verifyPenaltyReceipt(
    _ receipt: String, publicKey: String, subject: String? = nil, mldsaPublicKey: String? = nil, requirePostQuantum: Bool = true
) throws -> ReputationVerification {
    try checkedRecord("penalty", receipt, publicKey,
        mldsaPublicKey, requirePostQuantum, [("subject", Limits.string(subject))])
}

/// Both signatures are checked (new in 5.1.0): give `mldsaPublicKey`, the
/// signer's ML-DSA key as a "u" Multikey. `requirePostQuantum: false` reads a
/// record of 5.0.0 or older, which has one signature.
public func verifyDispute(_ dispute: String, publicKey: String, mldsaPublicKey: String? = nil, requirePostQuantum: Bool = true) throws -> ReputationVerification {
    try checkedRecord("dispute", dispute, publicKey,
        mldsaPublicKey, requirePostQuantum, [])
}

/// Both signatures are checked (new in 5.1.0): give `mldsaPublicKey`, the
/// signer's ML-DSA key as a "u" Multikey. `requirePostQuantum: false` reads a
/// record of 5.0.0 or older, which has one signature.
public func verifyDisputeResolution(_ resolution: String, publicKey: String, mldsaPublicKey: String? = nil, requirePostQuantum: Bool = true) throws -> ReputationVerification {
    try checkedRecord("resolution", resolution, publicKey,
        mldsaPublicKey, requirePostQuantum, [])
}

/// The digest of a receipt's content, without its proof.
public func receiptDigest(_ receipt: String) throws -> String {
    let request = Json.object([
        Json.Member("op", .string("contentDigest")), Json.Member("document", try JsonReader.read(receipt)),
    ])
    let answer = try JsonReader.read(proofRules(requestJson: request.text))
    let base64 = try Limits.text(answer["digest"])
    return "u"
        + base64.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

/// A signed snapshot of an agent's score.
/// Both signatures, Ed25519 and ML-DSA (new in 5.1.0). `postQuantum: false`
/// signs with the Ed25519 key alone.
public func buildReputationCredential(
    _ signer: RecordSigner, agent: String, score: ReputationScore, evidenceRoot: String? = nil,
    receiptCount: Int? = nil, validSeconds: Int? = nil, now: Date? = nil, postQuantum: Bool = true
) throws -> String {
    try signedReputation(
        signer, "reputation.snapshot",
        [
            ("agent", .string(agent)), ("score", score.json), ("evidenceRoot", Limits.string(evidenceRoot)),
            ("receiptCount", Limits.number(receiptCount)), ("validSeconds", Limits.number(validSeconds)),
        ], now: now, postQuantum: postQuantum)
}

/// Both signatures are checked (new in 5.1.0): give `mldsaPublicKey`, the
/// signer's ML-DSA key as a "u" Multikey. `requirePostQuantum: false` reads a
/// record of 5.0.0 or older, which has one signature.
public func verifyReputationCredential(
    _ credential: String, publicKey: String, subject: String? = nil, at: Date? = nil,
    clockSkewSeconds: Int? = nil, mldsaPublicKey: String? = nil, requirePostQuantum: Bool = true
) throws -> ReputationVerification {
    try checkedRecord(
        "snapshot", credential, publicKey,
        mldsaPublicKey, requirePostQuantum,
        [
            ("subject", Limits.string(subject)), ("at", try Limits.time(at)),
            ("clockSkewSeconds", Limits.number(clockSkewSeconds)),
        ])
}

/// One statement about a score: `path` is `composite` or `dimensions.<name>`,
/// and `op` is `>=`, `>`, `<=`, `<` or `==`.
public struct ReputationPredicate: Sendable, Equatable {
    public let path: String
    public let op: String
    public let value: Double

    public init(_ path: String, _ op: String, _ value: Double) {
        self.path = path
        self.op = op
        self.value = value
    }

    fileprivate var json: Json {
        .object([
            Json.Member("path", .string(path)), Json.Member("op", .string(op)),
            Json.Member("value", .number(String(value))),
        ])
    }
}

/// A signed proof that says whether each predicate holds, and never the score.
/// Both signatures, Ed25519 and ML-DSA (new in 5.1.0). `postQuantum: false`
/// signs with the Ed25519 key alone.
public func buildReputationProof(
    _ signer: RecordSigner, agent: String, score: ReputationScore, predicates: [ReputationPredicate],
    audience: String? = nil, evidenceRoot: String? = nil, validSeconds: Int? = nil, now: Date? = nil, postQuantum: Bool = true
) throws -> String {
    try signedReputation(
        signer, "reputation.proof",
        [
            ("agent", .string(agent)), ("score", score.json), ("predicates", .array(predicates.map(\.json))),
            ("audience", Limits.string(audience)), ("evidenceRoot", Limits.string(evidenceRoot)),
            ("validSeconds", Limits.number(validSeconds)),
        ], now: now, postQuantum: postQuantum)
}

/// Both signatures are checked (new in 5.1.0): give `mldsaPublicKey`, the
/// signer's ML-DSA key as a "u" Multikey. `requirePostQuantum: false` reads a
/// record of 5.0.0 or older, which has one signature.
public func verifyReputationProof(
    _ proof: String, publicKey: String, require: [ReputationPredicate]? = nil, audience: String? = nil,
    subject: String? = nil, at: Date? = nil, clockSkewSeconds: Int? = nil, mldsaPublicKey: String? = nil, requirePostQuantum: Bool = true
) throws -> ReputationVerification {
    try checkedRecord(
        "proof", proof, publicKey,
        mldsaPublicKey, requirePostQuantum,
        [
            ("require", require.map { .array($0.map(\.json)) }), ("audience", Limits.string(audience)),
            ("subject", Limits.string(subject)), ("at", try Limits.time(at)),
            ("clockSkewSeconds", Limits.number(clockSkewSeconds)),
        ])
}

/// Where an agent publishes its receipts, as JSON to put in a token before signing.
public func reputationPointer(
    registry: String, record: String? = nil, subject: String? = nil, evidenceRoot: String? = nil
) throws -> String {
    try Limits.need(
        Limits.rule(
            "reputation.pointer",
            [
                ("registry", .string(registry)), ("record", Limits.string(record)),
                ("subject", Limits.string(subject)), ("evidenceRoot", Limits.string(evidenceRoot)),
            ])["pointer"]
    ).text
}

// MARK: - The decision

/// The thresholds a score must meet.
public struct ReputationPolicy: Sendable, Equatable {
    public var minComposite: Double?
    public var minDimensions: [String: Double]
    public var maxAgeSeconds: Int?
    /// Set by ``policyForStakes(_:)``. The other members are then not used.
    public private(set) var stakes: String?

    public init(minComposite: Double? = nil, minDimensions: [String: Double] = [:], maxAgeSeconds: Int? = nil) {
        self.minComposite = minComposite
        self.minDimensions = minDimensions
        self.maxAgeSeconds = maxAgeSeconds
    }

    fileprivate init(stakes: String) {
        self.init()
        self.stakes = stakes
    }

    fileprivate var request: [(String, Json?)] {
        if let stakes = stakes { return [("stakes", .string(stakes))] }
        let policy = Limits.object([
            ("minComposite", Limits.number(minComposite)),
            ("minDimensions", minDimensions.isEmpty ? nil : Limits.numbers(minDimensions)),
            ("maxAgeSeconds", Limits.number(maxAgeSeconds)),
        ])
        return [("policy", .object(policy))]
    }
}

/// The usual thresholds for `high`, `medium` or `low` stakes.
public func policyForStakes(_ level: String) -> ReputationPolicy {
    ReputationPolicy(stakes: level)
}

public struct ReputationDecision: Sendable, Equatable {
    public let allowed: Bool
    public let reasons: [String]
    public let composite: Double
    /// The dimensions that fell short, as JSON.
    public let below: String
}

private func decided(
    _ policy: ReputationPolicy, _ subject: String, _ at: Date?, _ score: [(String, Json?)]
) throws -> ReputationDecision {
    let answer = try Limits.rule(
        "reputation.evaluate",
        [("subject", .string(subject)), ("at", try Limits.time(at))] + policy.request + score)
    let numbers = try Limits.need(answer["numbers"])
    return ReputationDecision(
        allowed: try Limits.allowed(answer), reasons: try Limits.reasons(answer),
        composite: try Limits.double(numbers["composite"]), below: try Limits.need(numbers["below"]).text)
}

/// Whether a signed snapshot meets a policy for `subject`.
/// Both signatures are checked (new in 5.1.0): give `mldsaPublicKey`, the
/// signer's ML-DSA key as a "u" Multikey. `requirePostQuantum: false` reads a
/// record of 5.0.0 or older, which has one signature.
public func evaluateReputation(
    _ snapshot: String, _ policy: ReputationPolicy, subject: String, publicKey: String?, at: Date? = nil,
    mldsaPublicKey: String? = nil, requirePostQuantum: Bool = true
) throws -> ReputationDecision {
    try decided(
        policy, subject, at,
        [
            ("snapshot", .string(snapshot)), ("publicKey", Limits.string(publicKey)),
            ("mldsaPublicKey", Limits.string(mldsaPublicKey)), ("requirePostQuantum", .bool(requirePostQuantum)),
        ])
}

/// The same for a score you worked out yourself. Nothing signs it, so never
/// fill it from what someone else sent.
public func evaluateReputation(
    _ computed: ReputationScore, _ policy: ReputationPolicy, subject: String, at: Date? = nil
) throws -> ReputationDecision {
    try decided(policy, subject, at, [("computedScore", computed.json)])
}

// MARK: - The ledger

/// Verified receipts in memory, with the score worked out from them. Each signed
/// receipt counts once.
public final class ReputationLedger: @unchecked Sendable {
    /// Gives an issuer's key, as Multikey text or a JWK, or nil when it is not known.
    public typealias Resolver = (_ issuer: String) throws -> String?

    private struct Entry {
        let text: String
        let agent: String
        let issuer: String
        let id: String?
        let digest: String
        let wholeDigest: String
    }

    private let resolver: Resolver
    private let mldsaResolver: Resolver?
    private let requirePostQuantum: Bool
    private let settings: [(String, Json?)]
    private let lock = NSLock()
    private var entries: [Entry] = []
    // Each set holds the bytes of its texts: two Swift strings with different
    // letters that look the same are `==`, and they are two receipts here.
    private var seenDigests = Set<[UInt8]>()
    private var seenIds = Set<[UInt8]>()
    private var excluded = Set<[UInt8]>()
    private var excludedDigests = Set<[UInt8]>()
    private var excludedClaims = Set<[UInt8]>()

    /// Each receipt carries two signatures and both are checked (new in
    /// 5.1.0): `mldsaResolver` gives an issuer's ML-DSA key, a "u" Multikey.
    /// Without it the ledger takes no receipt, unless `requirePostQuantum` is
    /// false, which admits records of 5.0.0 or older.
    public init(
        resolver: @escaping Resolver, halfLifeDays: Double? = nil, baseline: Double? = nil, span: Double? = nil,
        typeWeights: [String: Double]? = nil, issuerWeights: [String: Double]? = nil,
        mldsaResolver: Resolver? = nil, requirePostQuantum: Bool = true
    ) {
        self.resolver = resolver
        self.mldsaResolver = mldsaResolver
        self.requirePostQuantum = requirePostQuantum
        settings = [
            ("halfLifeDays", Limits.number(halfLifeDays)), ("baseline", Limits.number(baseline)),
            ("span", Limits.number(span)), ("typeWeights", Limits.numbers(typeWeights)),
            ("issuerWeights", Limits.numbers(issuerWeights)),
        ]
    }

    private func locked<T>(_ work: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try work()
    }

    /// Verify a receipt and keep it. False when the ledger holds it already.
    /// Throws ``LimitRefused`` when it cannot be taken.
    @discardableResult
    public func append(_ receipt: String) throws -> Bool {
        let issuerMember = (try? JsonReader.read(receipt))?["issuer"]
        let issuer = issuerMember?.string ?? issuerMember?["id"]?.string
        let key = try issuer.flatMap(resolver)
        let answer = try Limits.rule(
            "reputation.admit",
            [
                ("receipt", .string(receipt)), ("publicKey", .text(key)),
                ("mldsaPublicKey", Limits.string(try issuer.flatMap { try mldsaResolver?($0) })),
                ("requirePostQuantum", .bool(requirePostQuantum)),
            ])
        try Limits.mustAllow(answer)
        let id = try Limits.need(answer["id"])
        let idKey = try Limits.need(answer["idKey"])
        let entry = Entry(
            text: receipt, agent: try Limits.text(answer["agent"]), issuer: try Limits.text(answer["issuer"]),
            id: id.string, digest: try Limits.text(answer["digest"]),
            wholeDigest: try Limits.text(answer["wholeDigest"]))
        let digest = Array(entry.digest.utf8)
        let byId = idKey.isNull ? nil : Array(idKey.text.utf8)
        return locked {
            if seenDigests.contains(digest) { return false }
            if let byId = byId, seenIds.contains(byId) { return false }
            seenDigests.insert(digest)
            if let byId = byId { seenIds.insert(byId) }
            entries.append(entry)
            return true
        }
    }

    /// The receipts about the agent, and what was excluded, as one moment's view.
    private func held(_ agent: String) -> (entries: [Entry], ids: Json, digests: Json, claims: Json) {
        let texts = { (set: Set<[UInt8]>) -> Json in
            .array(set.map { .string(String(decoding: $0, as: UTF8.self)) })
        }
        return locked {
            (
                entries.filter { $0.agent.utf8.elementsEqual(agent.utf8) }, texts(excluded),
                texts(excludedDigests), texts(excludedClaims)
            )
        }
    }

    /// The receipts that count for the agent. The core leaves out the
    /// excluded ones, and a copy of one signed again under a new id or date.
    public func receipts(_ agent: String) throws -> [String] { try worked(agent, at: nil).counted }

    public func count(_ agent: String) throws -> Int { try worked(agent, at: nil).counted.count }

    private func worked(_ agent: String, at: Date?) throws -> (
        score: ReputationScore, root: String?, counted: [String]
    ) {
        let (held, ids, digests, claims) = self.held(agent)
        // By the bytes of each issuer, so two issuers whose names only look
        // the same each get their own key.
        var asked = Set<[UInt8]>()
        var keys: [Json.Member] = []
        var mldsaKeys: [Json.Member] = []
        for entry in held where asked.insert(Array(entry.issuer.utf8)).inserted {
            if let key = try resolver(entry.issuer) { keys.append(Json.Member(entry.issuer, .string(key))) }
            if let key = try mldsaResolver?(entry.issuer) { mldsaKeys.append(Json.Member(entry.issuer, .string(key))) }
        }
        let answer = try Limits.rule(
            "reputation.score",
            [
                ("agent", .string(agent)), ("receipts", .array(held.map { .string($0.text) })),
                ("publicKeys", .object(keys)), ("at", try Limits.time(at)),
                ("mldsaPublicKeys", .object(mldsaKeys)), ("requirePostQuantum", .bool(requirePostQuantum)),
                ("excludedIds", ids), ("excludedDigests", digests), ("excludedClaims", claims),
            ] + settings)
        // Every receipt held was verified when it came in. One that is left out
        // now for any reason but an exclusion means the answer is not the
        // score of what the ledger holds.
        guard case .array(let leftOut)? = answer["leftOut"] else { throw LimitRefused(reasons: []) }
        var out = Set<Int>()
        for item in leftOut {
            let reason = item["reason"]?.string
            guard reason == "reputation_receipt_excluded", case .number(let index)? = item["index"],
                let at = Int(index), held.indices.contains(at)
            else {
                throw LimitRefused(reasons: leftOut.compactMap { $0["reason"]?.string })
            }
            out.insert(at)
        }
        let counted = held.indices.filter { !out.contains($0) }.map { held[$0].text }
        return (
            try ReputationScore(try Limits.need(answer["score"])), answer["evidenceRoot"]?.string, counted
        )
    }

    /// The Merkle root of the receipts that count, or nil when there are none.
    public func root(_ agent: String, at: Date? = nil) throws -> String? {
        try worked(agent, at: at).root
    }

    public func score(_ agent: String, at: Date? = nil) throws -> ReputationScore {
        try worked(agent, at: at).score
    }

    /// Drop a receipt from the score and the root, by its id.
    public func exclude(_ receiptId: String) {
        locked { _ = excluded.insert(Array(receiptId.utf8)) }
    }

    /// Drop the receipt with this ``receiptDigest(_:)``.
    public func excludeDigest(_ digest: String) {
        locked { _ = excludedDigests.insert(Array(digest.utf8)) }
    }

    /// Check an arbiter's resolution and, when it is upheld, drop the disputed
    /// receipt. True when a receipt the ledger holds now was dropped. Throws
    /// ``LimitRefused`` when the resolution does not verify.
    ///
    /// Both signatures are checked (new in 5.1.0). The arbiter's ML-DSA key
    /// comes from `arbiterMldsaPublicKey`, or from the ledger's look-up.
    @discardableResult
    public func applyResolution(
        _ resolution: String, arbiterPublicKey: String, arbiterMldsaPublicKey: String? = nil
    ) throws -> Bool {
        let said = (try? JsonReader.read(resolution))?["issuer"]
        let arbiter = said?.string ?? said?["id"]?.string
        let mldsa = try arbiterMldsaPublicKey ?? arbiter.flatMap { try mldsaResolver?($0) }
        let checked = try verifyDisputeResolution(
            resolution, publicKey: arbiterPublicKey, mldsaPublicKey: mldsa, requirePostQuantum: requirePostQuantum)
        guard checked.ok, let text = checked.subject else { throw LimitRefused(reasons: checked.reasons) }
        let subject = try JsonReader.read(text)
        guard case .bool(true)? = subject["upheld"] else { return false }
        guard let id = subject["receipt"]?["id"]?.string, !id.isEmpty else {
            throw VouchError.Core(message: "the resolution names no receipt")
        }
        return locked {
            // What the receipt says: a copy signed again is left out too, also
            // when this ledger never held the disputed receipt.
            if let claim = subject["receipt"]?["claim"]?.string, !claim.isEmpty {
                excludedClaims.insert(Array(claim.utf8))
            }
            guard let digest = subject["receipt"]?["digest"]?.string, !digest.isEmpty else {
                excluded.insert(Array(id.utf8))
                return true
            }
            let bytes = Array(digest.utf8)
            excludedDigests.insert(bytes)
            return entries.contains { Array($0.digest.utf8) == bytes || Array($0.wholeDigest.utf8) == bytes }
        }
    }

    /// A signed snapshot of the agent's standing now.
    public func snapshot(
        _ signer: RecordSigner, agent: String, at: Date? = nil, validSeconds: Int? = nil, postQuantum: Bool = true
    ) throws -> String {
        let (score, root, counted) = try worked(agent, at: at)
        return try buildReputationCredential(
            signer, agent: agent, score: score, evidenceRoot: root, receiptCount: counted.count,
            validSeconds: validSeconds, now: at, postQuantum: postQuantum)
    }
}
