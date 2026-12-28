import Foundation

// Pace control and load authorization. Holders endorse a pace epoch, which sets
// how fast authority fades, and a load authorization for a set of parameters.
// The operator's device census and sealed amounts are here too.
// Records and credentials are JSON text. The Rust core holds every rule.
// New in the next release.

/// Who holds shares of the pace control, and how many must agree.
public struct QuorumPolicy: Sendable, Equatable {
    public let holders: [String]
    public let minimum: Int

    public init(holders: [String], minimum: Int) throws {
        let answer = try Limits.rule(
            "pacing.pace.quorumPolicy",
            [("holders", Limits.list(holders)), ("minimum", Limits.number(minimum))])
        self.holders = try Limits.texts(answer["holders"])
        self.minimum = try Limits.int(answer["minimum"])
    }

    var json: Json {
        .object([
            Json.Member("holders", .array(holders.map(Json.string))),
            Json.Member("minimum", .number(String(minimum))),
        ])
    }
}

/// The decision for one load, or for one check of parameters already loaded.
public struct LoadDecision: Sendable, Equatable {
    public let admitted: Bool
    public let standing: Double
    /// The envelope in force, as JSON.
    public let envelope: String
    public let reasons: [String]
}

/// An operator's enrolled devices for one period.
public struct Census: Sendable, Equatable {
    public let operatorDid: String
    public let root: String
    public let cardinality: Int
    public let deviceDids: [String]
    /// The digest of the commitment, which records name a census by.
    public let commitmentDigest: String

    init(_ census: Json) throws {
        operatorDid = try Limits.text(census["operator"])
        root = try Limits.text(census["root"])
        cardinality = try Limits.int(census["cardinality"])
        deviceDids = try Limits.texts(census["deviceDids"])
        commitmentDigest = try Limits.text(census["commitmentDigest"])
    }

    private var published: [Json.Member] {
        [
            Json.Member("operator", .string(operatorDid)), Json.Member("root", .string(root)),
            Json.Member("cardinality", .number(String(cardinality))),
        ]
    }

    /// What is published, as JSON: the operator, the root and the number of devices.
    public var commitment: String { Json.object(published).text }

    /// Whether a device is in this census.
    public func contains(_ deviceDid: String) -> Bool { deviceDids.contains(deviceDid) }

    var json: Json {
        .object(
            published + [
                Json.Member("deviceDids", .array(deviceDids.map(Json.string))),
                Json.Member("commitmentDigest", .string(commitmentDigest)),
            ])
    }
}

/// A census, or why there is none. With any reason there is no census.
public struct CensusAnswer: Sendable, Equatable {
    public let census: Census?
    public let reasons: [String]
}

/// A sealed amount (a Pedersen commitment) and the secret that opens it.
public struct MagnitudeCommitment: Sendable, Equatable {
    public let commitment: String
    /// Keep this secret: it opens the commitment.
    public let blinding: String
}

/// The pace and load authorization rules.
public enum Pacing {
    private static func pace(_ name: String, _ members: [(String, Json?)]) throws -> Json {
        try Limits.rule("pacing.pace." + name, members)
    }

    private static func load(_ name: String, _ members: [(String, Json?)]) throws -> Json {
        try Limits.rule("pacing.loadAuth." + name, members)
    }

    private static func record(_ answer: Json) throws -> String {
        guard let record = answer["record"], record.members != nil else { throw Limits.noStep }
        return record.text
    }

    /// The unsigned credential a rule made, signed by `signer`.
    private static func signed(_ signer: RecordSigner, _ answer: Json, now: Date?) throws -> String {
        try Limits.signed(signer, try Limits.need(answer["credential"]), now: now).text
    }

    // MARK: Pace

    /// The unsigned pace epoch record. A larger `paceLambda` fades authority faster.
    public static func paceEpoch(
        epoch: Int, paceLambda: Double, effectiveFrom: Date? = nil, scope: [String]? = nil,
        classOverrides: [String: Double]? = nil, statement: String? = nil
    ) throws -> String {
        try record(
            pace(
                "paceEpoch",
                [
                    ("epoch", Limits.number(epoch)), ("paceLambda", Limits.number(paceLambda)),
                    ("effectiveFrom", try Limits.time(effectiveFrom)), ("scope", Limits.list(scope)),
                    ("classOverrides", Limits.numbers(classOverrides)), ("statement", Limits.string(statement)),
                ]))
    }

    /// The digest endorsements of a pace epoch record bind to.
    public static func epochDigest(_ record: String) throws -> String {
        try Limits.text(pace("epochDigest", [("record", try Limits.parse(record))])["digest"])
    }

    /// One holder's signed endorsement of a pace epoch record.
    public static func endorseEpoch(_ holder: RecordSigner, record: String, now: Date? = nil) throws -> String {
        try signed(
            holder,
            pace(
                "endorseEpoch",
                [
                    ("holder", .string(holder.did)), ("record", try Limits.parse(record)),
                    ("validFrom", try Limits.time(now)),
                ]), now: now)
    }

    /// Why this exact record is not in force. Empty means a quorum of distinct
    /// named holders endorsed it.
    public static func verifyEpoch(
        _ record: String, endorsements: [String], policy: QuorumPolicy, holderPublicKeys: [String: String]
    ) throws -> [String] {
        try Limits.texts(
            pace(
                "verifyEpoch",
                [
                    ("record", try Limits.parse(record)), ("endorsements", try Limits.parseAll(endorsements)),
                    ("policy", policy.json), ("holderPublicKeys", Limits.map(holderPublicKeys)),
                ])["reasons"])
    }

    /// The epoch in force: the highest effective one, never going back. Nil when
    /// there is none. Check each record with ``verifyEpoch(_:endorsements:policy:holderPublicKeys:)`` first.
    public static func selectEpoch(
        _ records: [String], at: Date? = nil, floorEpoch: Int? = nil, lastAccepted: String? = nil
    ) throws -> String? {
        let answer = try pace(
            "selectEpoch",
            [
                ("records", try Limits.parseAll(records)), ("at", try Limits.time(at)),
                ("floorEpoch", Limits.number(floorEpoch)), ("lastAccepted", try Limits.parse(lastAccepted)),
            ])
        let chosen = try Limits.need(answer["record"])
        return chosen.isNull ? nil : chosen.text
    }

    /// The decay rate to apply now. Silence makes it faster, never slower. With
    /// no record and no default or stale rate, this throws.
    public static func effectiveLambda(
        _ record: String?, consequenceClass: String? = nil, defaultLambda: Double? = nil,
        lastObserved: Date? = nil, maxAgeSeconds: Int? = nil, staleLambda: Double? = nil, at: Date? = nil
    ) throws -> Double {
        try Limits.double(
            pace(
                "effectiveLambda",
                [
                    ("record", try Limits.parse(record)), ("consequenceClass", Limits.string(consequenceClass)),
                    ("defaultLambda", Limits.number(defaultLambda)),
                    ("lastObserved", try lastObserved.map(Limits.time)),
                    ("maxAgeSeconds", Limits.number(maxAgeSeconds)),
                    ("staleLambda", Limits.number(staleLambda)), ("at", try Limits.time(at)),
                ])["lambda"])
    }

    /// The standing of a grant under a rate. 0 before `anchoredAt`.
    public static func effectiveStanding(
        anchoredAt: Date, initialStanding: Double, paceLambda: Double, at: Date? = nil
    ) throws -> Double {
        try Limits.double(
            pace(
                "effectiveStanding",
                [
                    ("anchoredAt", try Limits.time(anchoredAt)),
                    ("initialStanding", Limits.number(initialStanding)),
                    ("paceLambda", Limits.number(paceLambda)), ("at", try Limits.time(at)),
                ])["standing"])
    }

    /// The consequence classes still open at this standing, least first.
    public static func permittedClasses(_ standing: Double, thresholds: [String: Double]? = nil) throws -> [String] {
        try Limits.texts(
            pace(
                "permittedClasses",
                [("standing", Limits.number(standing)), ("thresholds", Limits.numbers(thresholds))])["classes"])
    }

    /// Whether an operation of this class may go on at this standing.
    public static func permits(
        _ consequenceClass: String, standing: Double, thresholds: [String: Double]? = nil
    ) throws -> Bool {
        try Limits.flag(
            pace(
                "permits",
                [
                    ("consequenceClass", .string(consequenceClass)), ("standing", Limits.number(standing)),
                    ("thresholds", Limits.numbers(thresholds)),
                ])["permits"])
    }

    /// How long a grant takes to lose half its standing. Infinity when it never does.
    public static func halfLifeSeconds(_ paceLambda: Double) throws -> Double {
        let seconds = try Limits.need(
            pace("halfLifeSeconds", [("paceLambda", Limits.number(paceLambda))])["seconds"])
        return seconds.isNull ? .infinity : try Limits.double(seconds)
    }

    // MARK: Load authorization

    private static func tensorList(_ tensors: [(name: String, bytes: Data)]) -> Json {
        .array(
            tensors.map {
                .object([Json.Member("name", .string($0.name)), Json.Member("bytes", .string($0.bytes.base64EncodedString()))])
            })
    }

    /// The digest of a parameter set.
    public static func canonicalTensorDigest(_ tensors: [(name: String, bytes: Data)]) throws -> String {
        try Limits.text(load("canonicalTensorDigest", [("tensors", tensorList(tensors))])["digest"])
    }

    /// The identifier the parameters name themselves by.
    public static func deriveWeightIdentifier(_ tensorDigest: String) throws -> String {
        try Limits.text(load("deriveWeightIdentifier", [("tensorDigest", .string(tensorDigest))])["identifier"])
    }

    /// The identifier of a parameter set.
    public static func identifierFor(_ tensors: [(name: String, bytes: Data)]) throws -> String {
        try Limits.text(load("identifierFor", [("tensors", tensorList(tensors))])["identifier"])
    }

    /// The unsigned load authorization record. `envelope` is a JSON object.
    public static func loadAuthorization(
        weightIdentifier: String, envelope: String, decayLambda: Double, anchoredAt: Date? = nil,
        initialStanding: Double? = nil, conditions: [String: String]? = nil, parentIdentifier: String? = nil,
        runtimeClasses: [String]? = nil
    ) throws -> String {
        try record(
            load(
                "loadAuthorization",
                [
                    ("weightIdentifier", .string(weightIdentifier)), ("envelope", try Limits.parse(envelope)),
                    ("decayLambda", Limits.number(decayLambda)), ("anchoredAt", try Limits.time(anchoredAt)),
                    ("initialStanding", Limits.number(initialStanding)), ("conditions", Limits.map(conditions)),
                    ("parentIdentifier", Limits.string(parentIdentifier)),
                    ("runtimeClasses", Limits.list(runtimeClasses)),
                ]))
    }

    /// The digest endorsements of a load authorization bind to.
    public static func authorizationDigest(_ record: String) throws -> String {
        try Limits.text(load("authorizationDigest", [("record", try Limits.parse(record))])["digest"])
    }

    /// One holder's signed endorsement of a load authorization.
    public static func endorseAuthorization(
        _ holder: RecordSigner, record: String, now: Date? = nil
    ) throws -> String {
        try signed(
            holder,
            load(
                "endorseAuthorization",
                [
                    ("holder", .string(holder.did)), ("record", try Limits.parse(record)),
                    ("validFrom", try Limits.time(now)),
                ]), now: now)
    }

    /// A runtime's signed statement of its own class and setup. `configuration`
    /// is a JSON object.
    public static func runtimeAttestation(
        _ runtime: RecordSigner, runtimeClass: String, configuration: String, now: Date? = nil
    ) throws -> String {
        try signed(
            runtime,
            load(
                "runtimeAttestation",
                [
                    ("runtime", .string(runtime.did)), ("runtimeClass", .string(runtimeClass)),
                    ("configuration", try Limits.parse(configuration)), ("validFrom", try Limits.time(now)),
                ]), now: now)
    }

    /// The envelope in force at a standing, as JSON.
    public static func attenuateEnvelope(
        _ envelope: String, standing: Double, thresholds: [String: Double]? = nil
    ) throws -> String {
        try Limits.need(
            load(
                "attenuateEnvelope",
                [
                    ("envelope", try Limits.parse(envelope)), ("standing", Limits.number(standing)),
                    ("thresholds", Limits.numbers(thresholds)),
                ])["envelope"]
        ).text
    }

    /// Whether `derived` grants nothing that `authorized` does not.
    public static func isAttenuation(_ derived: String, authorized: String) throws -> Bool {
        try Limits.flag(
            load(
                "isAttenuation",
                [("derived", try Limits.parse(derived)), ("authorized", try Limits.parse(authorized))]
            )["attenuation"])
    }

    /// Whether these exact parameters may be loaded now, and under what
    /// envelope. Pass a later `at` to check parameters that stay loaded.
    public static func checkLoad(
        record: String, endorsements: [String], policy: QuorumPolicy, holderPublicKeys: [String: String],
        tensors: [(name: String, bytes: Data)], deploymentClass: String, at: Date? = nil,
        paceLambda: Double? = nil, thresholds: [String: Double]? = nil, runtimeClass: String? = nil
    ) throws -> LoadDecision {
        let answer = try load(
            "checkLoad",
            [
                ("record", try Limits.parse(record)), ("endorsements", try Limits.parseAll(endorsements)),
                ("policy", policy.json), ("holderPublicKeys", Limits.map(holderPublicKeys)),
                ("tensors", tensorList(tensors)), ("deploymentClass", .string(deploymentClass)),
                ("at", try Limits.time(at)), ("paceLambda", Limits.number(paceLambda)),
                ("thresholds", Limits.numbers(thresholds)), ("runtimeClass", Limits.string(runtimeClass)),
            ])
        return LoadDecision(
            admitted: try Limits.flag(answer["admitted"]), standing: try Limits.double(answer["standing"]),
            envelope: try Limits.need(answer["envelope"]).text, reasons: try Limits.reasons(answer))
    }

    // MARK: Device census

    private static func census(_ name: String, _ members: [(String, Json?)]) throws -> Json {
        try Limits.rule("pacing.census." + name, members)
    }

    private static func censusAnswer(_ answer: Json) throws -> CensusAnswer {
        let reasons = try Limits.reasons(answer)
        let value = try Limits.need(answer["census"])
        let made = value.isNull ? nil : try Census(value)
        guard (made == nil) != reasons.isEmpty else { throw Limits.noStep }
        return CensusAnswer(census: made, reasons: reasons)
    }

    /// The operator's signed record that a device joins its census. The
    /// hardware attestation (a JSON object) is carried as given. The device
    /// class is "accelerator" when nil.
    public static func enrollCensusDevice(
        _ operatorSigner: RecordSigner, deviceDid: String, deviceId: String, hardwareAttestation: String,
        deviceClass: String? = nil, now: Date? = nil
    ) throws -> String {
        try signed(
            operatorSigner,
            census(
                "enrollDevice",
                [
                    ("operator", .string(operatorSigner.did)), ("deviceDid", .string(deviceDid)),
                    ("deviceId", .string(deviceId)), ("deviceClass", Limits.string(deviceClass)),
                    ("hardwareAttestation", try Limits.parse(hardwareAttestation)),
                    ("validFrom", try Limits.time(now)),
                ]), now: now)
    }

    /// The operator's signed record of why a device does no work in a period.
    /// A census commitment digest ties it to that census.
    public static func decommissionCensusDevice(
        _ operatorSigner: RecordSigner, deviceDid: String, period: String, reason: String,
        censusCommitment: String? = nil, now: Date? = nil
    ) throws -> String {
        try signed(
            operatorSigner,
            census(
                "decommissionDevice",
                [
                    ("operator", .string(operatorSigner.did)), ("deviceDid", .string(deviceDid)),
                    ("period", .string(period)), ("reason", .string(reason)),
                    ("censusCommitment", Limits.string(censusCommitment)), ("validFrom", try Limits.time(now)),
                ]), now: now)
    }

    /// The census over enrollments the operator signed. `publicKeys` maps the
    /// operator's DID to its key.
    public static func buildCensus(
        _ operatorDid: String, enrollments: [String], publicKeys: [String: String]
    ) throws -> CensusAnswer {
        try censusAnswer(
            census(
                "buildCensus",
                [
                    ("operator", .string(operatorDid)), ("enrollments", try Limits.parseAll(enrollments)),
                    ("publicKeys", Limits.map(publicKeys)),
                ]))
    }

    /// The next period's census, from the last one and the signed changes.
    /// `priorEnrollments` are the records behind `prior`.
    public static func chainCensus(
        _ prior: Census, period: String, enrollments: [String], decommissions: [String],
        priorEnrollments: [String], publicKeys: [String: String]
    ) throws -> CensusAnswer {
        try censusAnswer(
            census(
                "chainCensus",
                [
                    ("prior", prior.json), ("period", .string(period)),
                    ("enrollments", try Limits.parseAll(enrollments)),
                    ("decommissions", try Limits.parseAll(decommissions)),
                    ("priorEnrollments", try Limits.parseAll(priorEnrollments)),
                    ("publicKeys", Limits.map(publicKeys)),
                ]))
    }

    /// The devices a set of enrollments names, in order.
    public static func censusDeviceDids(_ enrollments: [String]) throws -> [String] {
        try Limits.texts(
            census("censusDeviceDids", [("enrollments", try Limits.parseAll(enrollments))])["deviceDids"])
    }

    // MARK: Sealed amounts

    private static func sealed(_ name: String, _ members: [(String, Json?)]) throws -> Json {
        try Limits.rule("pacing.commit." + name, members)
    }

    /// Seal a number of units, below 2^53. With no blinding a fresh one is
    /// drawn. Keep the blinding secret: it opens the commitment.
    public static func commitMagnitude(_ magnitude: Int, blinding: String? = nil) throws -> MagnitudeCommitment {
        let answer = try sealed(
            "commit", [("magnitude", Limits.number(magnitude)), ("blinding", Limits.string(blinding))])
        return MagnitudeCommitment(
            commitment: try Limits.text(answer["commitment"]), blinding: try Limits.text(answer["blinding"]))
    }

    /// One commitment to the sum of the sealed amounts.
    public static func aggregateCommitments(_ commitments: [String]) throws -> String {
        try Limits.text(sealed("aggregate", [("commitments", Limits.list(commitments))])["commitment"])
    }

    /// The blinding that opens ``aggregateCommitments(_:)`` of the same records.
    public static func aggregateBlindings(_ blindings: [String]) throws -> String {
        try Limits.text(sealed("aggregateBlindings", [("blindings", Limits.list(blindings))])["blinding"])
    }

    /// Whether a magnitude and blinding open a commitment. `recordCount` is how
    /// many records were added up to make it.
    public static func verifyOpening(
        _ commitment: String, magnitude: Int, blinding: String, recordCount: Int = 1
    ) throws -> Bool {
        try Limits.flag(
            sealed(
                "verifyOpening",
                [
                    ("commitment", .string(commitment)), ("magnitude", Limits.number(magnitude)),
                    ("blinding", .string(blinding)), ("recordCount", Limits.number(recordCount)),
                ])["valid"])
    }
}

/// What ``PaceKeeper/accept(_:at:scope:)`` answered. A refusal never means "use
/// your default rate": keep the last pace you had, or the stricter of that and
/// your rate for a stale pace.
public struct PaceAcceptance: Sendable, Equatable {
    public let allowed: Bool
    public let reasons: [String]
    /// The pace in force, as JSON, or nil.
    public let pace: String?
    /// The pace the store holds, as far as this answer knows, or nil.
    public let storedPace: String?
    public let changed: Bool
    /// Why each candidate was not taken, in the order given.
    public let candidates: [[String]]
}

/// Keeps the pace in force in a store, so that an older or slower pace never
/// comes back, not even after a restart.
public struct PaceKeeper {
    private let policy: QuorumPolicy
    private let holderPublicKeys: [String: String]
    private let store: LimitStore
    private let floorEpoch: Int?
    private let newKeeper: Bool

    /// When nothing is stored yet, say where this keeper starts: `floorEpoch`,
    /// the epoch the old keeper last accepted, or `newKeeper: true` for one that
    /// never had a pace.
    public init(
        _ policy: QuorumPolicy, holderPublicKeys: [String: String], store: LimitStore? = nil,
        floorEpoch: Int? = nil, newKeeper: Bool = false
    ) {
        self.policy = policy
        self.holderPublicKeys = holderPublicKeys
        self.store = store ?? MemoryLimitStore.shared
        self.floorEpoch = floorEpoch
        self.newKeeper = newKeeper
    }

    /// Check each candidate, the JSON text of `{"record", "endorsements"}` as you
    /// received it, and keep the one in force.
    public func accept(_ candidates: [String], at: Date? = nil, scope: [String]? = nil) throws -> PaceAcceptance {
        let answer = try Limits.run(
            store, "pacing.pace.accept",
            [
                ("policy", policy.json), ("holderPublicKeys", Limits.map(holderPublicKeys)),
                ("candidates", .array(candidates.map(Json.string))), ("at", try Limits.time(at)),
                ("scope", Limits.list(scope)), ("floorEpoch", Limits.number(floorEpoch)),
                ("newKeeper", newKeeper ? .bool(true) : nil),
            ])
        func pace(_ name: String) -> String? {
            answer[name].flatMap { $0.isNull ? nil : $0.text }
        }
        guard case .array(let each)? = answer["candidates"] else { throw Limits.noStep }
        return PaceAcceptance(
            allowed: try Limits.allowed(answer), reasons: try Limits.reasons(answer), pace: pace("pace"),
            storedPace: pace("storedPace"), changed: try Limits.flag(answer["changed"]),
            candidates: try each.map { try Limits.texts($0) })
    }
}
