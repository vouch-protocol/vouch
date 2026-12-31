import Foundation

// Steps registered before they begin, with a window in which to object.
// Records and lists of records are JSON text. The Rust core holds every rule,
// and anything that cannot be decided is thrown, which means refuse.
// New in 5.0.0.

/// Steps registered before they begin, with a window in which to object.
public enum PacingPrereg {
    /// The digest that fixes a step's configuration.
    public static func configurationDigest(configuration: String) throws -> String {
        return try PacingCall("prereg.configurationDigest", [
                ("configuration", try Limits.parse(configuration)),
            ])
        .text("digest")
    }

    /// The digest that fixes a step's evaluation plan.
    public static func evaluationPlanDigest(evaluationPlan: String) throws -> String {
        return try PacingCall("prereg.evaluationPlanDigest", [
                ("evaluationPlan", try Limits.parse(evaluationPlan)),
            ])
        .text("digest")
    }

    /// The digest later records bind to.
    public static func stepRegistrationDigest(registration: String) throws -> String {
        return try PacingCall("prereg.registrationDigest", [
                ("registration", try Limits.parse(registration)),
            ])
        .text("digest")
    }

    /// A signed registration of a step before it begins. The window opens at opensAt, or now.
    public static func registerStep(
        _ operatorSigner: RecordSigner, stepId: String, configuration: String, evaluationPlan: String, minSeconds: Int, objectionAuthorities: [String], opensAt: Date? = nil, supersedes: String? = nil, logReference: String? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = Date()
        return try PacingCall("prereg.registerStep", [
                ("operator", .string(operatorSigner.did)),
                ("stepId", .string(stepId)),
                ("configuration", try Limits.parse(configuration)),
                ("evaluationPlan", try Limits.parse(evaluationPlan)),
                ("minSeconds", Limits.number(minSeconds)),
                ("objectionAuthorities", Limits.list(objectionAuthorities)),
                ("opensAt", try Limits.time(opensAt)),
                ("supersedes", Limits.string(supersedes)),
                ("logReference", try Limits.parse(logReference)),
            ])
        .signed(operatorSigner, now: made, postQuantum: postQuantum)
    }

    /// A signed objection to a registered step.
    public static func objectToStep(
        _ objector: RecordSigner, registration: String, reasonCode: String, statement: String? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("prereg.objectToStep", [
                ("objector", .string(objector.did)),
                ("registration", try Limits.parse(registration)),
                ("reasonCode", .string(reasonCode)),
                ("statement", Limits.string(statement)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(objector, now: made, postQuantum: postQuantum)
    }

    /// The signed execution record, once the window has closed.
    public static func issueExecution(
        _ operatorSigner: RecordSigner, registration: String, logIndex: Int? = nil, logTreeSize: Double? = nil, inclusionProof: [String]? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("prereg.issueExecution", [
                ("operator", .string(operatorSigner.did)),
                ("registration", try Limits.parse(registration)),
                ("logIndex", Limits.number(logIndex)),
                ("logTreeSize", try PacingCall.number(logTreeSize)),
                ("inclusionProof", Limits.list(inclusionProof)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(operatorSigner, now: made, postQuantum: postQuantum)
    }

    /// When the window closes by the registration's own dates.
    public static func objectionWindowClosesAt(registration: String) throws -> String {
        return try PacingCall("prereg.windowClosesAt", [
                ("registration", try Limits.parse(registration)),
            ])
        .text("closesAt")
    }

    /// Whether a step may run, and on what basis.
    public static func decideStepAdmission(
        execution: String, registration: String, submittedConfiguration: String, operatorPublicKey: String?, objections: [String]? = nil, objectionPublicKeys: [String: String]? = nil, now: Date? = nil, supersededBy: String? = nil, log: String? = nil, registrationEvidence: String? = nil, firstSeen: Date? = nil, minWindowSeconds: Int? = nil, allowAssertedOrdering: Bool? = nil, postQuantumJson: String? = nil
    ) throws -> String {
        return try PacingCall("prereg.decideAdmission", proofs: postQuantumJson, [
                ("execution", try Limits.parse(execution)),
                ("registration", try Limits.parse(registration)),
                ("submittedConfiguration", try Limits.parse(submittedConfiguration)),
                ("operatorPublicKey", Limits.string(operatorPublicKey)),
                ("objections", try objections.map(Limits.parseAll)),
                ("objectionPublicKeys", Limits.map(objectionPublicKeys)),
                ("now", try Limits.time(now)),
                ("supersededBy", Limits.string(supersededBy)),
                ("log", try Limits.parse(log)),
                ("registrationEvidence", try Limits.parse(registrationEvidence)),
                ("firstSeen", try firstSeen.map { try Limits.time($0) }),
                ("minWindowSeconds", Limits.number(minWindowSeconds)),
                ("allowAssertedOrdering", allowAssertedOrdering.map(Json.bool)),
            ])
        .object(["admitted", "reason", "ordering", "windowOpensAt", "windowClosesAt"])
    }

    /// A step's signed results, bound to its evaluation plan.
    public static func publishStepResults(
        _ operatorSigner: RecordSigner, registration: String, results: String, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("prereg.publishResults", [
                ("operator", .string(operatorSigner.did)),
                ("registration", try Limits.parse(registration)),
                ("results", try Limits.parse(results)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(operatorSigner, now: made, postQuantum: postQuantum)
    }

    /// Where results part from the committed plan; empty when they do not.
    public static func checkStepResults(
        results: String, registration: String, operatorPublicKey: String, postQuantumJson: String? = nil
    ) throws -> [String] {
        return try PacingCall("prereg.checkResults", proofs: postQuantumJson, [
                ("results", try Limits.parse(results)),
                ("registration", try Limits.parse(registration)),
                ("operatorPublicKey", .string(operatorPublicKey)),
            ])
        .texts("divergences")
    }
}
