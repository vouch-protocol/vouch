import Foundation

// Red lines fixed and published before anything is measured against them.
// Records and lists of records are JSON text. The Rust core holds every rule,
// and anything that cannot be decided is thrown, which means refuse.
// New in 5.0.0.

/// Red lines fixed and published before anything is measured against them.
public enum PacingRedline {
    /// A red line in its fixed form, checked.
    public static func redlineThreshold(threshold: String) throws -> String {
        return try PacingCall("redline.threshold", [
                ("threshold", try Limits.parse(threshold)),
            ])
        .json("threshold")
    }

    /// A red line rebuilt from its fixed form.
    public static func redlineThresholdFromValue(value: String) throws -> String {
        return try PacingCall("redline.thresholdFromDict", [
                ("value", try Limits.parse(value)),
            ])
        .json("threshold")
    }

    /// Whether a measurement crosses a red line.
    public static func thresholdCrossed(threshold: String, measured: Double) throws -> Bool {
        return try PacingCall("redline.crossed", [
                ("threshold", try Limits.parse(threshold)),
                ("measured", try PacingCall.number(measured)),
            ])
        .flag("crossed")
    }

    /// A set of red lines with a fresh blinding for each. Keep the blindings secret.
    public static func commitRedlinePolicy(
        thresholds: [String], blindings: [String: String]? = nil
    ) throws -> String {
        return try PacingCall("redline.commitPolicy", [
                ("thresholds", try Limits.parseAll(thresholds)),
                ("blindings", Limits.map(blindings)),
            ])
        .json("policy")
    }

    /// The names, leaves and root of a policy.
    public static func redlinePolicyRoot(policy: String) throws -> String {
        return try PacingCall("redline.policyRoot", [
                ("policy", try Limits.parse(policy)),
            ])
        .object(["names", "leaves", "root", "cardinality"])
    }

    /// Open one red line and leave the rest closed.
    public static func openThreshold(policy: String, name: String) throws -> String {
        return try PacingCall("redline.openThreshold", [
                ("policy", try Limits.parse(policy)),
                ("name", .string(name)),
            ])
        .json("reveal")
    }

    /// Why an opened red line does not match the published policy; empty when it does.
    public static func verifyOpenedThreshold(
        reveal: String, policy: String, operatorPublicKey: String, postQuantumJson: String? = nil
    ) throws -> [String] {
        return try PacingCall("redline.verifyOpen", proofs: postQuantumJson, [
                ("reveal", try Limits.parse(reveal)),
                ("policy", try Limits.parse(policy)),
                ("operatorPublicKey", .string(operatorPublicKey)),
            ])
        .texts("reasons")
    }

    /// The signed commitment to a policy, showing no red line.
    public static func publishRedlinePolicy(
        _ operatorSigner: RecordSigner, policy: String, logIndex: Int? = nil, supersedes: String? = nil, supersedesIndex: Int? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("redline.publishPolicy", [
                ("operator", .string(operatorSigner.did)),
                ("policy", try Limits.parse(policy)),
                ("logIndex", Limits.number(logIndex)),
                ("supersedes", Limits.string(supersedes)),
                ("supersedesIndex", Limits.number(supersedesIndex)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(operatorSigner, now: made, postQuantum: postQuantum)
    }

    /// An evaluator's signed measurement.
    public static func measurementRecord(
        _ evaluator: RecordSigner, measurement: String, value: Double, subjectOfMeasurement: String, logIndex: Int? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("redline.measurementRecord", [
                ("evaluator", .string(evaluator.did)),
                ("measurement", .string(measurement)),
                ("value", try PacingCall.number(value)),
                ("subjectOfMeasurement", .string(subjectOfMeasurement)),
                ("logIndex", Limits.number(logIndex)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(evaluator, now: made, postQuantum: postQuantum)
    }

    /// Whether the policy was fixed before the measurement.
    public static func checkRedlineOrdering(
        policy: String, measurement: String, operatorPublicKey: String?, evaluatorPublicKey: String, operatorPublicKeys: [String?]? = nil, operatorDid: String? = nil, log: String? = nil, logEntries: [String]? = nil, digestEntries: [Int]? = nil, policyHistory: [String]? = nil, allowAssertedOrdering: Bool? = nil, postQuantumJson: String? = nil
    ) throws -> String {
        return try PacingCall("redline.checkOrdering", proofs: postQuantumJson, [
                ("policy", try Limits.parse(policy)),
                ("measurement", try Limits.parse(measurement)),
                ("operatorPublicKey", Limits.string(operatorPublicKey)),
                ("evaluatorPublicKey", .string(evaluatorPublicKey)),
                ("operatorPublicKeys", PacingCall.nullable(operatorPublicKeys)),
                ("operatorDid", Limits.string(operatorDid)),
                ("log", try Limits.parse(log)),
                ("logEntries", try logEntries.map(Limits.parseAll)),
                ("digestEntries", PacingCall.wholes(digestEntries)),
                ("policyHistory", try policyHistory.map(Limits.parseAll)),
                ("allowAssertedOrdering", allowAssertedOrdering.map(Json.bool)),
            ])
        .object(["reasons", "ordering"])
    }

    /// Check the versions of a policy, oldest first.
    public static func verifyPolicyAmendments(
        credentials: [String], operatorPublicKey: String, log: String? = nil, evidence: String? = nil, allowAssertedOrdering: Bool? = nil, postQuantumJson: String? = nil
    ) throws -> String {
        return try PacingCall("redline.verifyAmendmentChain", proofs: postQuantumJson, [
                ("credentials", try Limits.parseAll(credentials)),
                ("operatorPublicKey", .string(operatorPublicKey)),
                ("log", try Limits.parse(log)),
                ("evidence", try Limits.parse(evidence)),
                ("allowAssertedOrdering", allowAssertedOrdering.map(Json.bool)),
            ])
        .object(["reasons", "ordering"])
    }
}
