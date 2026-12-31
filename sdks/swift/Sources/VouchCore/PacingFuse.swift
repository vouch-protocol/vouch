import Foundation

// Waiting times that can be checked by working them out again.
// Records and lists of records are JSON text. The Rust core holds every rule,
// and anything that cannot be decided is thrown, which means refuse.
// New in 5.0.0.

/// Waiting times that can be checked by working them out again.
public enum PacingFuse {
    /// The hashes a capability step of this size needs.
    public static func requiredDelaySteps(increment: Double, parameters: String? = nil) throws -> Int {
        return try PacingCall("fuse.requiredSteps", [
                ("increment", try PacingCall.number(increment)),
                ("parameters", try Limits.parse(parameters)),
            ])
        .whole("steps")
    }

    /// The seed a delay starts from.
    public static func deriveDelaySeed(logRoot: String, registrationDigest: String) throws -> String {
        return try PacingCall("fuse.deriveSeed", [
                ("logRoot", .string(logRoot)),
                ("registrationDigest", .string(registrationDigest)),
            ])
        .text("seed")
    }

    /// Run the delay and give its proof.
    public static func evaluateDelay(
        seed: String, steps: Int, checkpointInterval: Int? = nil
    ) throws -> String {
        return try PacingCall("fuse.evaluate", [
                ("seed", .string(seed)),
                ("steps", Limits.number(steps)),
                ("checkpointInterval", Limits.number(checkpointInterval)),
            ])
        .json("proof")
    }

    /// Whether a delay proof holds for a seed and a number of steps.
    public static func verifyDelay(seed: String, steps: Int, proof: String) throws -> Bool {
        return try PacingCall("fuse.verify", [
                ("seed", .string(seed)),
                ("steps", Limits.number(steps)),
                ("proof", try Limits.parse(proof)),
            ])
        .flag("valid")
    }

    /// Run the required delay and sign the advancement.
    public static func advancementCredential(
        _ operatorSigner: RecordSigner, stepId: String, increment: Double, referencePoint: Double, measurement: Double, logRoot: String, registrationDigest: String, parameters: String? = nil, checkpointInterval: Int? = nil, deploymentClass: String? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("fuse.advancementCredential", [
                ("operator", .string(operatorSigner.did)),
                ("stepId", .string(stepId)),
                ("increment", try PacingCall.number(increment)),
                ("referencePoint", try PacingCall.number(referencePoint)),
                ("measurement", try PacingCall.number(measurement)),
                ("logRoot", .string(logRoot)),
                ("registrationDigest", .string(registrationDigest)),
                ("parameters", try Limits.parse(parameters)),
                ("checkpointInterval", Limits.number(checkpointInterval)),
                ("deploymentClass", Limits.string(deploymentClass)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(operatorSigner, now: made, postQuantum: postQuantum)
    }

    /// Why an advancement may not go ahead; empty when it may.
    public static func checkAdvancement(
        credential: String, operatorPublicKey: String, logRoot: String, registrationDigest: String, parameters: String? = nil, expectedIncrement: Double? = nil, maxCheckpointInterval: Double? = nil, postQuantumJson: String? = nil
    ) throws -> [String] {
        return try PacingCall("fuse.checkAdvancement", proofs: postQuantumJson, [
                ("credential", try Limits.parse(credential)),
                ("operatorPublicKey", .string(operatorPublicKey)),
                ("logRoot", .string(logRoot)),
                ("registrationDigest", .string(registrationDigest)),
                ("parameters", try Limits.parse(parameters)),
                ("expectedIncrement", try PacingCall.number(expectedIncrement)),
                ("maxCheckpointInterval", try PacingCall.number(maxCheckpointInterval)),
            ])
        .texts("reasons")
    }

    /// The deployment classes unlocked by the steps run so far.
    public static func stageUnlock(cumulativeSteps: Double, stages: [String]) throws -> [String] {
        return try PacingCall("fuse.stageUnlock", [
                ("cumulativeSteps", try PacingCall.number(cumulativeSteps)),
                ("stages", try Limits.parseAll(stages)),
            ])
        .texts("unlocked")
    }
}
