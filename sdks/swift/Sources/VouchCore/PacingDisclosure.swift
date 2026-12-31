import Foundation

// Two sided disclosure rounds: everyone commits before anyone shows a value.
// Records and lists of records are JSON text. The Rust core holds every rule,
// and anything that cannot be decided is thrown, which means refuse.
// New in 5.0.0.

/// Two sided disclosure rounds: everyone commits before anyone shows a value.
public enum PacingDisclosure {
    /// The signed terms of a round, fixed before any commitment.
    public static func openDisclosureRound(
        _ convenor: RecordSigner, roundId: String, participants: [String], schema: String, closingIndex: Int, revealIndex: Int, predicate: String, mode: String? = nil, referenceValue: Double? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("disclosure.openRound", [
                ("convenor", .string(convenor.did)),
                ("roundId", .string(roundId)),
                ("participants", Limits.list(participants)),
                ("schema", try Limits.parse(schema)),
                ("closingIndex", Limits.number(closingIndex)),
                ("revealIndex", Limits.number(revealIndex)),
                ("predicate", .string(predicate)),
                ("mode", Limits.string(mode)),
                ("referenceValue", try PacingCall.number(referenceValue)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(convenor, now: made, postQuantum: postQuantum)
    }

    /// The digest commitments bind to.
    public static func descriptorDigest(descriptor: String) throws -> String {
        return try PacingCall("disclosure.descriptorDigest", [
                ("descriptor", try Limits.parse(descriptor)),
            ])
        .text("digest")
    }

    /// The value a blinded commitment covers.
    public static func measurementCommitmentPayload(
        round: String, participant: String, descriptor: String, value: Double
    ) throws -> String {
        return try PacingCall("disclosure.commitmentPayload", [
                ("round", .string(round)),
                ("participant", .string(participant)),
                ("descriptor", .string(descriptor)),
                ("value", try PacingCall.number(value)),
            ])
        .json("payload")
    }

    /// A signed blinded commitment to a measurement.
    public static func commitMeasurement(
        _ participant: RecordSigner, descriptor: String, value: Double, blinding: String, logIndex: Int? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("disclosure.commitMeasurement", [
                ("participant", .string(participant.did)),
                ("descriptor", try Limits.parse(descriptor)),
                ("value", try PacingCall.number(value)),
                ("blinding", .string(blinding)),
                ("logIndex", Limits.number(logIndex)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(participant, now: made, postQuantum: postQuantum)
    }

    /// The signed value and blinding, after the round has closed.
    public static func revealMeasurement(
        _ participant: RecordSigner, descriptor: String, value: Double, blinding: String, logIndex: Int? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("disclosure.revealMeasurement", [
                ("participant", .string(participant.did)),
                ("descriptor", try Limits.parse(descriptor)),
                ("value", try PacingCall.number(value)),
                ("blinding", .string(blinding)),
                ("logIndex", Limits.number(logIndex)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(participant, now: made, postQuantum: postQuantum)
    }

    /// Whether the log has passed the closing index.
    public static func disclosureRoundClosed(descriptor: String, logSize: Int) throws -> Bool {
        return try PacingCall("disclosure.isClosed", [
                ("descriptor", try Limits.parse(descriptor)),
                ("logSize", Limits.number(logSize)),
            ])
        .flag("closed")
    }

    /// The round's state from the published commitments and reveals.
    public static func collectDisclosureRound(
        descriptor: String, commitments: [String], reveals: [String], participantPublicKeys: [String: String], convenorPublicKey: String, logSize: Int? = nil, log: String? = nil, evidence: String? = nil, allowAssertedOrdering: Bool? = nil, postQuantumJson: String? = nil
    ) throws -> String {
        return try PacingCall("disclosure.collectRound", proofs: postQuantumJson, [
                ("descriptor", try Limits.parse(descriptor)),
                ("commitments", try Limits.parseAll(commitments)),
                ("reveals", try Limits.parseAll(reveals)),
                ("participantPublicKeys", Limits.map(participantPublicKeys)),
                ("convenorPublicKey", .string(convenorPublicKey)),
                ("logSize", Limits.number(logSize)),
                ("log", try Limits.parse(log)),
                ("evidence", try Limits.parse(evidence)),
                ("allowAssertedOrdering", allowAssertedOrdering.map(Json.bool)),
            ])
        .object(["roundId", "committed", "revealed", "states", "reasons", "ordering", "nonCommitters", "unrevealed", "disqualified"])
    }

    /// The signed closure of a round, naming who did not commit.
    public static func disclosureClosureRecord(
        _ signer: RecordSigner, descriptor: String, state: String, logSize: Int, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("disclosure.closureRecord", [
                ("signer", .string(signer.did)),
                ("descriptor", try Limits.parse(descriptor)),
                ("state", try Limits.parse(state)),
                ("logSize", Limits.number(logSize)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(signer, now: made, postQuantum: postQuantum)
    }

    /// The comparison the descriptor fixed, over the revealed values.
    public static func evaluateDisclosurePredicate(
        descriptor: String, state: String, threshold: Double? = nil
    ) throws -> String {
        return try PacingCall("disclosure.evaluatePredicate", [
                ("descriptor", try Limits.parse(descriptor)),
                ("state", try Limits.parse(state)),
                ("threshold", try PacingCall.number(threshold)),
            ])
        .json("evaluation")
    }

    /// The absolute value behind an ordinal difference, as a JSON number.
    public static func absoluteFromOrdinal(descriptor: String, difference: Double) throws -> Double {
        return try PacingCall("disclosure.absoluteFromOrdinal", [
                ("descriptor", try Limits.parse(descriptor)),
                ("difference", try PacingCall.number(difference)),
            ])
        .number("value")
    }
}
