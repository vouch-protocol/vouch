import Foundation

// Oversight work counted against the computing it watches over.
// Records and lists of records are JSON text. The Rust core holds every rule,
// and anything that cannot be decided is thrown, which means refuse.
// New in 5.0.0.

/// Oversight work counted against the computing it watches over.
public enum PacingOversight {
    /// The ledger key of one receipt.
    public static func oversightReceiptKey(performer: String, nonce: String) throws -> String {
        return try PacingCall("oversight.receiptKey", [
                ("performer", .string(performer)),
                ("nonce", .string(nonce)),
            ])
        .text("key")
    }

    /// A signed receipt for oversight work on named artifacts.
    public static func oversightReceipt(
        _ performer: RecordSigner, workClass: String, measure: Double, period: String, artifactDigests: [String], nonce: String, independence: String? = nil, unit: String? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("oversight.oversightReceipt", [
                ("performer", .string(performer.did)),
                ("workClass", .string(workClass)),
                ("measure", try PacingCall.number(measure)),
                ("period", .string(period)),
                ("artifactDigests", Limits.list(artifactDigests)),
                ("nonce", .string(nonce)),
                ("independence", Limits.string(independence)),
                ("unit", Limits.string(unit)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(performer, now: made, postQuantum: postQuantum)
    }

    /// A ledger with a receipt's measure made available.
    public static func registerOversightMeasure(
        ledger: String? = nil, key: String, measure: Double
    ) throws -> String {
        return try PacingCall("oversight.register", [
                ("ledger", try Limits.parse(ledger)),
                ("key", .string(key)),
                ("measure", try PacingCall.number(measure)),
            ])
        .json("ledger")
    }

    /// What is still unspent of a receipt.
    public static func availableOversight(
        ledger: String? = nil, key: String, measure: Double
    ) throws -> Double {
        return try PacingCall("oversight.available", [
                ("ledger", try Limits.parse(ledger)),
                ("key", .string(key)),
                ("measure", try PacingCall.number(measure)),
            ])
        .number("available")
    }

    /// A ledger with part of a receipt's measure spent.
    public static func spendOversight(ledger: String? = nil, key: String, amount: Double) throws -> String {
        return try PacingCall("oversight.spend", [
                ("ledger", try Limits.parse(ledger)),
                ("key", .string(key)),
                ("amount", try PacingCall.number(amount)),
            ])
        .json("ledger")
    }

    /// The weighted oversight bound to a step's own artifacts.
    public static func accumulateOversight(
        receipts: [String], stepArtifacts: [String], period: String, publicKeys: [String: String], ledger: String? = nil, classWeights: [String: Double]? = nil, independenceWeights: [String: Double]? = nil, postQuantumJson: String? = nil
    ) throws -> String {
        return try PacingCall("oversight.accumulate", proofs: postQuantumJson, [
                ("receipts", try Limits.parseAll(receipts)),
                ("stepArtifacts", Limits.list(stepArtifacts)),
                ("period", .string(period)),
                ("publicKeys", Limits.map(publicKeys)),
                ("ledger", try Limits.parse(ledger)),
                ("classWeights", try PacingCall.numbers(classWeights)),
                ("independenceWeights", try PacingCall.numbers(independenceWeights)),
            ])
        .object(["accumulation", "ledger"])
    }

    /// Why there is too little oversight; empty when there is enough.
    public static func checkOversightRatio(
        computeMeasure: Double, accumulation: String, ratio: Double, classFloors: [String: Double]? = nil
    ) throws -> [String] {
        return try PacingCall("oversight.checkRatio", [
                ("computeMeasure", try PacingCall.number(computeMeasure)),
                ("accumulation", try Limits.parse(accumulation)),
                ("ratio", try PacingCall.number(ratio)),
                ("classFloors", try PacingCall.numbers(classFloors)),
            ])
        .texts("reasons")
    }

    /// A step's signed authorization and the ledger to keep after it.
    public static func authorizeOversightStep(
        _ operatorSigner: RecordSigner, stepId: String, computeMeasure: Double, accumulation: String, ratio: Double, ledger: String, policyReference: String? = nil, classFloors: [String: Double]? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("oversight.authorizeStep", [
                ("operator", .string(operatorSigner.did)),
                ("stepId", .string(stepId)),
                ("computeMeasure", try PacingCall.number(computeMeasure)),
                ("accumulation", try Limits.parse(accumulation)),
                ("ratio", try PacingCall.number(ratio)),
                ("ledger", try Limits.parse(ledger)),
                ("policyReference", Limits.string(policyReference)),
                ("classFloors", try PacingCall.numbers(classFloors)),
                ("validFrom", try Limits.time(made)),
            ])
        .signedMember(
            operatorSigner, now: made, postQuantum: postQuantum, "credential", mayBeNull: false, ["credential", "ledger"])
    }

    /// Why a published authorization does not hold; empty when it does.
    public static func verifyOversightAuthorization(
        authorization: String, publicKey: String, expectedRatio: Double? = nil, expectedStep: String? = nil, postQuantumJson: String? = nil
    ) throws -> [String] {
        return try PacingCall("oversight.verifyAuthorization", proofs: postQuantumJson, [
                ("authorization", try Limits.parse(authorization)),
                ("publicKey", .string(publicKey)),
                ("expectedRatio", try PacingCall.number(expectedRatio)),
                ("expectedStep", Limits.string(expectedStep)),
            ])
        .texts("reasons")
    }

    /// The nonces a set of receipts carries, in order.
    public static func receiptNonces(receipts: [String]) throws -> [String] {
        return try PacingCall("oversight.receiptNonces", [
                ("receipts", try Limits.parseAll(receipts)),
            ])
        .texts("nonces")
    }
}
