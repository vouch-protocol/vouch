import Foundation

// Two books for computing: what was allowed and what was used.
// Records and lists of records are JSON text. The Rust core holds every rule,
// and anything that cannot be decided is thrown, which means refuse.
// New in 5.0.0.

/// Two books for computing: what was allowed and what was used.
public enum PacingCustody {
    /// A signed authority to admit work for a period.
    public static func computeMandate(
        _ issuer: RecordSigner, operatorDid: String, period: String, envelope: Int, perWorkloadCeiling: Int? = nil, providerEnvelopes: [String: Int]? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("custody.computeMandate", [
                ("issuer", .string(issuer.did)),
                ("operator", .string(operatorDid)),
                ("period", .string(period)),
                ("envelope", Limits.number(envelope)),
                ("perWorkloadCeiling", Limits.number(perWorkloadCeiling)),
                ("providerEnvelopes", PacingCall.wholes(providerEnvelopes)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(issuer, now: made, postQuantum: postQuantum)
    }

    /// The mandate's identifier.
    public static func mandateId(mandate: String) throws -> String {
        return try PacingCall("custody.mandateId", [
                ("mandate", try Limits.parse(mandate)),
            ])
        .text("mandateId")
    }

    /// A provider's signed receipt for admitted work.
    public static func allocationReceipt(
        _ provider: RecordSigner, mandate: String, workloadId: String, period: String, magnitude: Int, magnitudeCommitment: String? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("custody.allocationReceipt", [
                ("signerDid", .string(provider.did)),
                ("mandate", try Limits.parse(mandate)),
                ("workloadId", .string(workloadId)),
                ("period", .string(period)),
                ("magnitude", Limits.number(magnitude)),
                ("magnitudeCommitment", Limits.string(magnitudeCommitment)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(provider, now: made, postQuantum: postQuantum)
    }

    /// A provider's limit under a mandate, or why it has none.
    public static func admissionLimit(
        mandate: String, mandatePublicKey: String, providerDid: String, tally: Int? = nil, admitted: [String: Int]? = nil, postQuantumJson: String? = nil
    ) throws -> String {
        return try PacingCall("custody.admissionLimit", proofs: postQuantumJson, [
                ("mandate", try Limits.parse(mandate)),
                ("mandatePublicKey", .string(mandatePublicKey)),
                ("providerDid", .string(providerDid)),
                ("tally", Limits.number(tally)),
                ("admitted", PacingCall.wholes(admitted)),
            ])
        .object(["limit", "reason", "envelope", "ceiling"])
    }

    /// Admit work and sign its receipt, or say why not. Keep the new tally and admitted.
    public static func admitWorkload(
        _ provider: RecordSigner, mandate: String, mandatePublicKey: String, providerDid: String, workloadId: String, period: String, magnitude: Int, tally: Int? = nil, admitted: [String: Int]? = nil, now: Date? = nil, postQuantumJson: String? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("custody.admit", proofs: postQuantumJson, [
                ("signerDid", .string(provider.did)),
                ("mandate", try Limits.parse(mandate)),
                ("mandatePublicKey", .string(mandatePublicKey)),
                ("providerDid", .string(providerDid)),
                ("workloadId", .string(workloadId)),
                ("period", .string(period)),
                ("magnitude", Limits.number(magnitude)),
                ("tally", Limits.number(tally)),
                ("admitted", PacingCall.wholes(admitted)),
                ("validFrom", try Limits.time(made)),
            ])
        .signedMember(
            provider, now: made, postQuantum: postQuantum, "receipt", mayBeNull: true, ["receipt", "reason", "tally", "admitted"])
    }

    /// The operator's signed account of a period.
    public static func declaredComputeLedger(
        _ operatorSigner: RecordSigner, period: String, entries: [String], mandate: String? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("custody.declaredLedger", [
                ("operator", .string(operatorSigner.did)),
                ("period", .string(period)),
                ("entries", try Limits.parseAll(entries)),
                ("mandate", try Limits.parse(mandate)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(operatorSigner, now: made, postQuantum: postQuantum)
    }

    /// Where the operator's ledger and the receipts part, as a JSON list.
    public static func reconcileCompute(
        ledger: String, receipts: [String], operatorPublicKey: String, providerPublicKeys: [String: String], mandate: String? = nil, mandatePublicKey: String? = nil, tolerance: Int? = nil, postQuantumJson: String? = nil
    ) throws -> String {
        return try PacingCall("custody.reconcile", proofs: postQuantumJson, [
                ("ledger", try Limits.parse(ledger)),
                ("receipts", try Limits.parseAll(receipts)),
                ("operatorPublicKey", .string(operatorPublicKey)),
                ("providerPublicKeys", Limits.map(providerPublicKeys)),
                ("mandate", try Limits.parse(mandate)),
                ("mandatePublicKey", Limits.string(mandatePublicKey)),
                ("tolerance", Limits.number(tolerance)),
            ])
        .jsonList("divergences")
    }

    /// A provider's signed total for one party.
    public static func providerAggregate(
        _ provider: RecordSigner, counterparty: String, period: String, totalMagnitude: Int, workloadCount: Int? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("custody.providerAggregate", [
                ("signerDid", .string(provider.did)),
                ("counterparty", .string(counterparty)),
                ("period", .string(period)),
                ("totalMagnitude", Limits.number(totalMagnitude)),
                ("workloadCount", Limits.number(workloadCount)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(provider, now: made, postQuantum: postQuantum)
    }
}
