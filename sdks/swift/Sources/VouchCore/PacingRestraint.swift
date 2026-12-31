import Foundation

// Proof that work stayed under a ceiling and a quota.
// Records and lists of records are JSON text. The Rust core holds every rule,
// and anything that cannot be decided is thrown, which means refuse.
// New in 5.0.0.

/// Proof that work stayed under a ceiling and a quota.
public enum PacingRestraint {
    /// The blinded handle of a workload.
    public static func workloadCommitment(workloadId: String, salt: String) throws -> String {
        return try PacingCall("restraint.workloadCommitment", [
                ("workloadId", .string(workloadId)),
                ("salt", .string(salt)),
            ])
        .text("workload")
    }

    /// A device's signed work record and the blinding to keep.
    public static func workRecord(
        _ device: RecordSigner, censusCommitment: String, period: String, workload: String, magnitude: Int, blinding: String? = nil, chainCommitment: String? = nil, chainReveal: String? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("restraint.workRecord", [
                ("device", .string(device.did)),
                ("censusCommitment", .string(censusCommitment)),
                ("period", .string(period)),
                ("workload", .string(workload)),
                ("magnitude", Limits.number(magnitude)),
                ("blinding", Limits.string(blinding)),
                ("chainCommitment", Limits.string(chainCommitment)),
                ("chainReveal", Limits.string(chainReveal)),
                ("validFrom", try Limits.time(made)),
            ])
        .signedMember(
            device, now: made, postQuantum: postQuantum, "credential", mayBeNull: false, ["credential", "blinding"])
    }

    /// Everything a period's records show.
    public static func periodAccounting(
        census: String, period: String, records: [String]? = nil, absences: [String]? = nil, priorCommitments: [String: String]? = nil, log: String? = nil, logEntries: [String]? = nil, digestEntries: [Int]? = nil, devicePublicKeys: [String: String]? = nil, operatorPublicKey: String? = nil, postQuantumJson: String? = nil
    ) throws -> String {
        return try PacingCall("restraint.periodAccounting", proofs: postQuantumJson, [
                ("census", try Limits.parse(census)),
                ("period", .string(period)),
                ("records", try records.map(Limits.parseAll)),
                ("absences", try absences.map(Limits.parseAll)),
                ("priorCommitments", Limits.map(priorCommitments)),
                ("log", try Limits.parse(log)),
                ("logEntries", try logEntries.map(Limits.parseAll)),
                ("digestEntries", PacingCall.wholes(digestEntries)),
                ("devicePublicKeys", Limits.map(devicePublicKeys)),
                ("operatorPublicKey", Limits.string(operatorPublicKey)),
            ])
        .object(["admitted", "records", "absences", "reasons", "completenessReasons", "brokenContinuity", "periodRoot", "workloadAggregates", "workloadRecordCounts", "totalCommitment", "totalRecordCount", "firstRecordIndex", "lastRecordIndex"])
    }

    /// A fresh one time verifier seed.
    public static func newSampleSeed() throws -> String {
        return try PacingCall("restraint.newSampleSeed", [])
        .text("seed")
    }

    /// The public hash of a verifier seed.
    public static func sampleSeedDigest(seed: String) throws -> String {
        return try PacingCall("restraint.seedDigest", [
                ("seed", .string(seed)),
            ])
        .text("seedDigest")
    }

    /// The log entry that commits to a seed.
    public static func sampleSeedCommitment(seed: String, period: String) throws -> String {
        return try PacingCall("restraint.seedCommitment", [
                ("seed", .string(seed)),
                ("period", .string(period)),
            ])
        .json("entry")
    }

    /// The log entry that reveals a seed.
    public static func sampleSeedReveal(
        seed: String, period: String, accounting: String? = nil, postQuantumJson: String? = nil
    ) throws -> String {
        return try PacingCall("restraint.seedReveal", proofs: postQuantumJson, [
                ("seed", .string(seed)),
                ("period", .string(period)),
                ("accounting", try Limits.parse(accounting)),
            ])
        .json("entry")
    }

    /// The seed a sample is drawn from.
    public static func sampleSeedFor(
        verifierSeed: String, period: String, periodRoot: String
    ) throws -> String {
        return try PacingCall("restraint.sampleSeedFor", [
                ("verifierSeed", .string(verifierSeed)),
                ("period", .string(period)),
                ("periodRoot", .string(periodRoot)),
            ])
        .text("seedRoot")
    }

    /// The workloads that must be opened.
    public static func sampleWorkloads(
        seedRoot: String, handles: [String], sampleSize: Int
    ) throws -> [String] {
        return try PacingCall("restraint.sampleWorkloads", [
                ("seedRoot", .string(seedRoot)),
                ("handles", Limits.list(handles)),
                ("sampleSize", Limits.number(sampleSize)),
            ])
        .texts("selected")
    }

    /// The smallest sample a policy accepts.
    public static func requiredSampleSize(workloadCount: Int, policy: String? = nil) throws -> Int {
        return try PacingCall("restraint.requiredSampleSize", [
                ("workloadCount", Limits.number(workloadCount)),
                ("policy", try Limits.parse(policy)),
            ])
        .whole("sampleSize")
    }

    /// One opening for each workload, as a JSON list.
    public static func buildRestraintOpenings(accounting: String, perRecord: String, postQuantumJson: String? = nil) throws -> String {
        return try PacingCall("restraint.buildOpenings", proofs: postQuantumJson, [
                ("accounting", try Limits.parse(accounting)),
                ("perRecord", try Limits.parse(perRecord)),
            ])
        .jsonList("openings")
    }

    /// The operator's signed attestation of a ceiling and a quota.
    public static func attestRestraint(
        _ operatorSigner: RecordSigner, accounting: String, ceiling: Int, quota: Int, mode: String? = nil, openings: [String]? = nil, seedRoot: String? = nil, sampleSize: Int? = nil, externalProof: String? = nil, totalOpening: String? = nil, now: Date? = nil, postQuantumJson: String? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("restraint.attestRestraint", proofs: postQuantumJson, [
                ("operator", .string(operatorSigner.did)),
                ("accounting", try Limits.parse(accounting)),
                ("ceiling", Limits.number(ceiling)),
                ("quota", Limits.number(quota)),
                ("mode", Limits.string(mode)),
                ("openings", try openings.map(Limits.parseAll)),
                ("seedRoot", Limits.string(seedRoot)),
                ("sampleSize", Limits.number(sampleSize)),
                ("externalProof", try Limits.parse(externalProof)),
                ("totalOpening", try Limits.parse(totalOpening)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(operatorSigner, now: made, postQuantum: postQuantum)
    }

    /// Why an attestation does not hold, and where its sample seed came from.
    /// In external-proof mode the answer's `proofCheck` holds `backend`,
    /// `proof`, `params` and `key`: run the backend on `proof` and `params`,
    /// then call again with `proofResults` mapping `key` to what it answered.
    /// An answer under any other key is not counted.
    public static func verifyRestraint(
        attestation: String, operatorPublicKey: String, accounting: String, policy: String? = nil, sampleSeed: String? = nil, log: String? = nil, logEntries: [String]? = nil, digestEntries: [Int]? = nil, devicePublicKeys: [String: String]? = nil, proofResults: String? = nil, postQuantumJson: String? = nil
    ) throws -> String {
        return try PacingCall("restraint.verifyRestraint", proofs: postQuantumJson, [
                ("attestation", try Limits.parse(attestation)),
                ("operatorPublicKey", .string(operatorPublicKey)),
                ("accounting", try Limits.parse(accounting)),
                ("policy", try Limits.parse(policy)),
                ("sampleSeed", Limits.string(sampleSeed)),
                ("log", try Limits.parse(log)),
                ("logEntries", try logEntries.map(Limits.parseAll)),
                ("digestEntries", PacingCall.wholes(digestEntries)),
                ("devicePublicKeys", Limits.map(devicePublicKeys)),
                ("proofResults", try Limits.parse(proofResults)),
            ])
        .object(["reasons", "seedBasis", "proofCheck"])
    }
}
