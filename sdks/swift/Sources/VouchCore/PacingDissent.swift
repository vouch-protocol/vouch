import Foundation

// Sealed concerns, and the conditions that open them. Salts, blindings, secrets and keys are multibase text.
// Records and lists of records are JSON text. The Rust core holds every rule,
// and anything that cannot be decided is thrown, which means refuse.
// New in the next release.

/// Sealed concerns, and the conditions that open them.
public enum PacingDissent {
    /// A concern in its fixed form.
    public static func concernObject(
        subjectDescriptor: String, statement: String, evidenceAnchors: String? = nil, releaseConditions: [String]? = nil, timeLock: Date? = nil, corroborationThreshold: Int? = nil, maxGapSeconds: Int? = nil
    ) throws -> String {
        return try PacingCall("dissent.concernObject", [
                ("subjectDescriptor", .string(subjectDescriptor)),
                ("statement", .string(statement)),
                ("evidenceAnchors", try Limits.parse(evidenceAnchors)),
                ("releaseConditions", Limits.list(releaseConditions)),
                ("timeLock", try timeLock.map { try Limits.time($0) }),
                ("corroborationThreshold", Limits.number(corroborationThreshold)),
                ("maxGapSeconds", Limits.number(maxGapSeconds)),
            ])
        .json("concern")
    }

    /// A blinded tag for a concern's subject.
    public static func subjectTag(subjectDescriptor: String, registrySalt: String) throws -> String {
        return try PacingCall("dissent.subjectTag", [
                ("subjectDescriptor", .string(subjectDescriptor)),
                ("registrySalt", .string(registrySalt)),
            ])
        .text("subjectTag")
    }

    /// A concern encrypted to an escrow's public key.
    public static func sealConcern(concern: String, escrowPublicKey: String) throws -> String {
        return try PacingCall("dissent.sealConcern", [
                ("concern", try Limits.parse(concern)),
                ("escrowPublicKey", .string(escrowPublicKey)),
            ])
        .json("sealed")
    }

    /// Open a sealed concern with the escrow's private key.
    public static func unsealConcern(sealed: String, escrowPrivateKey: String) throws -> String {
        return try PacingCall("dissent.unsealConcern", [
                ("sealed", try Limits.parse(sealed)),
                ("escrowPrivateKey", .string(escrowPrivateKey)),
            ])
        .json("concern")
    }

    /// A new escrow key pair. Keep the private key safe.
    public static func escrowKeypair() throws -> String {
        return try PacingCall("dissent.escrowKeypair", [])
        .object(["privateKey", "publicKey"])
    }

    /// Seal a concern and make its registry entry. Keep the blinding secret.
    public static func registerConcern(
        concern: String, escrowPublicKey: String, registrySalt: String, blinding: String? = nil
    ) throws -> String {
        return try PacingCall("dissent.registerConcern", [
                ("concern", try Limits.parse(concern)),
                ("escrowPublicKey", .string(escrowPublicKey)),
                ("registrySalt", .string(registrySalt)),
                ("blinding", Limits.string(blinding)),
            ])
        .object(["commitment", "sealed", "subjectTag", "blinding", "entryDigest"])
    }

    /// How many distinct registrations carry a subject tag.
    public static func corroborationCount(
        entries: [String], tag: String, authors: [String: String]? = nil
    ) throws -> Int {
        return try PacingCall("dissent.corroborationCount", [
                ("entries", try Limits.parseAll(entries)),
                ("tag", .string(tag)),
                ("authors", Limits.map(authors)),
            ])
        .whole("count")
    }

    /// A saved liveness chain checked, or a new one.
    public static func livenessChain(
        commitment: String? = nil, lastSeen: Date? = nil, now: Date? = nil
    ) throws -> String {
        return try PacingCall("dissent.livenessChain", [
                ("commitment", Limits.string(commitment)),
                ("lastSeen", try lastSeen.map { try Limits.time($0) }),
                ("now", try Limits.time(now)),
            ])
        .json("chain")
    }

    /// Show the last secret and commit to the next. ok is false when the chain breaks.
    public static func pulseLivenessChain(
        chain: String, secret: String, nextSecret: String, atTime: Date? = nil, now: Date? = nil
    ) throws -> String {
        return try PacingCall("dissent.pulse", [
                ("chain", try Limits.parse(chain)),
                ("secret", .string(secret)),
                ("nextSecret", .string(nextSecret)),
                ("atTime", try atTime.map { try Limits.time($0) }),
                ("now", try Limits.time(now)),
            ])
        .object(["ok", "chain"])
    }

    /// Whether a chain has been quiet longer than the gap.
    public static func livenessLapsed(
        chain: String, maxGapSeconds: Int, atTime: Date? = nil
    ) throws -> Bool {
        return try PacingCall("dissent.lapsed", [
                ("chain", try Limits.parse(chain)),
                ("maxGapSeconds", Limits.number(maxGapSeconds)),
                ("atTime", try Limits.time(atTime)),
            ])
        .flag("lapsed")
    }

    /// Which release conditions are met.
    public static func evaluateConcernRelease(
        concern: String, authorReleased: Bool? = nil, escrowQuorumReleased: Bool? = nil, registryEntries: [String]? = nil, tag: String? = nil, liveness: String? = nil, maxGapSeconds: Int? = nil, atTime: Date? = nil, registryAuthors: [String: String]? = nil
    ) throws -> String {
        return try PacingCall("dissent.evaluateRelease", [
                ("concern", try Limits.parse(concern)),
                ("authorReleased", authorReleased.map(Json.bool)),
                ("escrowQuorumReleased", escrowQuorumReleased.map(Json.bool)),
                ("registryEntries", try registryEntries.map(Limits.parseAll)),
                ("tag", Limits.string(tag)),
                ("liveness", try Limits.parse(liveness)),
                ("maxGapSeconds", Limits.number(maxGapSeconds)),
                ("atTime", try Limits.time(atTime)),
                ("registryAuthors", Limits.map(registryAuthors)),
            ])
        .object(["released", "conditionsMet"])
    }

    /// Why a shown concern is not the registered one; empty when it is.
    public static func verifyConcernRelease(
        revealedConcern: String, blinding: String, registrationEntry: String
    ) throws -> [String] {
        return try PacingCall("dissent.verifyRelease", [
                ("revealedConcern", try Limits.parse(revealedConcern)),
                ("blinding", .string(blinding)),
                ("registrationEntry", try Limits.parse(registrationEntry)),
            ])
        .texts("reasons")
    }
}
