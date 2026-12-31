import Foundation

// How far a piece of work is from the last person who looked at it. A graph is a list of `{"add", "credential", "publicKey"}`.
// Records and lists of records are JSON text. The Rust core holds every rule,
// and anything that cannot be decided is thrown, which means refuse.
// New in 5.0.0.

/// How far a piece of work is from the last person who looked at it.
public enum PacingRecursion {
    /// A signed record of who made an artifact.
    public static func authorshipCredential(
        _ author: RecordSigner, artifactDigest: String, authorClass: String, custodyClass: String? = nil, authorizedBy: String? = nil, derivedFrom: [String]? = nil, artifactClass: String? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("recursion.authorshipCredential", [
                ("author", .string(author.did)),
                ("artifactDigest", .string(artifactDigest)),
                ("authorClass", .string(authorClass)),
                ("custodyClass", Limits.string(custodyClass)),
                ("authorizedBy", Limits.string(authorizedBy)),
                ("derivedFrom", Limits.list(derivedFrom)),
                ("artifactClass", Limits.string(artifactClass)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(author, now: made, postQuantum: postQuantum)
    }

    /// A person's signed review of one artifact.
    public static func humanReview(
        _ reviewer: RecordSigner, artifactDigest: String, custodyClass: String? = nil, statement: String? = nil, now: Date? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("recursion.humanReview", [
                ("reviewer", .string(reviewer.did)),
                ("artifactDigest", .string(artifactDigest)),
                ("custodyClass", Limits.string(custodyClass)),
                ("statement", Limits.string(statement)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(reviewer, now: made, postQuantum: postQuantum)
    }

    /// How far each artifact is from human custody.
    public static func humanDistances(graph: [String], artifacts: [String], postQuantumJson: String? = nil) throws -> String {
        return try PacingCall("recursion.distances", proofs: postQuantumJson, [
                ("graph", try Limits.parseAll(graph)),
                ("artifacts", Limits.list(artifacts)),
            ])
        .object(["admitted", "reasons", "distances", "reviewed", "maxHumanDistance"])
    }

    /// A signed pipeline step, holding the distances measured from the graph.
    public static func pipelineStepCredential(
        _ operatorSigner: RecordSigner, stepId: String, inputs: [String], graph: [String], bound: Int, classBounds: [String: Double]? = nil, policyReference: String? = nil, now: Date? = nil, postQuantumJson: String? = nil, postQuantum: Bool = false
    ) throws -> String {
        let made = now ?? Date()
        return try PacingCall("recursion.stepCredential", proofs: postQuantumJson, [
                ("operator", .string(operatorSigner.did)),
                ("stepId", .string(stepId)),
                ("inputs", Limits.list(inputs)),
                ("graph", try Limits.parseAll(graph)),
                ("bound", Limits.number(bound)),
                ("classBounds", try PacingCall.numbers(classBounds)),
                ("policyReference", Limits.string(policyReference)),
                ("validFrom", try Limits.time(made)),
            ])
        .signed(operatorSigner, now: made, postQuantum: postQuantum)
    }

    /// Why a pipeline step may not run; empty when it may.
    public static func checkPipelineStep(
        step: String, operatorPublicKey: String, graph: [String], bound: Int? = nil, classBounds: [String: Double]? = nil, postQuantumJson: String? = nil
    ) throws -> [String] {
        return try PacingCall("recursion.checkStep", proofs: postQuantumJson, [
                ("step", try Limits.parse(step)),
                ("operatorPublicKey", .string(operatorPublicKey)),
                ("graph", try Limits.parseAll(graph)),
                ("bound", Limits.number(bound)),
                ("classBounds", try PacingCall.numbers(classBounds)),
            ])
        .texts("reasons")
    }
}
