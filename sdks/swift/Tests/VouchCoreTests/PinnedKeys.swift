import Foundation
@testable import VouchCore

/// A did:key names only the agent's Ed25519 key. A policy pins each agent's
/// ML-DSA key too, in trust.keys, because the guard asks for both proofs by
/// default.
enum PinnedKeys {
    /// The trust.keys object for these agents, as JSON text.
    static func text(_ agents: AgentIdentity...) throws -> String {
        try text(agents)
    }

    static func text(_ agents: [AgentIdentity]) throws -> String {
        var keys: [String: Any] = [:]
        for agent in agents {
            guard let mldsa = agent.mldsaPublicKey else { throw VouchError.Core(message: "no ML-DSA key") }
            keys[agent.did] = [
                "ed25519": String(agent.did.dropFirst("did:key:".count)),
                "mldsa": try Multikey.encodeMldsaPublic(mldsa),
            ]
        }
        return try AgentIdentity.jsonText(keys)
    }

    /// The sections of a policy that pin these agents' keys.
    static func sections(_ agents: AgentIdentity...) throws -> String {
        "{\"trust\":{\"keys\":\(try text(agents))}}"
    }
}
