import Foundation

/// What ``AgentIdentity/issueReplica(action:target:resource:options:)`` can also say.
public struct ReplicaOptions {
    /// The replica's identity. Left out, a fresh did:key identity is made.
    public var replica: AgentIdentity?
    /// How long the grant lasts, in seconds. One day when left out.
    public var validSeconds: Int64
    /// A status list entry (JSON text), so the parent can revoke the grant later.
    public var credentialStatus: String?
    /// Sign the grant with the post-quantum keys too. True when left out.
    /// False signs with the Ed25519 key alone.
    public var postQuantum: Bool

    public init(
        replica: AgentIdentity? = nil, validSeconds: Int64 = 86400, credentialStatus: String? = nil,
        postQuantum: Bool = true
    ) {
        self.replica = replica
        self.validSeconds = validSeconds
        self.credentialStatus = credentialStatus
        self.postQuantum = postQuantum
    }
}

public extension AgentIdentity {
    /// Make a replica identity of this agent, and the grant it acts under.
    ///
    /// Two running copies of one agent cannot both hold a live session under one
    /// DID. So each copy gets a DID of its own, and this agent signs it a replica
    /// grant: a grant that names the copy as its delegatee and carries
    /// `replicaOf`, this agent's DID. The copy may do this action, at this
    /// service, on this resource and what is under it, and no more than this
    /// agent may. The replica works under its grant from then on: its `sign`,
    /// `signCall` and, under a job card, `helper` need no `parentCredential`.
    /// Without a job card it cannot hand the grant on, and under one it may
    /// make helpers but never another copy: every verifier refuses that
    /// (`replica_chain_too_long`).
    ///
    /// An identity made by ``helper(_:options:)`` (or a replica) signs the
    /// replica grant under the chain it holds, so the replica works under the
    /// same job card, and the grant that comes back is that whole chain, root
    /// first. Any other identity signs the grant alone, never under the grant
    /// VOUCH_GRANT names.
    ///
    /// ```swift
    /// let agent = try AgentIdentity.create()
    /// let (copy, grant) = try agent.issueReplica(action: "read", target: "crm", resource: "customers")
    /// let signed = try copy.sign(action: "read", target: "crm", resource: "customers/7")
    /// ```
    ///
    /// Throws when the replica has this agent's own DID, the status entry is not
    /// a JSON object or list, or the core refuses to sign.
    public func issueReplica(
        action: String, target: String, resource: String, options: ReplicaOptions = ReplicaOptions()
    ) throws -> (replica: AgentIdentity, grant: String) {
        let replica = try options.replica ?? AgentIdentity.create()
        if replica.did == did { throw VouchError.Core(message: "a replica needs a DID of its own") }
        // The grant names the copy's post-quantum key, so no server has to be told of a copy made
        // a moment ago.
        let to = try options.postQuantum ? replica.agentLine() : replica.did
        var what: [String: Any] = [
            "action": action, "target": target, "resource": resource,
            "delegatee": to, "replicaOf": did, "validSeconds": options.validSeconds,
        ]
        if let status = options.credentialStatus {
            let read = try? JSONSerialization.jsonObject(with: Data(status.utf8))
            guard let entry = read, entry is [String: Any] || entry is [Any] else {
                throw VouchError.Core(message: "credentialStatus must be an object, or a list of them")
            }
            what["credentialStatus"] = entry
        }
        if let held = held {
            let grant = try made(what, validSeconds: nil, reputationScore: nil, parentCredential: held, postQuantum: options.postQuantum)
            let chain = try AgentIdentity.chained(try JsonReader.read(held), grant)
            replica.held = chain
            return (replica, chain)
        }
        let grant = try signAlone(what, postQuantum: options.postQuantum)
        replica.held = "[\(grant)]"
        return (replica, grant)
    }
}
