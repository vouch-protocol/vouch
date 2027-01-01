import Foundation

// Job cards in one line each: a helper under the card the agent holds
// (`helper`), one call signed under it (`signCall`), and the guard's matching
// check (`Guard.checkCall`). The rules are the core's (`job.callIntent`,
// `job.readCall`), the same in every language.

/// What ``AgentIdentity/helper(_:options:)`` can also say.
public struct HelperOptions {
    /// The job card (or the chain down to this agent's grant) to make the
    /// helper under, as JSON. Left out, it is the chain this identity was made
    /// with, else the grant VOUCH_GRANT names.
    public var parentCredential: String?
    /// Sign the helper's grant with both keys, Ed25519 and ML-DSA (the
    /// default). The grant names the helper's own ML-DSA key, so no guard has
    /// to be told of it. False signs the grant with Ed25519 alone and names no
    /// key. Such a helper's calls need false too, and a guard whose policy sets
    /// `requirePostQuantum` to false.
    public var postQuantum: Bool

    public init(parentCredential: String? = nil, postQuantum: Bool = true) {
        self.parentCredential = parentCredential
        self.postQuantum = postQuantum
    }
}

/// What ``AgentIdentity/signCall(_:arguments:options:)`` can also say.
public struct SignCallOptions {
    /// The guard's target. Left out, it is the card's.
    public var target: String?
    /// As for ``HelperOptions/parentCredential``.
    public var parentCredential: String?
    /// Sign the call with both keys, Ed25519 and ML-DSA (the default). False
    /// signs with the Ed25519 key alone, for a guard whose policy sets
    /// `requirePostQuantum` to false and a card or grant that names no key.
    public var postQuantum: Bool

    public init(target: String? = nil, parentCredential: String? = nil, postQuantum: Bool = true) {
        self.target = target
        self.parentCredential = parentCredential
        self.postQuantum = postQuantum
    }
}

public extension AgentIdentity {
    /// Make a helper: a new identity, kept in memory, with a grant from this
    /// agent for `actions`, under the job card this agent holds.
    ///
    /// ```swift
    /// let helper = try lead.helper(["crm_lookup"])
    /// let request = try helper.signCall("crm_lookup", arguments: #"{"customer_id":"C1"}"#)
    /// ```
    ///
    /// The helper's calls count against the card's limits with the whole
    /// family's. It may do only what this agent may, and only the actions
    /// named; a helper may make helpers of its own the same way. It remembers
    /// its chain, so its own `sign`, `signCall` and `helper` need no
    /// `parentCredential`. An agent that held no chain keeps the card it is
    /// given here (after the helper is made), so its next `helper` and
    /// `signCall` need no card either; a chain it already holds is kept.
    ///
    /// Throws when this agent holds no grant, or the actions are not ones it
    /// may hand on.
    public func helper(_ actions: [String], options: HelperOptions = HelperOptions()) throws -> AgentIdentity {
        if actions.isEmpty || actions.contains(where: { $0.isEmpty }) {
            throw VouchError.Core(message: "actions must be a list of tool names")
        }
        let chain = try heldChain(options.parentCredential)
        guard case .array(let grants) = chain, let own = grants.last?["credentialSubject"]?["intent"] else {
            throw VouchError.Core(message: "the grant this agent holds names no intent")
        }
        guard grants.first?["credentialSubject"]?["intent"]?["policy"]?["job"] != nil else {
            throw VouchError.Core(
                message: "this agent holds no job card: the first grant of its chain is not one. A helper is made "
                    + "under a job card (vouch job, or owner.job_card(...))")
        }
        // Sorted and each once, letter for letter, as the core sorts them.
        var names: [String] = []
        for name in actions.sorted(by: { $0.utf8.lexicographicallyPrecedes($1.utf8) })
        where names.last.map({ !$0.utf8.elementsEqual(name.utf8) }) ?? true {
            names.append(name)
        }
        let made = try AgentIdentity.create()
        let to = try options.postQuantum ? made.agentLine() : made.did
        let what: [String: Any] = [
            "action": names, "target": try AgentIdentity.plain(own["target"]),
            "resource": try AgentIdentity.plain(own["resource"]), "delegatee": to,
        ]
        let grant = try self.made(
            what, validSeconds: nil, reputationScore: nil, parentCredential: chain.text,
            postQuantum: options.postQuantum)
        made.held = try AgentIdentity.chained(chain, grant)
        if !(options.parentCredential ?? "").isEmpty { keepChain(chain) }
        return made
    }

    /// Sign one tool call under the job card this agent holds. `arguments` is
    /// the tool's arguments, one JSON object. What comes back is the signed
    /// call, `{"action", "arguments", "credential"}` as JSON text: send it to
    /// the tool's server, which checks it with ``Guard/checkCall(_:target:tier:amount:livePass:sessionProof:peerSpiffeId:spiffeBinding:peerCertificate:callersByName:)`` and runs
    /// the tool with exactly these arguments.
    ///
    /// An agent that held no chain keeps the card given here as
    /// `parentCredential`, once the call is signed.
    ///
    /// Throws when this agent holds no job card, the action is not on the card
    /// or not in this agent's grant, or the arguments are not an object a card
    /// can take.
    public func signCall(_ action: String, arguments: String = "{}", options: SignCallOptions = SignCallOptions()) throws
        -> String
    {
        let chain = try heldChain(options.parentCredential)
        guard let given = try? JsonReader.read(arguments) else {
            throw VouchError.Core(message: "cannot sign '\(action)': the arguments are not JSON")
        }
        let intent: Json
        do {
            let made = try Job.ask(
                "job.callIntent",
                [
                    Json.Member("chain", chain), Json.Member("action", .string(action)),
                    Json.Member("arguments", given), Json.Member("target", .text(options.target)),
                ])
            guard let found = made["intent"], found.members != nil else {
                throw VouchError.Core(message: "the core gave no intent")
            }
            intent = found
        } catch VouchError.Core(let message) {
            throw VouchError.Core(message: "cannot sign '\(action)': \(message)")
        }
        var what: [String: Any] = [:]
        for name in ["action", "target", "resource"] { what[name] = try AgentIdentity.plain(intent[name]) }
        let credential = try made(
            what, validSeconds: nil, reputationScore: nil, parentCredential: chain.text,
            postQuantum: options.postQuantum)
        let request = Json.object([
            Json.Member("action", .string(action)), Json.Member("arguments", given),
            Json.Member("credential", try JsonReader.read(credential)),
        ]).text
        if !(options.parentCredential ?? "").isEmpty { keepChain(chain) }
        return request
    }
}

extension AgentIdentity {
    /// A JSON value as Foundation reads it, for the signing request.
    static func plain(_ value: Json?) throws -> Any {
        guard let value = value, !value.isNull else { return NSNull() }
        return try JSONSerialization.jsonObject(with: Data(value.text.utf8), options: .fragmentsAllowed)
    }
}
