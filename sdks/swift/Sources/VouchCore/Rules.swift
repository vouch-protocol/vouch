import Foundation

/// Rules written in Swift, checked exactly as `vouch-policy.json` is. Each
/// ``allow(_:resource:target:did:tier:id:except:)`` gives back a new `Rules`
/// with one rule more. Nothing is allowed by default.
///
/// ```swift
/// let gate = try Guard(
///     Rules(target: "crm", trustedRoot: boss.did)
///         .allow("read_customer", resource: "customers/**"))
/// ```
public struct Rules: PolicySource {
    private static let source = "<rules>"

    private let document: Json
    private let core: GuardCore

    /// - Parameters:
    ///   - target: the name of your service, which callers sign for. It counts
    ///     for each rule that names no target of its own.
    ///   - trustedRoot: the DID whose grants callers act under.
    ///   - issuers: the DIDs that may call on their own.
    ///   - sections: any other part of a policy file, such as `credential` or
    ///     `checks`, as one JSON object.
    /// - Throws: ``PolicyError`` when it is not part of a usable policy.
    public init(target: String? = nil, trustedRoot: String, issuers: [String]? = nil, sections: String? = nil) throws {
        try self.init(target: target, roots: [trustedRoot], issuers: issuers, sections: sections)
    }

    /// The same, for grants of more than one DID.
    public init(target: String? = nil, trustedRoot: [String], issuers: [String]? = nil, sections: String? = nil) throws {
        try self.init(target: target, roots: trustedRoot, issuers: issuers, sections: sections)
    }

    /// Rules without a trusted root. Only the issuers named here, or in
    /// `sections`, may call.
    public init(target: String? = nil, issuers: [String]? = nil, sections: String? = nil) throws {
        try self.init(target: target, roots: nil, issuers: issuers, sections: sections)
    }

    init(
        target: String?, roots: [String]?, issuers: [String]?, sections: String?, core: GuardCore = GuardCore()
    ) throws {
        var document = Json.object([Json.Member("version", .number("1"))])
        if let sections = sections {
            guard let members = (try? JsonReader.read(sections))?.members else {
                throw PolicyError("\(Rules.source): sections must be one JSON object")
            }
            for member in members { document = document.with(member.name, member.value) }
        }
        if document["rules"] != nil { throw PolicyError("\(Rules.source): add rules with allow(...), one at a time") }
        if let target = target {
            guard document["target"] == nil else { throw Rules.givenTwice("target") }
            document = document.with("target", .string(target))
        }
        for (name, dids) in [("roots", roots), ("issuers", issuers)] {
            guard let dids = dids else { continue }
            let trust = document["trust"] ?? .object([])
            guard trust.members != nil else { throw PolicyError("\(Rules.source): /trust: must be an object") }
            guard trust[name] == nil else { throw Rules.givenTwice(name == "roots" ? "trustedRoot" : name) }
            document = document.with("trust", trust.with(name, .array(dids.map(Json.string))))
        }
        self.init(document: document, core: core)
        _ = try policy()
    }

    private init(document: Json, core: GuardCore) {
        self.document = document
        self.core = core
    }

    private static func givenTwice(_ name: String) -> PolicyError {
        PolicyError("\(source): give \(name) once, on its own or in sections, not both")
    }

    /// New rules that also allow `action` on `resource`.
    ///
    /// - Parameters:
    ///   - action: the tool or action, or `"*"` for any.
    ///   - resource: what it may act on, such as `"reports/**"` (any depth) or
    ///     `"reports/*"` (one level).
    ///   - target: the target, when it is not the one these rules name.
    ///   - did: whose calls the rule is for. `"*"` is every caller the policy
    ///     trusts.
    ///   - tier: `"routine"`, `"sensitive"` or `"critical"`.
    ///   - id: a name for the rule. A decision shows it.
    ///   - except: what the rule leaves out, such as `["reports/pay/**"]`. It
    ///     holds for everyone.
    /// - Throws: ``PolicyError`` when a policy file could not hold the rule.
    public func allow(
        _ action: String, resource: String, target: String? = nil, did: String = "*", tier: String? = nil,
        id: String? = nil, except: [String]? = nil
    ) throws -> Rules {
        var entry = [Json.Member("action", .string(action)), Json.Member("resource", .string(resource))]
        for (name, value) in [("target", target), ("tier", tier), ("id", id)] {
            if let value = value { entry.append(Json.Member(name, .string(value))) }
        }
        if let except = except { entry.append(Json.Member("except", .array(except.map(Json.string)))) }
        let answer = try Policy.asked(Rules.source) {
            try core.askPolicy([
                Json.Member("fn", .string("allow")), Json.Member("document", document),
                Json.Member("did", .string(did)), Json.Member("entry", .object(entry)),
            ])
        }
        guard let longer = answer["document"], longer.members != nil else {
            throw PolicyError("\(Rules.source): the core gave no usable answer")
        }
        return Rules(document: longer, core: core)
    }

    /// New rules that pin the keys of `did`: its Ed25519 key and its ML-DSA
    /// key, as Multikeys ("z..." and "u..."). A did:key names only its Ed25519
    /// key, so the guard needs the ML-DSA key pinned here to check a
    /// post-quantum proof.
    ///
    /// - Throws: ``PolicyError`` when the keys of this DID are pinned already.
    public func trustKey(_ did: String, ed25519: String, mldsa: String? = nil) throws -> Rules {
        let trust = document["trust"] ?? .object([])
        guard trust.members != nil else { throw PolicyError("\(Rules.source): /trust: must be an object") }
        let keys = trust["keys"] ?? .object([])
        guard keys.members != nil else { throw PolicyError("\(Rules.source): /trust/keys: must be an object") }
        guard keys[did] == nil else { throw PolicyError("the keys of \(did) are pinned twice: pin them once") }
        var pin = [Json.Member("ed25519", .string(ed25519))]
        if let mldsa = mldsa { pin.append(Json.Member("mldsa", .string(mldsa))) }
        let next = Rules(document: document.with("trust", trust.with("keys", keys.with(did, .object(pin)))), core: core)
        _ = try next.policy()
        return next
    }

    /// The same for an identity you hold: its DID, its Ed25519 key, and its
    /// ML-DSA key when it has one.
    public func trustKey(_ identity: AgentIdentity) throws -> Rules {
        let mldsa = try identity.mldsaPublicKey.map { try Multikey.encodeMldsaPublic($0) }
        return try trustKey(identity.did, ed25519: try Multikey.encodeEd25519Public(identity.publicKey), mldsa: mldsa)
    }

    /// These rules as a policy, read as the policy file is.
    public func policy() throws -> Policy {
        try Policy.read(Json.Member("document", document), source: Rules.source, core: core)
    }

    /// The policy document these rules are, as `vouch-policy.json` holds it.
    public var json: String { document.text }
}
