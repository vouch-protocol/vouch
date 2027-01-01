// The audit trail, outcomes, history, reasoned actions, limits on a permission
// and actions that wait, over the Rust core.
//
// Each function takes one JSON object as text and answers in JSON text. A
// member that is a signed record ("commitment", "credential", "context",
// "treeHead" ...) is that record's JSON text, so no number in it changes on the
// way. A signer is {"did", "verificationMethod", "created", "seed",
// "mldsaSecretKey", "mldsaPublicKey"}, the keys in standard base64. A request
// that cannot be used, or a rule that refuses to sign, throws.
//
// Each record carries two signatures, Ed25519 and ML-DSA (new in 5.1.0). A
// signer with no ML-DSA key is refused (`vouch init --add-post-quantum-key`
// adds one); "postQuantum": false in the signer signs with the Ed25519 key
// alone. A check takes the signer's ML-DSA key as "mldsaPublicKey", a "u"
// Multikey ("logMldsaPublicKey" for a tree head, "committerMldsaPublicKey"
// beside a commitment); "requirePostQuantum": false reads records of 5.0.0 or
// older, which have one signature.

import Foundation

/// Why a request was refused before it reached the core.
public struct RequestRefused: Error, CustomStringConvertible {
    public let description: String
}

private func members(of text: String) throws -> [String: Any] {
    let value = try JSONSerialization.jsonObject(with: Data(text.utf8))
    guard let members = value as? [String: Any] else { throw RequestRefused(description: "the request must be an object") }
    return members
}

/// The caller's object with the rule's name. Its own text is kept, so no number changes.
private func ruleRequest(_ rule: String, _ paramsJson: String) throws -> String {
    if try members(of: paramsJson)["fn"] != nil { throw RequestRefused(description: "the request holds a member \"fn\"") }
    let rest = String(paramsJson.trimmingCharacters(in: .whitespacesAndNewlines).dropFirst()
        .drop(while: { $0.isWhitespace }))
    return "{\"fn\":\"\(rule)\"" + (rest == "}" ? "" : ",") + rest
}

private func quote(_ value: String) throws -> String {
    let data = try JSONSerialization.data(withJSONObject: [value], options: [.withoutEscapingSlashes])
    return String(String(decoding: data, as: UTF8.self).dropFirst().dropLast())
}

// Caller text goes in only when it reads as exactly one JSON object.
private func objectText(_ text: String, _ name: String) throws -> String {
    do {
        return try AgentIdentity.objectPart(text, name)
    } catch {
        throw RequestRefused(description: "\(name) must be a JSON object")
    }
}

private func nowText() -> String {
    ISO8601DateFormatter().string(from: Date())
}

// BEGIN rules
/// The audit trail's signed papers, the public log, outcomes and history. Each function takes one JSON object and answers in JSON text; a refusal to run throws.
public enum Accountability {
    /// {"document", "publicKey"}: is a signed export whole and signed by this key?
    public static func verifyExport(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("verifyExport", paramsJson))
    }

    /// {"signer", "reviewer", "actionRef", "decision", "note"?, "reviewedAt"?}: record that a person looked.
    public static func buildOversight(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("buildOversight", paramsJson))
    }

    /// {"document", "publicKey"}: is it signed by this key?
    public static func verifyOversight(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("verifyOversight", paramsJson))
    }

    /// {"entry" | "entryText" | "entryBytes"}: the digest a public log keeps.
    public static func entryDigest(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("entryDigest", paramsJson))
    }

    /// {"digests"}: the root of the log.
    public static func logRoot(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("logRoot", paramsJson))
    }

    /// {"digests", "index", "treeSize"?}: that an entry is in the log.
    public static func inclusionProof(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("inclusionProof", paramsJson))
    }

    /// {"digests", "oldSize"}: that nothing was taken out of the log.
    public static func consistencyProof(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("consistencyProof", paramsJson))
    }

    /// {"digests", "logId", "signer"}: the log signs where it stands.
    public static func signTreeHead(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("signTreeHead", paramsJson))
    }

    /// {"treeHead", "logPublicKey", "logId"?}.
    public static func verifyTreeHead(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("verifyTreeHead", paramsJson))
    }

    /// {"entry", "index", "treeHead", "proof", "logPublicKey", "logId"?}.
    public static func checkInclusion(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("checkInclusion", paramsJson))
    }

    /// {"oldHead", "newHead", "proof", "logPublicKey", "logId"?}.
    public static func checkConsistency(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("checkConsistency", paramsJson))
    }

    /// {"signer", "claim", "settlement", ...}: say what you expect, before the action.
    public static func commitOutcome(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("commitOutcome", paramsJson))
    }

    /// {"commitment", "publicKey"}.
    public static func verifyCommitment(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("verifyCommitment", paramsJson))
    }

    /// {"signer", "commitment", "outcome", ...}: sign what came of it.
    public static func attestOutcome(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("attestOutcome", paramsJson))
    }

    /// {"attestation", "publicKey", "commitment"?, "committerPublicKey"?}.
    public static func verifyAttestation(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("verifyAttestation", paramsJson))
    }

    /// {"method", "reference", ...}: a proof that a commitment existed by a time.
    public static func timestampAnchor(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("timestampAnchor", paramsJson))
    }

    /// {"ledger", ...}: where the records of an agent are kept.
    public static func accountabilityPointer(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("accountabilityPointer", paramsJson))
    }

    /// {"did", "auditTrails"?, "auditHeads"?, "flightRecorders"?, "transparency"?, "grants"?, "vitalsDirs"?, "livePasses"?, "keys"?, "auditHeadKey"?, "auditHeadSigners"?, "logPublicKey"?, "mldsaKeys"?}: every record about one agent, each one checked.
    public static func buildHistory(_ paramsJson: String) throws -> String {
        try VouchCore.trailFile(requestJson: ruleRequest("history", paramsJson))
    }

    /// {"did", "records"}: the history as a plain text table.
    public static func renderTable(_ paramsJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("historyTable", paramsJson))
    }
}

/// Reasoned actions, limits on a permission, and actions that wait. Each function takes one JSON object and answers in JSON text; a refusal to run throws.
public enum Reasoning {
    /// sign an action together with its reason. With a "seed" it signs two proofs, Ed25519 and ML-DSA,
    /// and needs "mldsaSecretKey" and "mldsaPublicKey"; "postQuantum": false signs with the Ed25519 key alone.
    public static func signReasonedAction(_ paramsJson: String) throws -> String {
        try VouchCore.reasoningRules(requestJson: ruleRequest("signReasonedAction", paramsJson))
    }

    /// why a reasoned action is refused, if it is. "mldsaPublicKey" (a Multikey) is the agent's ML-DSA key;
    /// the Ed25519 proof alone is refused unless "requirePostQuantum" is false and no ML-DSA key is given.
    public static func checkReasonedAction(_ paramsJson: String) throws -> String {
        try VouchCore.reasoningRules(requestJson: ruleRequest("checkReasonedAction", paramsJson))
    }

    /// {"justification", "credential", "publicKey", "mldsaPublicKey"?, "requirePostQuantum"?, "artifacts"?}: does the shown reason match the sealed one?
    public static func verifyJustification(_ paramsJson: String) throws -> String {
        try VouchCore.reasoningRules(requestJson: ruleRequest("verifyJustification", paramsJson))
    }

    /// one link of a permission with limits.
    public static func buildCapability(_ paramsJson: String) throws -> String {
        try VouchCore.reasoningRules(requestJson: ruleRequest("buildCapability", paramsJson))
    }

    /// {"caveat", "context"}: does this limit allow the action?
    public static func evaluateCaveat(_ paramsJson: String) throws -> String {
        try VouchCore.reasoningRules(requestJson: ruleRequest("evaluateCaveat", paramsJson))
    }

    /// {"chain"}: every limit of the chain.
    public static func chainCaveats(_ paramsJson: String) throws -> String {
        try VouchCore.reasoningRules(requestJson: ruleRequest("chainCaveats", paramsJson))
    }

    /// announce a big action, and start its waiting time.
    public static func commitIntent(_ paramsJson: String) throws -> String {
        try VouchCore.reasoningRules(requestJson: ruleRequest("commitIntent", paramsJson))
    }

    /// {"credential", "publicKey"}: is the announcement genuine?
    public static func verifyIntent(_ paramsJson: String) throws -> String {
        try VouchCore.reasoningRules(requestJson: ruleRequest("verifyIntent", paramsJson))
    }

    /// stop an announced action.
    public static func vetoIntent(_ paramsJson: String) throws -> String {
        try VouchCore.reasoningRules(requestJson: ruleRequest("vetoIntent", paramsJson))
    }

    /// say the waiting time is over and the action runs.
    public static func execute(_ paramsJson: String) throws -> String {
        try VouchCore.reasoningRules(requestJson: ruleRequest("execute", paramsJson))
    }

    /// may the action run? {"ok", "reason"}. A witness of the announcement time is required unless "requireWitness" is false; "minClass" and "minWaitSeconds" are your own rule.
    public static func checkExecution(_ paramsJson: String) throws -> String {
        try VouchCore.reasoningRules(requestJson: ruleRequest("checkExecution", paramsJson))
    }

    /// May this chain of limited permissions do this action? The request is
    /// {"chain": [link text], "context": text, "now"?, "clockSkewSeconds"?,
    /// "rootIssuer"? | "trustedRoot"?, "maxCaveats"?, "requirePostQuantum"?};
    /// the answer is {"ok", "reason"}. A link carries two signatures and both
    /// are checked; "requirePostQuantum": false reads links of 5.0.0 or older.
    /// keyOf gives an issuer's keys as the JSON text {"ed25519": key, or null
    /// for a did:key, "mldsa": "u" Multikey}. One key alone (a Multikey or a
    /// JWK), or nil, serves only with the opt-out. revoked says whether a link id or a
    /// DID is revoked; left out, nothing is. A lookup that throws refuses.
    public static func verifyCapability(
        _ paramsJson: String, keyOf: ((String) throws -> String?)? = nil, revoked: ((String) throws -> Bool)? = nil
    ) throws -> String {
        let request = try ruleRequest("verifyCapability", paramsJson)
        let given = try members(of: request)
        if given["answers"] != nil { throw RequestRefused(description: "the request holds a member this function fills in") }
        var open = String(request.trimmingCharacters(in: .whitespacesAndNewlines).dropLast())
        if given["now"] == nil { open += ",\"now\":" + (try quote(nowText())) }
        var keys: [String: String] = [:]
        var gone: [String: String] = [:]
        func object(_ members: [String: String]) throws -> String {
            "{" + (try members.map { try quote($0.key) + ":" + $0.value }.joined(separator: ",")) + "}"
        }
        for _ in 0..<4 {
            let answers = "{\"keys\":\(try object(keys)),\"revoked\":\(try object(gone))}"
            let result = try VouchCore.reasoningRules(requestJson: open + ",\"answers\":" + answers + "}")
            guard let ask = try members(of: result)["ask"] as? [String: Any] else { return result }
            for did in ask["keys"] as? [String] ?? [] {
                var found = "null"
                if let keyOf {
                    do {
                        if let key = try keyOf(did), !key.isEmpty {
                            // Both keys come as one JSON object. Anything else is one key, as text.
                            let both = (try? members(of: key)).map { $0["ed25519"] != nil || $0["mldsa"] != nil }
                            found = both == true ? key : try quote(key)
                        }
                    } catch { found = "false" }
                }
                keys[did] = found
            }
            for id in ask["revoked"] as? [String] ?? [] {
                var isRevoked = false
                if let revoked {
                    do { isRevoked = try revoked(id) } catch { isRevoked = true }
                }
                gone[id] = isRevoked ? "true" : "false"
            }
        }
        throw RequestRefused(description: "the capability check still asks for more after its answers")
    }
}

// END rules

/// A file where each line is chained to the one before, so a changed or missing
/// line shows. Programs in every language can share one trail.
public final class AuditTrail: @unchecked Sendable {
    private let path: String
    private let lock = NSLock()
    private var file = ""
    private var stateText = ""

    /// How many entries the signed head given at open covers.
    public private(set) var provenCount = 0

    /// Where the chain stands: {"count", "head"}.
    public var state: String {
        lock.lock()
        defer { lock.unlock() }
        return stateText
    }

    /// Open (a missing file is a new trail) and check every line. With a signed
    /// head and its signer's key, the file must hold at least what the head covers.
    /// A head carries two signatures and both are checked (new in 5.1.0): give
    /// `mldsaPublicKey`, the signer's ML-DSA key as a "u" Multikey, or
    /// `requirePostQuantum: false` for a head of 5.0.0 or older.
    public init(
        path: String, signedHead: String? = nil, publicKey: String? = nil, mldsaPublicKey: String? = nil, requirePostQuantum: Bool = true
    ) throws {
        self.path = path
        let got = try members(of: Self.trail(
            "open", try Self.request(path, signedHead, publicKey, mldsaPublicKey, requirePostQuantum)))
        file = got["file"] as? String ?? ""
        stateText = try Self.stateText(got)
        provenCount = (got["provenCount"] as? NSNumber)?.intValue ?? 0
    }

    /// Write one entry and return {"line", "entryHash", "state"}. The time is now
    /// unless given. An entry that is refused (a whole number past 64 bits, say)
    /// writes nothing.
    public func append(
        _ action: String, actor: String? = nil, resource: String? = nil, decision: String? = nil,
        metadataJson: String? = nil, timestamp: String? = nil
    ) throws -> String {
        var entry: [String] = []
        for (name, value) in [("action", action), ("actor", actor), ("resource", resource), ("decision", decision), ("timestamp", timestamp ?? nowText())] {
            if let value { entry.append("\"\(name)\":" + (try quote(value))) }
        }
        if let metadataJson {
            // One object, so it adds no other member to the entry.
            entry.append("\"metadata\":" + (try objectText(metadataJson, "metadata_json")))
        }
        lock.lock()
        defer { lock.unlock() }
        let params = "{\"file\":\(try quote(file)),\"entry\":{\(entry.joined(separator: ","))}}"
        let got = try members(of: Self.trail("append", params))
        file = got["file"] as? String ?? ""
        stateText = try Self.stateText(got)
        let line = try quote(got["line"] as? String ?? "")
        let hash = try quote(got["entryHash"] as? String ?? "")
        return "{\"line\":\(line),\"entryHash\":\(hash),\"state\":\(stateText)}"
    }

    /// Read the file and check every line now.
    public func verify(
        signedHead: String? = nil, publicKey: String? = nil, mldsaPublicKey: String? = nil, requirePostQuantum: Bool = true
    ) throws -> String {
        try Self.read(
            path, signedHead: signedHead, publicKey: publicKey, mldsaPublicKey: mldsaPublicKey,
            requirePostQuantum: requirePostQuantum)
    }

    /// The state, signed with both keys (the signer's "mldsaSecretKey" and
    /// "mldsaPublicKey", or "postQuantum": false): keep it apart from the trail,
    /// so a trail that was cut short shows.
    public func signedHead(_ signerJson: String) throws -> String {
        try VouchCore.accountabilityRules(requestJson: ruleRequest("signedHead", "{\"state\":\(state),\"signer\":\(try objectText(signerJson, "signer_json"))}"))
    }

    /// The whole trail as one signed document.
    public func signedExport(_ signerJson: String) throws -> String {
        guard let text = try members(of: verify())["text"] as? String else {
            throw RequestRefused(description: "the trail does not read, so it is not exported")
        }
        return try VouchCore.accountabilityRules(requestJson: ruleRequest("signedExport", "{\"text\":\(try quote(text)),\"signer\":\(try objectText(signerJson, "signer_json"))}"))
    }

    /// Check a trail you did not write: {"ok", "reasons", "brokenAt", "state", "text", ...}.
    public static func read(
        _ path: String, signedHead: String? = nil, publicKey: String? = nil, mldsaPublicKey: String? = nil, requirePostQuantum: Bool = true
    ) throws -> String {
        try trail("read", try request(path, signedHead, publicKey, mldsaPublicKey, requirePostQuantum))
    }

    /// Cut off a last line that a crash left half written. {"removed"}.
    public static func truncateTornTail(_ path: String) throws -> String {
        try trail("truncateTornTail", try request(path, nil, nil, nil, true))
    }

    private static func trail(_ rule: String, _ paramsJson: String) throws -> String {
        try VouchCore.trailFile(requestJson: ruleRequest(rule, paramsJson))
    }

    private static func request(
        _ path: String, _ signedHead: String?, _ publicKey: String?, _ mldsaPublicKey: String?,
        _ requirePostQuantum: Bool
    ) throws -> String {
        var out: [String] = []
        for (name, value) in [
            ("path", Optional(path)), ("signedHead", signedHead), ("publicKey", publicKey),
            ("mldsaPublicKey", mldsaPublicKey),
        ] {
            if let value { out.append("\"\(name)\":" + (try quote(value))) }
        }
        if !requirePostQuantum { out.append("\"requirePostQuantum\":false") }
        return "{\(out.joined(separator: ","))}"
    }

    private static func stateText(_ got: [String: Any]) throws -> String {
        let state = got["state"] as? [String: Any] ?? [:]
        let count = (state["count"] as? NSNumber)?.intValue ?? 0
        return "{\"count\":\(count),\"head\":\(try quote(state["head"] as? String ?? ""))}"
    }
}
