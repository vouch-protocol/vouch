import Foundation

/// What a call to revoke, or to let in again, came to (new in 4.5.0).
public struct RevokeResult: Sendable, CustomStringConvertible {
    /// The agent's DID, or the grant (`the grant from A to B`).
    public let stopped: String
    /// The revoked list. Nil when nothing had to be done: a grant that ended
    /// already.
    public let path: String?
    /// Whether the list now differs.
    public let changed: Bool
    /// The call that undoes this one. Nil when nothing was done.
    public let undo: String?
    /// What the terminal says.
    public let message: String
    /// The list's entry for it.
    public let entry: [String: String]

    public var description: String { message }
}

/// Stopping an agent, or one grant, at a server from a script that has no
/// guard, and letting it in again (new in 4.5.0). A guard does the same with
/// ``Guard/revoke(_:)``, ``Guard/unrevoke(_:)`` and ``Guard/revoked()``.
///
/// ```swift
/// let done = try Revoking.revoke("did:key:z6Mk...", policy: "vouch-policy.json")
/// print(done.message)
/// try Revoking.unrevoke("did:key:z6Mk...", policy: "vouch-policy.json")
/// ```
///
/// The change goes to the server's revoked list (`vouch-revoked.json` next to
/// the policy, or what `checks.revokedList` names), with the same locks as the
/// terminal command `vouch revoke`. Every guard reads the list again for each
/// call, so a change counts from the next call on, in every process.
/// Status-list slots, which the computer that gave a grant publishes, stay
/// with `vouch revoke` on that computer.
public enum Revoking {
    /// Stop an agent, or one grant, at the server of the policy in `policy`.
    ///
    /// - Parameters:
    ///   - what: the agent's DID, or a grant's JSON text. Text is never a file's
    ///     name: give a grant's file as a file `URL`.
    ///   - policy: the server's policy file.
    /// - Throws: ``PolicyError`` when `what` names no agent or grant, or the list
    ///   cannot be changed. The list is then as it was.
    @discardableResult
    public static func revoke(_ what: String, policy: String) throws -> RevokeResult {
        try script("revoke", try whatText(what), policy)
    }

    /// Stop one grant, given as its file, at the server of the policy in
    /// `policy`: `Revoking.revoke(URL(fileURLWithPath: "grant.json"), policy: ...)`.
    @discardableResult
    public static func revoke(_ grantFile: URL, policy: String) throws -> RevokeResult {
        try script("revoke", try self.grantFile(grantFile), policy)
    }

    /// Let an agent or a grant in again: what ``revoke(_:policy:)`` was given,
    /// or the grant's digest that ``revoked(policy:)`` shows. Something that is
    /// not on the list is no error: `changed` is false.
    @discardableResult
    public static func unrevoke(_ what: String, policy: String) throws -> RevokeResult {
        try script("unrevoke", try whatText(what), policy)
    }

    /// Let a grant in again, given as its file.
    @discardableResult
    public static func unrevoke(_ grantFile: URL, policy: String) throws -> RevokeResult {
        try script("unrevoke", try self.grantFile(grantFile), policy)
    }

    /// What the server of the policy has revoked: one entry for each agent
    /// (`did`) or grant (`grant`).
    public static func revoked(policy: String) throws -> [[String: String]] {
        try list(policy: policyFile(policy, #"Revoking.revoked(policy: "vouch-policy.json")"#), list: nil)
    }

    private static func script(_ fn: String, _ what: Json.Member, _ policy: String) throws -> RevokeResult {
        let file = try policyFile(policy, "Revoking.\(fn)(what, policy: \"vouch-policy.json\")")
        let more = ", policy: \(Json.string(file).text))"
        return try change(
            fn, policy: file, list: nil, what: what, undoCall: "Revoking.unrevoke({}\(more)",
            redoCall: "Revoking.revoke({}\(more)")
    }

    private static func policyFile(_ policy: String, _ example: String) throws -> String {
        guard !policy.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw PolicyError("give the policy file, such as \(example)")
        }
        return policy
    }

    /// Revoke or let in again, at the list `policy` or `list` names. With
    /// neither, the policy is in memory.
    static func change(
        _ fn: String, policy: String?, list: String?, what: Json.Member, undoCall: String, redoCall: String
    ) throws -> RevokeResult {
        let answer = try ask([
            Json.Member("fn", .string(fn)), Json.Member("policy", .text(policy)), Json.Member("list", .text(list)),
            what, Json.Member("undoCall", .string(undoCall)),
            Json.Member("redoCall", .string(redoCall)),
        ])
        guard case .bool(let changed)? = answer["changed"], let entry = answer["entry"] else {
            throw PolicyError("the core gave no usable answer about the revoked list")
        }
        return RevokeResult(
            stopped: answer["stopped"]?.string ?? "", path: answer["path"]?.string, changed: changed,
            undo: answer["undo"]?.string, message: answer["message"]?.string ?? "", entry: try fields(entry))
    }

    /// The entries of the list `policy` or `list` names.
    static func list(policy: String?, list: String?) throws -> [[String: String]] {
        let answer = try ask([
            Json.Member("fn", .string("revoked")), Json.Member("policy", .text(policy)),
            Json.Member("list", .text(list)),
        ])
        guard case .array(let entries)? = answer["entries"] else {
            throw PolicyError("the core gave no usable answer about the revoked list")
        }
        return try entries.map(fields)
    }

    /// What is named as text: a DID, a web address or a grant's digest, sent as
    /// text, and a grant's JSON text (it starts with { or [), sent as JSON.
    /// Text is never a file's name.
    static func whatText(_ what: String) throws -> Json.Member {
        let trimmed = what.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("{") || trimmed.hasPrefix("[") else { return Json.Member("what", .string(what)) }
        do {
            return Json.Member("what", try JsonReader.read(what))
        } catch {
            throw PolicyError("that grant is not JSON")
        }
    }

    /// A grant's file, which the core reads. It must be a file URL.
    static func grantFile(_ grantFile: URL) throws -> Json.Member {
        guard grantFile.isFileURL else {
            throw PolicyError("give a grant's file as a file URL, such as URL(fileURLWithPath: \"grant.json\")")
        }
        return Json.Member("grantFile", .string(grantFile.path))
    }

    /// One question to the core's writer. A refusal is a ``PolicyError`` with
    /// the core's words.
    private static func ask(_ request: [Json.Member]) throws -> Json {
        let answer: Json
        do {
            answer = try JsonReader.read(revokedListFile(requestJson: Json.object(request).text))
        } catch VouchError.Core(let message) {
            throw PolicyError(message)
        } catch {
            throw PolicyError("the core gave no usable answer about the revoked list")
        }
        if let problem = answer["error"]?.string { throw PolicyError(problem) }
        return answer
    }

    private static func fields(_ entry: Json) throws -> [String: String] {
        guard let members = entry.members else {
            throw PolicyError("the core gave no usable answer about the revoked list")
        }
        var out: [String: String] = [:]
        for member in members where !member.value.isNull {
            out[member.name] = member.value.string ?? member.value.text
        }
        return out
    }
}

extension Guard {
    /// The policy's file, or the list a policy written in code names. Both nil
    /// for a policy in memory that names no list.
    private var revokedPlace: (policy: String?, list: String?) {
        policy.revokedList?.place ?? (policy: nil, list: nil)
    }

    /// Stop an agent, or one grant, at this server, from its next call on (new
    /// in 4.5.0). The change goes to this server's revoked list, with the same
    /// locks as `vouch revoke`. Every guard reads the list again for each call,
    /// so it counts in every process.
    ///
    /// - Parameter what: the agent's DID (it stops the agent and everything
    ///   under it), or a grant's JSON text (it stops that grant and every grant
    ///   made from it). Text is never a file's name: give a grant's file as a
    ///   file `URL`.
    /// - Throws: ``PolicyError`` when the policy was given in code and names no
    ///   list, when `what` names no agent or grant, or when the list cannot be
    ///   changed. The list is then as it was.
    @discardableResult
    public func revoke(_ what: String) throws -> RevokeResult {
        try revokedListCall("revoke", try Revoking.whatText(what))
    }

    /// Stop one grant, given as its file, from its next call on:
    /// `gate.revoke(URL(fileURLWithPath: "grant.json"))`.
    @discardableResult
    public func revoke(_ grantFile: URL) throws -> RevokeResult {
        try revokedListCall("revoke", try Revoking.grantFile(grantFile))
    }

    /// Let an agent or a grant in again, from its next call on: what
    /// ``revoke(_:)`` was given, or the grant's digest that ``revoked()`` shows.
    /// Something that is not on the list is no error: `changed` is false.
    @discardableResult
    public func unrevoke(_ what: String) throws -> RevokeResult {
        try revokedListCall("unrevoke", try Revoking.whatText(what))
    }

    /// Let a grant in again, given as its file.
    @discardableResult
    public func unrevoke(_ grantFile: URL) throws -> RevokeResult {
        try revokedListCall("unrevoke", try Revoking.grantFile(grantFile))
    }

    private func revokedListCall(_ fn: String, _ what: Json.Member) throws -> RevokeResult {
        let place = revokedPlace
        return try Revoking.change(
            fn, policy: place.policy, list: place.list, what: what, undoCall: "guard.unrevoke({})",
            redoCall: "guard.revoke({})")
    }

    /// What this server has revoked: one entry for each agent (`did`) or grant
    /// (`grant`), as `vouch revoke` lists it.
    public func revoked() throws -> [[String: String]] {
        let place = revokedPlace
        return try Revoking.list(policy: place.policy, list: place.list)
    }
}
