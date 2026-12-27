import Foundation

/// Where a ``Guard`` records each decision, set in code (new in 4.5.0). It wins
/// over the policy's `"audit"`.
///
/// By default a guard writes one entry for each decision, allowed or refused, to
/// `vouch-audit.jsonl` next to the policy file (the working directory for rules
/// written in code), before its answer goes back. An entry never holds the
/// call's arguments or a secret. Read it with `vouch history <DID>`.
///
/// ```swift
/// let gate = try Guard(Policy.load(), audit: .off)
/// let strict = try Guard(Policy.load(), audit: .file("logs/audit.jsonl", required: true))
/// ```
public struct Audit: Sendable, Equatable {
    private let off: Bool
    private let path: String?
    private let isRequired: Bool

    private init(off: Bool, path: String?, required: Bool) {
        self.off = off
        self.path = path
        self.isRequired = required
    }

    /// Record nothing.
    public static let off = Audit(off: true, path: nil, required: false)

    /// Record in the usual place, and refuse a call whose entry could not be
    /// written (`audit not written`).
    public static let required = Audit(off: false, path: nil, required: true)

    /// Record in this file. A path that is not whole is read from the policy
    /// file's folder. A guard whose named file cannot be written does not start.
    ///
    /// - Parameter required: true to refuse a call whose entry could not be
    ///   written (`audit not written`).
    public static func file(_ path: String, required: Bool = false) -> Audit {
        Audit(off: false, path: path, required: required)
    }

    /// The setting as the core reads it: false, or `{"file"?, "required"?}`.
    var given: Json {
        if off { return .bool(false) }
        var members: [Json.Member] = []
        if let path = path { members.append(Json.Member("file", .string(path))) }
        if isRequired { members.append(Json.Member("required", .bool(true))) }
        return .object(members)
    }
}
