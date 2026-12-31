import Foundation

// Which record came first, shown by a public log. A trusted log is JSON `{"publicKey", "logId", "head"?}`.
// Records and lists of records are JSON text. The Rust core holds every rule,
// and anything that cannot be decided is thrown, which means refuse.
// New in 5.0.0.
//
// Give a log `"mldsaPublicKey"`, its ML-DSA key as a "u" Multikey, and its heads need both
// signatures. `"requirePostQuantum"` is read as for a check. Both are new in 5.1.0.

/// Which record came first, shown by a public log.
public enum PacingOrdering {
    /// Why the tree head held for a log cannot be used, or null when it can.
    public static func logHeadFailure(log: String) throws -> String? {
        return try PacingCall("ordering.headFailure", [
                ("log", try Limits.parse(log)),
            ])
        .textOrNil("reason")
    }

    /// The size the trusted head proves, or null.
    public static func logCurrentSize(log: String) throws -> Int? {
        return try PacingCall("ordering.currentSize", [
                ("log", try Limits.parse(log)),
            ])
        .wholeOrNil("size")
    }

    /// The subject of a tree head this log signed, or null.
    public static func verifiedLogHead(log: String, treeHead: String) throws -> String? {
        return try PacingCall("ordering.verifiedHead", [
                ("log", try Limits.parse(log)),
                ("treeHead", try Limits.parse(treeHead)),
            ])
        .jsonOrNil("subject")
    }

    /// Whether a tree head describes a start of the trusted head.
    public static func consistentWithLogHead(log: String, treeHead: String, proof: String) throws -> Bool {
        return try PacingCall("ordering.consistentWithHead", [
                ("log", try Limits.parse(log)),
                ("treeHead", try Limits.parse(treeHead)),
                ("proof", try Limits.parse(proof)),
            ])
        .flag("consistent")
    }

    /// The inclusion evidence for one entry of a log.
    public static func logEvidence(
        logDigests: [String], index: Int, treeHead: String, trustedHead: String? = nil, entry: String? = nil
    ) throws -> String {
        return try PacingCall("ordering.logEvidence", [
                ("logDigests", Limits.list(logDigests)),
                ("index", Limits.number(index)),
                ("treeHead", try Limits.parse(treeHead)),
                ("trustedHead", try Limits.parse(trustedHead)),
                ("entry", try Limits.parse(entry)),
            ])
        .json("evidence")
    }

    /// Evidence for every record found in a scan of the log.
    public static func scanEvidence(
        logDigests: [String], entries: [String], treeHead: String, trustedHead: String? = nil, everyIndex: Bool? = nil
    ) throws -> String {
        return try PacingCall("ordering.scanEvidence", [
                ("logDigests", Limits.list(logDigests)),
                ("entries", try Limits.parseAll(entries)),
                ("treeHead", try Limits.parse(treeHead)),
                ("trustedHead", try Limits.parse(trustedHead)),
                ("everyIndex", everyIndex.map(Json.bool)),
            ])
        .json("evidence")
    }

    /// The record a log entry stands for, or null when it is not one.
    public static func recordFromEntry(entry: String) throws -> String? {
        return try PacingCall("ordering.asRecord", [
                ("entry", try Limits.parse(entry)),
            ])
        .jsonOrNil("record")
    }

    /// Whether a log entry is held in a form that cannot be read.
    public static func isOpaqueEntry(entry: String) throws -> Bool {
        return try PacingCall("ordering.isOpaque", [
                ("entry", try Limits.parse(entry)),
            ])
        .flag("opaque")
    }

    /// A record in the form its signer signed it.
    public static func signedForm(record: String) throws -> String? {
        return try PacingCall("ordering.signedForm", [
                ("record", try Limits.parse(record)),
            ])
        .jsonOrNil("record")
    }

    /// The key that gives a record its place in the log, or null.
    public static func positionKey(record: String) throws -> String? {
        return try PacingCall("ordering.positionKey", [
                ("record", try Limits.parse(record)),
            ])
        .textOrNil("key")
    }

    /// A record's identity, without its proof, or null.
    public static func contentKey(record: String) throws -> String? {
        return try PacingCall("ordering.contentKey", [
                ("record", try Limits.parse(record)),
            ])
        .textOrNil("key")
    }

    /// Every index at which an entry is proven to sit in the log, as a JSON list.
    public static func provenPositions(log: String, entry: String, evidence: String) throws -> String {
        return try PacingCall("ordering.provenPositions", [
                ("log", try Limits.parse(log)),
                ("entry", try Limits.parse(entry)),
                ("evidence", try Limits.parse(evidence)),
            ])
        .jsonList("positions")
    }

    /// The first proven position of a record, or null.
    public static func provePosition(log: String, record: String, evidence: String) throws -> String? {
        return try PacingCall("ordering.provePosition", [
                ("log", try Limits.parse(log)),
                ("record", try Limits.parse(record)),
                ("evidence", try Limits.parse(evidence)),
            ])
        .jsonOrNil("position")
    }

    /// A read of the whole log, or why it cannot be built.
    public static func readLog(
        log: String, entries: String? = nil, digestEntries: [Int]? = nil
    ) throws -> String {
        return try PacingCall("ordering.readLog", [
                ("log", try Limits.parse(log)),
                ("entries", try Limits.parse(entries)),
                ("digestEntries", PacingCall.wholes(digestEntries)),
            ])
        .object(["reason", "index", "size", "loggedBy", "opaque", "firstIndexes"])
    }

    /// The log index a record names for itself, or null.
    public static func assertedIndex(subject: String, field: String? = nil) throws -> Int? {
        return try PacingCall("ordering.assertedIndex", [
                ("subject", try Limits.parse(subject)),
                ("field", Limits.string(field)),
            ])
        .wholeOrNil("index")
    }

    /// Whether a record names a log index that is not the proven one.
    public static func claimedIndexConflicts(
        subject: String, proven: Int, field: String? = nil
    ) throws -> Bool {
        return try PacingCall("ordering.claimedIndexConflicts", [
                ("subject", try Limits.parse(subject)),
                ("proven", Limits.number(proven)),
                ("field", Limits.string(field)),
            ])
        .flag("conflicts")
    }

    /// The evidence filed for a record, or null.
    public static func evidenceFor(evidence: String, record: String) throws -> String? {
        return try PacingCall("ordering.evidenceFor", [
                ("evidence", try Limits.parse(evidence)),
                ("record", try Limits.parse(record)),
            ])
        .jsonOrNil("evidence")
    }
}
