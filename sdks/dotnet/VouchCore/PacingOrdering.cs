using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

// The core's pacing.ordering rules: which record came first, shown by a public log.
// Records and nested values are JSON text, named as in the Python SDK. An argument left null
// is left out. Anything thrown means refuse. New in 5.0.0.
//
// A log is {"publicKey", "logId", "head"}. Give it "mldsaPublicKey", the log's ML-DSA key as a
// "u" Multikey, and its heads need both signatures. "requirePostQuantum" is read as for a
// check. Both are new in 5.1.0.
public static partial class Pacing
{
    /// <summary>Why the log's head cannot be used, or nothing.</summary>
    public static string? LogHeadFailure(string log)
    {
        JsonObject answer = Rule("pacing.ordering.headFailure",
            ("log", LimitRules.Value(log, "log")));
        return MaybeTextMember(answer, "reason");
    }

    /// <summary>The size of the verifier's own head, or nothing.</summary>
    public static long? LogCurrentSize(string log)
    {
        JsonObject answer = Rule("pacing.ordering.currentSize",
            ("log", LimitRules.Value(log, "log")));
        return MaybeWholeMember(answer, "size");
    }

    /// <summary>The subject of a tree head this log signed, or nothing.</summary>
    public static string? VerifiedLogHead(string log, string treeHead)
    {
        JsonObject answer = Rule("pacing.ordering.verifiedHead",
            ("log", LimitRules.Value(log, "log")),
            ("treeHead", LimitRules.Value(treeHead, "treeHead")));
        return MaybeJsonMember(answer, "subject");
    }

    /// <summary>Whether a tree head is consistent with the verifier's own head.</summary>
    public static bool ConsistentWithLogHead(string log, string treeHead, string proof)
    {
        JsonObject answer = Rule("pacing.ordering.consistentWithHead",
            ("log", LimitRules.Value(log, "log")),
            ("treeHead", LimitRules.Value(treeHead, "treeHead")),
            ("proof", LimitRules.Value(proof, "proof")));
        return BoolMember(answer, "consistent");
    }

    /// <summary>The inclusion evidence for the entry at an index.</summary>
    public static string LogEvidence(IEnumerable<string> logDigests, long index, string treeHead,
        string? trustedHead = null, string? entry = null)
    {
        JsonObject answer = Rule("pacing.ordering.logEvidence",
            ("logDigests", LimitRules.Texts(logDigests)),
            ("index", index),
            ("treeHead", LimitRules.Value(treeHead, "treeHead")),
            ("trustedHead", Maybe(trustedHead, "trustedHead")),
            ("entry", Maybe(entry, "entry")));
        return JsonMember(answer, "evidence");
    }

    /// <summary>The evidence for every entry, filed by position key.</summary>
    public static string ScanEvidence(IEnumerable<string> logDigests, IEnumerable<string> entries, string treeHead,
        string? trustedHead = null, bool? everyIndex = null)
    {
        JsonObject answer = Rule("pacing.ordering.scanEvidence",
            ("logDigests", LimitRules.Texts(logDigests)),
            ("entries", Records(entries, "entries")),
            ("treeHead", LimitRules.Value(treeHead, "treeHead")),
            ("trustedHead", Maybe(trustedHead, "trustedHead")),
            ("everyIndex", everyIndex));
        return JsonMember(answer, "evidence");
    }

    /// <summary>The record a log entry holds, or nothing.</summary>
    public static string? RecordFromEntry(string entry)
    {
        JsonObject answer = Rule("pacing.ordering.asRecord",
            ("entry", LimitRules.Value(entry, "entry")));
        return MaybeJsonMember(answer, "record");
    }

    /// <summary>Whether a log entry could be anything.</summary>
    public static bool IsOpaqueEntry(string entry)
    {
        JsonObject answer = Rule("pacing.ordering.isOpaque",
            ("entry", LimitRules.Value(entry, "entry")));
        return BoolMember(answer, "opaque");
    }

    /// <summary>The record in the form that was signed.</summary>
    public static string SignedForm(string record)
    {
        JsonObject answer = Rule("pacing.ordering.signedForm",
            ("record", LimitRules.Value(record, "record")));
        return AnyMember(answer, "record");
    }

    /// <summary>The key that gives a record its place in the log.</summary>
    public static string? PositionKey(string record)
    {
        JsonObject answer = Rule("pacing.ordering.positionKey",
            ("record", LimitRules.Value(record, "record")));
        return MaybeTextMember(answer, "key");
    }

    /// <summary>The digest of a record without its proof.</summary>
    public static string? ContentKey(string record)
    {
        JsonObject answer = Rule("pacing.ordering.contentKey",
            ("record", LimitRules.Value(record, "record")));
        return MaybeTextMember(answer, "key");
    }

    /// <summary>Every place in the log the evidence proves for an entry.</summary>
    public static string ProvenPositions(string log, string entry, string evidence)
    {
        JsonObject answer = Rule("pacing.ordering.provenPositions",
            ("log", LimitRules.Value(log, "log")),
            ("entry", LimitRules.Value(entry, "entry")),
            ("evidence", LimitRules.Value(evidence, "evidence")));
        return JsonMember(answer, "positions");
    }

    /// <summary>The first proven place of a record, or nothing.</summary>
    public static string? ProvePosition(string log, string record, string evidence)
    {
        JsonObject answer = Rule("pacing.ordering.provePosition",
            ("log", LimitRules.Value(log, "log")),
            ("record", LimitRules.Value(record, "record")),
            ("evidence", LimitRules.Value(evidence, "evidence")));
        return MaybeJsonMember(answer, "position");
    }

    /// <summary>The verifier's own read of the whole log.</summary>
    public static string ReadLog(string log, IEnumerable<string>? entries = null,
        IEnumerable<long>? digestEntries = null)
    {
        JsonObject answer = Rule("pacing.ordering.readLog",
            ("log", LimitRules.Value(log, "log")),
            ("entries", entries is null ? null : Records(entries, "entries")),
            ("digestEntries", digestEntries is null ? null : Wholes(digestEntries)));
        return Complete(answer, "reason", "index", "size", "loggedBy", "opaque", "firstIndexes");
    }

    /// <summary>The log index a signer wrote, or nothing.</summary>
    public static long? AssertedIndex(string subject, string? field = null)
    {
        JsonObject answer = Rule("pacing.ordering.assertedIndex",
            ("subject", LimitRules.Value(subject, "subject")),
            ("field", field));
        return MaybeWholeMember(answer, "index");
    }

    /// <summary>True when a record names a log index that is not the proven one.</summary>
    public static bool ClaimedIndexConflicts(string subject, long proven, string? field = null)
    {
        JsonObject answer = Rule("pacing.ordering.claimedIndexConflicts",
            ("subject", LimitRules.Value(subject, "subject")),
            ("proven", proven),
            ("field", field));
        return BoolMember(answer, "conflicts");
    }

    /// <summary>A record's evidence in a map filed by position key, or nothing.</summary>
    public static string? EvidenceFor(string evidence, string record)
    {
        JsonObject answer = Rule("pacing.ordering.evidenceFor",
            ("evidence", LimitRules.Value(evidence, "evidence")),
            ("record", LimitRules.Value(record, "record")));
        return MaybeJsonMember(answer, "evidence");
    }
}
