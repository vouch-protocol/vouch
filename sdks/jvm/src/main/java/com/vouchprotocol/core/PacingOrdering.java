package com.vouchprotocol.core;

import java.util.List;

/**
 * Which record came first, shown by a public log. A trusted log is JSON {@code {"publicKey", "logId", "head"?}}.
 * Records and lists of records are JSON text; anything that cannot be decided
 * is thrown, which means refuse. New in 5.0.0.
 *
 * <p>Give a log {@code "mldsaPublicKey"}, its ML-DSA key as a "u" Multikey, and its heads need
 * both signatures. {@code "requirePostQuantum"} is read as for a check. Both are new in 5.1.0.
 */
public final class PacingOrdering {
    private PacingOrdering() {}

    /** Why the tree head held for a log cannot be used, or null when it can. */
    public static String logHeadFailure(String log) {
        return new PacingCall("ordering.headFailure")
                .json("log", log)
                .textOrNull("reason");
    }

    /** The size the trusted head proves, or null. */
    public static Long logCurrentSize(String log) {
        return new PacingCall("ordering.currentSize")
                .json("log", log)
                .wholeOrNull("size");
    }

    /** The subject of a tree head this log signed, or null. */
    public static String verifiedLogHead(String log, String treeHead) {
        return new PacingCall("ordering.verifiedHead")
                .json("log", log)
                .json("treeHead", treeHead)
                .jsonOrNull("subject");
    }

    /** Whether a tree head describes a start of the trusted head. */
    public static boolean consistentWithLogHead(String log, String treeHead, String proof) {
        return new PacingCall("ordering.consistentWithHead")
                .json("log", log)
                .json("treeHead", treeHead)
                .json("proof", proof)
                .flag("consistent");
    }

    /** The optional members of {@link #logEvidence}. */
    public static final class LogEvidenceOptions {
        private String trustedHead;
        private String entry;

        /** The {@code trustedHead} member. Left out: not sent. */
        public LogEvidenceOptions trustedHead(String trustedHead) {
            this.trustedHead = trustedHead;
            return this;
        }

        /** The {@code entry} member. Left out: not sent. */
        public LogEvidenceOptions entry(String entry) {
            this.entry = entry;
            return this;
        }
    }

    /** The inclusion evidence for one entry of a log. */
    public static String logEvidence(List<String> logDigests, long index, String treeHead) {
        return logEvidence(logDigests, index, treeHead, null);
    }

    /** {@link #logEvidence} with its optional members; {@code options} may be null. */
    public static String logEvidence(List<String> logDigests, long index, String treeHead, LogEvidenceOptions options) {
        LogEvidenceOptions o = options == null ? new LogEvidenceOptions() : options;
        return new PacingCall("ordering.logEvidence")
                .put("logDigests", logDigests)
                .put("index", index)
                .json("treeHead", treeHead)
                .json("trustedHead", o.trustedHead)
                .json("entry", o.entry)
                .json("evidence");
    }

    /** The optional members of {@link #scanEvidence}. */
    public static final class ScanEvidenceOptions {
        private String trustedHead;
        private Boolean everyIndex;

        /** The {@code trustedHead} member. Left out: not sent. */
        public ScanEvidenceOptions trustedHead(String trustedHead) {
            this.trustedHead = trustedHead;
            return this;
        }

        /** The {@code everyIndex} member. Left out: not sent. */
        public ScanEvidenceOptions everyIndex(boolean everyIndex) {
            this.everyIndex = everyIndex;
            return this;
        }
    }

    /** Evidence for every record found in a scan of the log. */
    public static String scanEvidence(List<String> logDigests, List<String> entries, String treeHead) {
        return scanEvidence(logDigests, entries, treeHead, null);
    }

    /** {@link #scanEvidence} with its optional members; {@code options} may be null. */
    public static String scanEvidence(List<String> logDigests, List<String> entries, String treeHead, ScanEvidenceOptions options) {
        ScanEvidenceOptions o = options == null ? new ScanEvidenceOptions() : options;
        return new PacingCall("ordering.scanEvidence")
                .put("logDigests", logDigests)
                .jsonList("entries", entries)
                .json("treeHead", treeHead)
                .json("trustedHead", o.trustedHead)
                .put("everyIndex", o.everyIndex)
                .json("evidence");
    }

    /** The record a log entry stands for, or null when it is not one. */
    public static String recordFromEntry(String entry) {
        return new PacingCall("ordering.asRecord")
                .json("entry", entry)
                .jsonOrNull("record");
    }

    /** Whether a log entry is held in a form that cannot be read. */
    public static boolean isOpaqueEntry(String entry) {
        return new PacingCall("ordering.isOpaque")
                .json("entry", entry)
                .flag("opaque");
    }

    /** A record in the form its signer signed it. */
    public static String signedForm(String record) {
        return new PacingCall("ordering.signedForm")
                .json("record", record)
                .jsonOrNull("record");
    }

    /** The key that gives a record its place in the log, or null. */
    public static String positionKey(String record) {
        return new PacingCall("ordering.positionKey")
                .json("record", record)
                .textOrNull("key");
    }

    /** A record's identity, without its proof, or null. */
    public static String contentKey(String record) {
        return new PacingCall("ordering.contentKey")
                .json("record", record)
                .textOrNull("key");
    }

    /** Every index at which an entry is proven to sit in the log, as a JSON list. */
    public static String provenPositions(String log, String entry, String evidence) {
        return new PacingCall("ordering.provenPositions")
                .json("log", log)
                .json("entry", entry)
                .json("evidence", evidence)
                .jsonList("positions");
    }

    /** The first proven position of a record, or null. */
    public static String provePosition(String log, String record, String evidence) {
        return new PacingCall("ordering.provePosition")
                .json("log", log)
                .json("record", record)
                .json("evidence", evidence)
                .jsonOrNull("position");
    }

    /** The optional members of {@link #readLog}. */
    public static final class ReadLogOptions {
        private String entries;
        private List<? extends Number> digestEntries;

        /** The {@code entries} member. Left out: not sent. */
        public ReadLogOptions entries(String entries) {
            this.entries = entries;
            return this;
        }

        /** The {@code digestEntries} member. Left out: not sent. */
        public ReadLogOptions digestEntries(List<? extends Number> digestEntries) {
            this.digestEntries = digestEntries;
            return this;
        }
    }

    /** A read of the whole log, or why it cannot be built. */
    public static String readLog(String log) {
        return readLog(log, null);
    }

    /** {@link #readLog} with its optional members; {@code options} may be null. */
    public static String readLog(String log, ReadLogOptions options) {
        ReadLogOptions o = options == null ? new ReadLogOptions() : options;
        return new PacingCall("ordering.readLog")
                .json("log", log)
                .json("entries", o.entries)
                .put("digestEntries", o.digestEntries)
                .object("reason", "index", "size", "loggedBy", "opaque", "firstIndexes");
    }

    /** The optional members of {@link #assertedIndex}. */
    public static final class AssertedIndexOptions {
        private String field;

        /** The {@code field} member. Left out: not sent. */
        public AssertedIndexOptions field(String field) {
            this.field = field;
            return this;
        }
    }

    /** The log index a record names for itself, or null. */
    public static Long assertedIndex(String subject) {
        return assertedIndex(subject, null);
    }

    /** {@link #assertedIndex} with its optional members; {@code options} may be null. */
    public static Long assertedIndex(String subject, AssertedIndexOptions options) {
        AssertedIndexOptions o = options == null ? new AssertedIndexOptions() : options;
        return new PacingCall("ordering.assertedIndex")
                .json("subject", subject)
                .put("field", o.field)
                .wholeOrNull("index");
    }

    /** The optional members of {@link #claimedIndexConflicts}. */
    public static final class ClaimedIndexConflictsOptions {
        private String field;

        /** The {@code field} member. Left out: not sent. */
        public ClaimedIndexConflictsOptions field(String field) {
            this.field = field;
            return this;
        }
    }

    /** Whether a record names a log index that is not the proven one. */
    public static boolean claimedIndexConflicts(String subject, long proven) {
        return claimedIndexConflicts(subject, proven, null);
    }

    /** {@link #claimedIndexConflicts} with its optional members; {@code options} may be null. */
    public static boolean claimedIndexConflicts(String subject, long proven, ClaimedIndexConflictsOptions options) {
        ClaimedIndexConflictsOptions o = options == null ? new ClaimedIndexConflictsOptions() : options;
        return new PacingCall("ordering.claimedIndexConflicts")
                .json("subject", subject)
                .put("proven", proven)
                .put("field", o.field)
                .flag("conflicts");
    }

    /** The evidence filed for a record, or null. */
    public static String evidenceFor(String evidence, String record) {
        return new PacingCall("ordering.evidenceFor")
                .json("evidence", evidence)
                .json("record", record)
                .jsonOrNull("evidence");
    }
}
