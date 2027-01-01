package com.vouchprotocol.core;

/**
 * The audit trail's signed papers, the public log, outcomes and history.
 *
 * <p>Each method takes one JSON object as text and answers in JSON text. A member that is a signed
 * record ("commitment", "treeHead" ...) is that record's JSON text, so no number in it changes on
 * the way. A signer is {"did", "verificationMethod", "created", "seed", "mldsaSecretKey",
 * "mldsaPublicKey"}, the keys in standard base64. A request that cannot be used, or a rule that refuses to sign, throws
 * {@link Vouch.VouchException}.
 *
 * <p>Each record carries two signatures, Ed25519 and ML-DSA (new in 5.1.0). A signer with no ML-DSA
 * key is refused ({@code vouch init --add-post-quantum-key} adds one); "postQuantum": false in the
 * signer signs with the Ed25519 key alone. A check takes the signer's ML-DSA key as
 * "mldsaPublicKey", a "u" Multikey ("logMldsaPublicKey" for a tree head,
 * "committerMldsaPublicKey" beside a commitment); "requirePostQuantum": false reads records of
 * 5.0.0, which have one signature.
 */
public final class Accountability {

    private Accountability() {}

    // BEGIN rules
    /** {"document", "publicKey"}: is a signed export whole and signed by this key? */
    public static String verifyExport(String paramsJson) {
        return AccountabilityCore.accountability("verifyExport", paramsJson);
    }

    /** {"signer", "reviewer", "actionRef", "decision", "note"?, "reviewedAt"?}: record that a person looked. */
    public static String buildOversight(String paramsJson) {
        return AccountabilityCore.accountability("buildOversight", paramsJson);
    }

    /** {"document", "publicKey"}: is it signed by this key? */
    public static String verifyOversight(String paramsJson) {
        return AccountabilityCore.accountability("verifyOversight", paramsJson);
    }

    /** {"entry" | "entryText" | "entryBytes"}: the digest a public log keeps. */
    public static String entryDigest(String paramsJson) {
        return AccountabilityCore.accountability("entryDigest", paramsJson);
    }

    /** {"digests"}: the root of the log. */
    public static String logRoot(String paramsJson) {
        return AccountabilityCore.accountability("logRoot", paramsJson);
    }

    /** {"digests", "index", "treeSize"?}: that an entry is in the log. */
    public static String inclusionProof(String paramsJson) {
        return AccountabilityCore.accountability("inclusionProof", paramsJson);
    }

    /** {"digests", "oldSize"}: that nothing was taken out of the log. */
    public static String consistencyProof(String paramsJson) {
        return AccountabilityCore.accountability("consistencyProof", paramsJson);
    }

    /** {"digests", "logId", "signer"}: the log signs where it stands. */
    public static String signTreeHead(String paramsJson) {
        return AccountabilityCore.accountability("signTreeHead", paramsJson);
    }

    /** {"treeHead", "logPublicKey", "logId"?}. */
    public static String verifyTreeHead(String paramsJson) {
        return AccountabilityCore.accountability("verifyTreeHead", paramsJson);
    }

    /** {"entry", "index", "treeHead", "proof", "logPublicKey", "logId"?}. */
    public static String checkInclusion(String paramsJson) {
        return AccountabilityCore.accountability("checkInclusion", paramsJson);
    }

    /** {"oldHead", "newHead", "proof", "logPublicKey", "logId"?}. */
    public static String checkConsistency(String paramsJson) {
        return AccountabilityCore.accountability("checkConsistency", paramsJson);
    }

    /** {"signer", "claim", "settlement", ...}: say what you expect, before the action. */
    public static String commitOutcome(String paramsJson) {
        return AccountabilityCore.accountability("commitOutcome", paramsJson);
    }

    /** {"commitment", "publicKey"}. */
    public static String verifyCommitment(String paramsJson) {
        return AccountabilityCore.accountability("verifyCommitment", paramsJson);
    }

    /** {"signer", "commitment", "outcome", ...}: sign what came of it. */
    public static String attestOutcome(String paramsJson) {
        return AccountabilityCore.accountability("attestOutcome", paramsJson);
    }

    /** {"attestation", "publicKey", "commitment"?, "committerPublicKey"?}. */
    public static String verifyAttestation(String paramsJson) {
        return AccountabilityCore.accountability("verifyAttestation", paramsJson);
    }

    /** {"method", "reference", ...}: a proof that a commitment existed by a time. */
    public static String timestampAnchor(String paramsJson) {
        return AccountabilityCore.accountability("timestampAnchor", paramsJson);
    }

    /** {"ledger", ...}: where the records of an agent are kept. */
    public static String accountabilityPointer(String paramsJson) {
        return AccountabilityCore.accountability("accountabilityPointer", paramsJson);
    }

    /** {"did", "auditTrails"?, "auditHeads"?, "flightRecorders"?, "transparency"?, "grants"?, "vitalsDirs"?, "livePasses"?, "keys"?, "auditHeadKey"?, "auditHeadSigners"?, "logPublicKey"?, "mldsaKeys"?}: every record about one agent, each one checked. */
    public static String buildHistory(String paramsJson) {
        return AccountabilityCore.trail("history", paramsJson);
    }

    /** {"did", "records"}: the history as a plain text table. */
    public static String renderTable(String paramsJson) {
        return AccountabilityCore.accountability("historyTable", paramsJson);
    }

    // END rules
}
