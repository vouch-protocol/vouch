package com.vouchprotocol.core;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;

/**
 * Signed reputation records (new in 5.0.0): receipts, disputes,
 * signed scores and proofs of a score, and the decision whether a score is good
 * enough. Records are JSON text.
 *
 * <p>Each record is signed with both keys, Ed25519 and ML-DSA, and each check
 * asks for both (new in 5.1.0). A builder's last {@code postQuantum} false signs
 * with the Ed25519 key alone. A check takes the signer's ML-DSA key in a
 * {@link RecordChecking}.
 */
public final class Reputation {
    private Reputation() {}

    // The record a rule makes, signed by the issuer.
    private static String signed(String fn, AgentIdentity issuer, boolean postQuantum, Map<String, Object> members,
            String... nameAndJson) {
        Instant now = Instant.now();
        Map<String, Object> request = LimitRules.request("fn", fn, "issuer", issuer.did(),
                "now", LimitRules.time(now));
        request.putAll(members);
        Map<String, Object> answer = LimitRules.askText(LimitRules.with(request, nameAndJson));
        return GuardNative.write(LimitRules.withProofs(
                issuer, GuardNative.object(answer.get("credential")), now, postQuantum));
    }

    /**
     * A receipt for one interaction.
     *
     * @param issuer who saw it, and signs
     * @param agent whose it was
     * @param interactionId the interaction
     * @param action what was done
     * @param result {@code success} or {@code failure}
     * @param slaMet whether what was promised was met, or null
     * @return the receipt
     */
    public static String buildStateReceipt(AgentIdentity issuer, String agent, String interactionId, String action,
            String result, Boolean slaMet) {
        return buildStateReceipt(issuer, agent, interactionId, action, result, slaMet, true);
    }

    /** {@link #buildStateReceipt(AgentIdentity, String, String, String, String, Boolean)}, with {@code postQuantum} false to sign with the Ed25519 key alone. */
    public static String buildStateReceipt(AgentIdentity issuer, String agent, String interactionId, String action,
            String result, Boolean slaMet, boolean postQuantum) {
        return signed("reputation.receipt", issuer, postQuantum, LimitRules.request("kind", "state", "agent", agent,
                "interactionId", interactionId, "action", action, "result", result, "slaMet", slaMet));
    }

    /**
     * A receipt for a penalty.
     *
     * @param issuer who gives it, and signs
     * @param agent who gets it
     * @param interactionId the interaction
     * @param penaltyKind what for
     * @param severity how severe, or null
     * @param dimension which dimension of the score, or null
     * @return the receipt
     */
    public static String buildPenaltyReceipt(AgentIdentity issuer, String agent, String interactionId,
            String penaltyKind, Double severity, String dimension) {
        return buildPenaltyReceipt(issuer, agent, interactionId, penaltyKind, severity, dimension, true);
    }

    /** {@link #buildPenaltyReceipt(AgentIdentity, String, String, String, Double, String)}, with {@code postQuantum} false to sign with the Ed25519 key alone. */
    public static String buildPenaltyReceipt(AgentIdentity issuer, String agent, String interactionId,
            String penaltyKind, Double severity, String dimension, boolean postQuantum) {
        return signed("reputation.receipt", issuer, postQuantum, LimitRules.request("kind", "penalty", "agent", agent,
                "interactionId", interactionId, "penaltyKind", penaltyKind, "severity", severity,
                "dimension", dimension));
    }

    /** What checking a state receipt finds. */
    public static RecordCheck verifyStateReceipt(String receipt, String publicKey) {
        return verifyStateReceipt(receipt, publicKey, null);
    }

    /**
     * {@link #verifyStateReceipt(String, String)}, checking both signatures.
     *
     * @param checking the signer's ML-DSA key, or the opt-out for a record of 5.0.0
     */
    public static RecordCheck verifyStateReceipt(String receipt, String publicKey,
            RecordChecking checking) {
        return verify("state", receipt, publicKey, LimitRules.request(), checking);
    }

    /** What checking a penalty receipt finds. */
    public static RecordCheck verifyPenaltyReceipt(String receipt, String publicKey) {
        return verifyPenaltyReceipt(receipt, publicKey, null);
    }

    /**
     * {@link #verifyPenaltyReceipt(String, String)}, checking both signatures.
     *
     * @param checking the signer's ML-DSA key, or the opt-out for a record of 5.0.0
     */
    public static RecordCheck verifyPenaltyReceipt(String receipt, String publicKey,
            RecordChecking checking) {
        return verify("penalty", receipt, publicKey, LimitRules.request(), checking);
    }

    /** The content digest of a receipt: its canonical form without the proof. */
    public static String receiptDigest(String receipt) {
        Map<String, Object> answer = Multikey.ask(TrustNative.map("op", "contentDigest",
                "document", JsonReader.objectStrict(receipt)));
        byte[] digest = java.util.Base64.getDecoder().decode(LimitRules.text(answer.get("digest")));
        return "u" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }

    /** A signed dispute of a receipt. */
    public static String buildDispute(AgentIdentity challenger, String receipt, String reason) {
        return buildDispute(challenger, receipt, reason, true);
    }

    /** {@link #buildDispute(AgentIdentity, String, String)}, with {@code postQuantum} false to sign with the Ed25519 key alone. */
    public static String buildDispute(AgentIdentity challenger, String receipt, String reason, boolean postQuantum) {
        return signed("reputation.dispute", challenger, postQuantum,
                LimitRules.request("receipt", receipt, "reason", reason));
    }

    /** An arbiter's signed answer to a dispute. */
    public static String buildDisputeResolution(AgentIdentity arbiter, String dispute, boolean upheld,
            String rationale) {
        return buildDisputeResolution(arbiter, dispute, upheld, rationale, true);
    }

    /** {@link #buildDisputeResolution(AgentIdentity, String, boolean, String)}, with {@code postQuantum} false to sign with the Ed25519 key alone. */
    public static String buildDisputeResolution(AgentIdentity arbiter, String dispute, boolean upheld,
            String rationale, boolean postQuantum) {
        return signed("reputation.resolution", arbiter, postQuantum,
                LimitRules.request("dispute", dispute, "upheld", upheld, "rationale", rationale));
    }

    /** What checking a dispute finds. */
    public static RecordCheck verifyDispute(String dispute, String publicKey) {
        return verifyDispute(dispute, publicKey, null);
    }

    /**
     * {@link #verifyDispute(String, String)}, checking both signatures.
     *
     * @param checking the signer's ML-DSA key, or the opt-out for a record of 5.0.0
     */
    public static RecordCheck verifyDispute(String dispute, String publicKey,
            RecordChecking checking) {
        return verify("dispute", dispute, publicKey, LimitRules.request(), checking);
    }

    /** What checking a resolution finds. */
    public static RecordCheck verifyDisputeResolution(String resolution, String publicKey) {
        return verifyDisputeResolution(resolution, publicKey, null);
    }

    /**
     * {@link #verifyDisputeResolution(String, String)}, checking both signatures.
     *
     * @param checking the signer's ML-DSA key, or the opt-out for a record of 5.0.0
     */
    public static RecordCheck verifyDisputeResolution(String resolution, String publicKey,
            RecordChecking checking) {
        return verify("resolution", resolution, publicKey, LimitRules.request(), checking);
    }

    /**
     * A signed score at one moment.
     *
     * @param issuer who worked it out, and signs
     * @param agent whose score
     * @param score {@code {"version", "composite", "dimensions"}} as JSON text
     * @param evidenceRoot the root over the receipts behind it, or null
     * @param receiptCount how many receipts, or null
     * @param validSeconds how long it lasts, or null
     * @return the credential
     */
    public static String buildReputationCredential(AgentIdentity issuer, String agent, String score,
            String evidenceRoot, Long receiptCount, Long validSeconds) {
        return buildReputationCredential(issuer, agent, score, evidenceRoot, receiptCount, validSeconds, true);
    }

    /** {@link #buildReputationCredential(AgentIdentity, String, String, String, Long, Long)}, with {@code postQuantum} false to sign with the Ed25519 key alone. */
    public static String buildReputationCredential(AgentIdentity issuer, String agent, String score,
            String evidenceRoot, Long receiptCount, Long validSeconds, boolean postQuantum) {
        return signed("reputation.snapshot", issuer, postQuantum, LimitRules.request("agent", agent,
                "evidenceRoot", evidenceRoot, "receiptCount", receiptCount, "validSeconds", validSeconds),
                "score", LimitRules.object(score, "score"));
    }

    /**
     * What checking a signed score finds.
     *
     * @param credential the credential
     * @param publicKey its issuer's key
     * @param subject whose score it must be, or null
     * @param at the time, or null for now
     */
    public static RecordCheck verifyReputationCredential(String credential, String publicKey, String subject,
            Instant at) {
        return verifyReputationCredential(credential, publicKey, subject, at, null);
    }

    /**
     * {@link #verifyReputationCredential(String, String, String, Instant)}, checking both signatures.
     *
     * @param checking the signer's ML-DSA key, or the opt-out for a record of 5.0.0
     */
    public static RecordCheck verifyReputationCredential(String credential, String publicKey, String subject,
            Instant at,
            RecordChecking checking) {
        return verify("snapshot", credential, publicKey, LimitRules.request("subject", subject,
                "at", LimitRules.time(at == null ? Instant.now() : at)), checking);
    }

    /**
     * A proof of a score that says whether each predicate holds, and never the score.
     *
     * @param issuer who signs
     * @param agent whose score
     * @param score {@code {"composite", "dimensions"}} as JSON text
     * @param predicates a JSON array of {@code {"path", "op", "value"}}
     * @param audience who it is for, or null
     * @param evidenceRoot the root over the receipts behind it, or null
     * @param validSeconds how long it lasts, or null
     * @return the proof
     */
    public static String buildReputationProof(AgentIdentity issuer, String agent, String score, String predicates,
            String audience, String evidenceRoot, Long validSeconds) {
        return buildReputationProof(issuer, agent, score, predicates, audience, evidenceRoot, validSeconds, true);
    }

    /** {@link #buildReputationProof(AgentIdentity, String, String, String, String, String, Long)}, with {@code postQuantum} false to sign with the Ed25519 key alone. */
    public static String buildReputationProof(AgentIdentity issuer, String agent, String score, String predicates,
            String audience, String evidenceRoot, Long validSeconds, boolean postQuantum) {
        return signed("reputation.proof", issuer, postQuantum, LimitRules.request("agent", agent, "audience", audience,
                "evidenceRoot", evidenceRoot, "validSeconds", validSeconds),
                "score", LimitRules.object(score, "score"), "predicates", array(predicates));
    }

    /**
     * What checking a proof of a score finds.
     *
     * @param proof the proof
     * @param publicKey its issuer's key
     * @param subject whose score it must be about, or null
     * @param require a JSON array of predicates it must show, or null
     * @param audience who it must be for, or null
     * @param at the time, or null for now
     */
    public static RecordCheck verifyReputationProof(String proof, String publicKey, String subject,
            String require, String audience, Instant at) {
        return verifyReputationProof(proof, publicKey, subject, require, audience, at, null);
    }

    /**
     * {@link #verifyReputationProof(String, String, String, String, String, Instant)}, checking both signatures.
     *
     * @param checking the signer's ML-DSA key, or the opt-out for a record of 5.0.0
     */
    public static RecordCheck verifyReputationProof(String proof, String publicKey, String subject,
            String require, String audience, Instant at,
            RecordChecking checking) {
        Map<String, Object> more = LimitRules.request("subject", subject, "audience", audience,
                "at", LimitRules.time(at == null ? Instant.now() : at));
        return verify("proof", proof, publicKey, more, checking, "require", require == null ? null : array(require));
    }

    private static String array(String text) {
        if (!(JsonReader.parseStrict(text) instanceof List)) {
            throw new IllegalArgumentException("expected a JSON array");
        }
        return text;
    }

    private static RecordCheck verify(String type, String record, String publicKey, Map<String, Object> more,
            RecordChecking checking, String... nameAndJson) {
        Map<String, Object> request = LimitRules.request("fn", "reputation.verify", "type", type,
                "record", record, "publicKey", publicKey);
        request.putAll(more);
        RecordChecking.addTo(checking, request);
        return new RecordCheck(LimitRules.askText(LimitRules.with(request, nameAndJson)));
    }

    /** The usual policy for {@code high}, {@code medium} or {@code low} stakes. */
    public static ReputationPolicy policyForStakes(String level) {
        return ReputationPolicy.forStakes(level);
    }

    /**
     * Judge a signed score.
     *
     * @param snapshot the signed score
     * @param publicKey its issuer's key
     * @param policy how good it must be
     * @param subject whose score it must be
     * @param at the time, or null for now
     */
    public static ReputationDecision evaluateReputation(String snapshot, String publicKey,
            ReputationPolicy policy, String subject, Instant at) {
        return evaluateReputation(snapshot, publicKey, policy, subject, at, null);
    }

    /**
     * {@link #evaluateReputation(String, String, ReputationPolicy, String, Instant)}, checking both signatures
     * of the score.
     *
     * @param checking the issuer's ML-DSA key, or the opt-out for a score of 5.0.0
     */
    public static ReputationDecision evaluateReputation(String snapshot, String publicKey,
            ReputationPolicy policy, String subject, Instant at, RecordChecking checking) {
        Map<String, Object> request = evaluation(policy, subject, at);
        request.put("snapshot", snapshot);
        request.put("publicKey", publicKey);
        RecordChecking.addTo(checking, request);
        return new ReputationDecision(LimitRules.ask(request));
    }

    /**
     * Judge a score you worked out yourself. Nothing signs it, so never fill it
     * from what someone else sent.
     *
     * @param computedScore {@code {"composite", "dimensions"}} as JSON text
     */
    public static ReputationDecision evaluateComputedScore(String computedScore, ReputationPolicy policy,
            String subject, Instant at) {
        return new ReputationDecision(LimitRules.askText(LimitRules.with(evaluation(policy, subject, at),
                "computedScore", LimitRules.object(computedScore, "computedScore"))));
    }

    private static Map<String, Object> evaluation(ReputationPolicy policy, String subject, Instant at) {
        Map<String, Object> request = LimitRules.request("fn", "reputation.evaluate", "subject", subject,
                "at", LimitRules.time(at == null ? Instant.now() : at));
        policy.addTo(request);
        return request;
    }

    /**
     * The score that a set of receipts gives.
     *
     * @param agent whose
     * @param receipts the receipts
     * @param publicKeys each issuer's DID and key
     * @param at the time, or null for now
     * @return {@code {"score", "receiptCount", "evidenceRoot", "leftOut"}} as JSON text
     */
    public static String aggregateReceipts(String agent, List<String> receipts, Map<String, String> publicKeys,
            Instant at) {
        return aggregateReceipts(agent, receipts, publicKeys, at, null, true);
    }

    /**
     * {@link #aggregateReceipts(String, List, Map, Instant)}, checking both signatures of each receipt.
     *
     * @param mldsaPublicKeys each issuer's DID and ML-DSA key, a "u" Multikey
     */
    public static String aggregateReceipts(String agent, List<String> receipts, Map<String, String> publicKeys,
            Instant at, Map<String, String> mldsaPublicKeys) {
        return aggregateReceipts(agent, receipts, publicKeys, at, mldsaPublicKeys, true);
    }

    /**
     * {@link #aggregateReceipts(String, List, Map, Instant, Map)}, with {@code requirePostQuantum} false to
     * count receipts of 5.0.0, which have one signature.
     */
    public static String aggregateReceipts(String agent, List<String> receipts, Map<String, String> publicKeys,
            Instant at, Map<String, String> mldsaPublicKeys, boolean requirePostQuantum) {
        return GuardNative.write(score(agent, receipts, publicKeys, mldsaPublicKeys, requirePostQuantum, at,
                null, null, null));
    }

    static Map<String, Object> score(String agent, List<String> receipts, Map<String, String> publicKeys,
            Map<String, String> mldsaPublicKeys, boolean requirePostQuantum, Instant at, Collection<String> excludedIds, Collection<String> excludedDigests,
            Collection<String> excludedClaims) {
        return LimitRules.ask(LimitRules.request("fn", "reputation.score", "agent", agent, "receipts", receipts,
                "publicKeys", publicKeys, "mldsaPublicKeys", mldsaPublicKeys, "requirePostQuantum", requirePostQuantum,
                "at", LimitRules.time(at == null ? Instant.now() : at),
                "excludedIds", excludedIds == null ? null : new ArrayList<>(excludedIds),
                "excludedDigests", excludedDigests == null ? null : new ArrayList<>(excludedDigests),
                "excludedClaims", excludedClaims == null ? null : new ArrayList<>(excludedClaims)));
    }

    /** Where an agent publishes its receipts, to put in a token before signing. */
    public static String reputationPointer(String registry, String record, String subject, String evidenceRoot) {
        Map<String, Object> answer = LimitRules.ask(LimitRules.request("fn", "reputation.pointer",
                "registry", registry, "record", record, "subject", subject, "evidenceRoot", evidenceRoot));
        return LimitRules.json(answer.get("pointer"));
    }
}
