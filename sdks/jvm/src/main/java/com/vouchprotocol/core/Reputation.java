package com.vouchprotocol.core;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;

/**
 * Signed reputation records (new in the next release): receipts, disputes,
 * signed scores and proofs of a score, and the decision whether a score is good
 * enough. Records are JSON text.
 */
public final class Reputation {
    private Reputation() {}

    // The record a rule makes, signed by the issuer.
    private static String signed(String fn, AgentIdentity issuer, Map<String, Object> members,
            String... nameAndJson) {
        Instant now = Instant.now();
        Map<String, Object> request = LimitRules.request("fn", fn, "issuer", issuer.did(),
                "now", LimitRules.time(now));
        request.putAll(members);
        Map<String, Object> answer = LimitRules.askText(LimitRules.with(request, nameAndJson));
        return Pacing.sign(issuer, answer.get("credential"), now);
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
        return signed("reputation.receipt", issuer, LimitRules.request("kind", "state", "agent", agent,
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
        return signed("reputation.receipt", issuer, LimitRules.request("kind", "penalty", "agent", agent,
                "interactionId", interactionId, "penaltyKind", penaltyKind, "severity", severity,
                "dimension", dimension));
    }

    /** What checking a state receipt finds. */
    public static RecordCheck verifyStateReceipt(String receipt, String publicKey) {
        return verify("state", receipt, publicKey, LimitRules.request());
    }

    /** What checking a penalty receipt finds. */
    public static RecordCheck verifyPenaltyReceipt(String receipt, String publicKey) {
        return verify("penalty", receipt, publicKey, LimitRules.request());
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
        return signed("reputation.dispute", challenger,
                LimitRules.request("receipt", receipt, "reason", reason));
    }

    /** An arbiter's signed answer to a dispute. */
    public static String buildDisputeResolution(AgentIdentity arbiter, String dispute, boolean upheld,
            String rationale) {
        return signed("reputation.resolution", arbiter,
                LimitRules.request("dispute", dispute, "upheld", upheld, "rationale", rationale));
    }

    /** What checking a dispute finds. */
    public static RecordCheck verifyDispute(String dispute, String publicKey) {
        return verify("dispute", dispute, publicKey, LimitRules.request());
    }

    /** What checking a resolution finds. */
    public static RecordCheck verifyDisputeResolution(String resolution, String publicKey) {
        return verify("resolution", resolution, publicKey, LimitRules.request());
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
        return signed("reputation.snapshot", issuer, LimitRules.request("agent", agent,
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
        return verify("snapshot", credential, publicKey, LimitRules.request("subject", subject,
                "at", LimitRules.time(at == null ? Instant.now() : at)));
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
        return signed("reputation.proof", issuer, LimitRules.request("agent", agent, "audience", audience,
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
        Map<String, Object> more = LimitRules.request("subject", subject, "audience", audience,
                "at", LimitRules.time(at == null ? Instant.now() : at));
        return verify("proof", proof, publicKey, more, "require", require == null ? null : array(require));
    }

    private static String array(String text) {
        if (!(JsonReader.parseStrict(text) instanceof List)) {
            throw new IllegalArgumentException("expected a JSON array");
        }
        return text;
    }

    private static RecordCheck verify(String type, String record, String publicKey, Map<String, Object> more,
            String... nameAndJson) {
        Map<String, Object> request = LimitRules.request("fn", "reputation.verify", "type", type,
                "record", record, "publicKey", publicKey);
        request.putAll(more);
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
        Map<String, Object> request = evaluation(policy, subject, at);
        request.put("snapshot", snapshot);
        request.put("publicKey", publicKey);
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
        return GuardNative.write(score(agent, receipts, publicKeys, at, null, null, null));
    }

    static Map<String, Object> score(String agent, List<String> receipts, Map<String, String> publicKeys,
            Instant at, Collection<String> excludedIds, Collection<String> excludedDigests,
            Collection<String> excludedClaims) {
        return LimitRules.ask(LimitRules.request("fn", "reputation.score", "agent", agent, "receipts", receipts,
                "publicKeys", publicKeys, "at", LimitRules.time(at == null ? Instant.now() : at),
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
