package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/** Verified receipts in memory, each counted once (new in the next release). */
public final class ReputationLedger {

    private static final class Held {
        final String text;
        final String issuer;
        final String digest;
        final String wholeDigest;

        Held(String text, String issuer, String digest, String wholeDigest) {
            this.text = text;
            this.issuer = issuer;
            this.digest = digest;
            this.wholeDigest = wholeDigest;
        }
    }

    private final Function<String, String> keyOf;
    private final Map<String, List<Held>> receipts = new HashMap<>();
    private final Set<String> seen = new HashSet<>();
    private final Set<String> excludedIds = new HashSet<>();
    private final Set<String> excludedDigests = new HashSet<>();
    private final Set<String> excludedClaims = new HashSet<>();

    /**
     * An empty ledger.
     *
     * @param keyOf gives an issuer's key, or null when you do not know it
     */
    public ReputationLedger(Function<String, String> keyOf) {
        this.keyOf = keyOf;
    }

    private String key(String issuer) {
        try {
            return keyOf.apply(issuer);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * Verify and admit a receipt.
     *
     * @param receipt the receipt
     * @return false when the ledger already holds it
     * @throws LimitRefusedException when it cannot be admitted
     */
    public synchronized boolean append(String receipt) {
        String issuer = null;
        try {
            Object said = JsonReader.objectStrict(receipt).get("issuer");
            issuer = said instanceof String ? (String) said : JsonReader.string(said, "id");
        } catch (IllegalArgumentException e) {
            // The rule says what is wrong with it.
        }
        Map<String, Object> request = map("fn", "reputation.admit", "receipt", receipt,
                "publicKey", issuer == null ? null : key(issuer));
        Map<String, Object> admitted = LimitRules.mustAllow(LimitRules.ask(request));
        String agent = LimitRules.text(admitted.get("agent"));
        Held held = new Held(receipt, LimitRules.text(admitted.get("issuer")),
                LimitRules.text(admitted.get("digest")), LimitRules.text(admitted.get("wholeDigest")));
        // A digest and an issuer's id never look alike: one is a list.
        Object idKey = admitted.get("idKey");
        String byId = idKey == null ? null : GuardNative.write(List.of(idKey));
        if (seen.contains(held.digest) || (byId != null && seen.contains(byId))) return false;
        seen.add(held.digest);
        if (byId != null) seen.add(byId);
        receipts.computeIfAbsent(agent, a -> new ArrayList<>()).add(held);
        return true;
    }

    private Map<String, Object> scored(String agent, Instant at) {
        List<String> texts = new ArrayList<>();
        Map<String, String> keys = new LinkedHashMap<>();
        for (Held held : receipts.getOrDefault(agent, List.of())) {
            texts.add(held.text);
            String key = key(held.issuer);
            if (key != null) keys.put(held.issuer, key);
        }
        return Reputation.score(agent, texts, keys, at, excludedIds, excludedDigests, excludedClaims);
    }

    private int counted(String agent, Map<String, Object> score) {
        return Math.max(0, receipts.getOrDefault(agent, List.of()).size()
                - LimitRules.array(score.get("leftOut")).size());
    }

    /**
     * The score from the receipts that count.
     *
     * @param agent whose
     * @param at the time, or null for now
     * @return {@code {"score", "receiptCount", "evidenceRoot", "leftOut"}} as JSON text
     */
    public synchronized String score(String agent, Instant at) {
        return GuardNative.write(scored(agent, at));
    }

    /** How many receipts count for the agent. */
    public synchronized int count(String agent) {
        return counted(agent, scored(agent, null));
    }

    /** The Merkle root over the receipts that count, or null when there are none. */
    public synchronized String root(String agent) {
        return (String) scored(agent, null).get("evidenceRoot");
    }

    /** Leave out the receipt with this id. */
    public synchronized void exclude(String receiptId) {
        excludedIds.add(receiptId);
    }

    /** Leave out the receipt with this content digest, see {@link Reputation#receiptDigest}. */
    public synchronized void excludeDigest(String digest) {
        excludedDigests.add(digest);
    }

    /**
     * Check an arbiter's resolution and, when it upholds the dispute, leave the
     * receipt out.
     *
     * @return true when the dispute was upheld and a receipt was left out
     * @throws LimitRefusedException when the resolution does not hold
     */
    public synchronized boolean applyResolution(String resolution, String arbiterPublicKey) {
        RecordCheck check = Reputation.verifyDisputeResolution(resolution, arbiterPublicKey);
        if (!check.allowed() || check.subject() == null) {
            throw new LimitRefusedException(check.reasons(), null);
        }
        Map<String, Object> subject = JsonReader.objectStrict(check.subject());
        if (!Boolean.TRUE.equals(subject.get("upheld"))) return false;
        String id = JsonReader.string(subject.get("receipt"), "id");
        if (id == null || id.isEmpty()) {
            throw new LimitRefusedException(List.of("the resolution names no receipt"), null);
        }
        // What the receipt says: a copy signed again is left out too, also
        // when this ledger never held the disputed receipt.
        String claim = JsonReader.string(subject.get("receipt"), "claim");
        if (claim != null && !claim.isEmpty()) excludedClaims.add(claim);
        String digest = JsonReader.string(subject.get("receipt"), "digest");
        if (digest == null || digest.isEmpty()) {
            exclude(id);
            return true;
        }
        excludeDigest(digest);
        return receipts.values().stream().flatMap(List::stream)
                .anyMatch(r -> r.digest.equals(digest) || r.wholeDigest.equals(digest));
    }

    /**
     * A signed score of the agent as the ledger has it now.
     *
     * @param issuer who signs
     * @param agent whose score
     * @param validSeconds how long it lasts, or null
     */
    public synchronized String snapshot(AgentIdentity issuer, String agent, Long validSeconds) {
        Map<String, Object> score = scored(agent, null);
        return Reputation.buildReputationCredential(issuer, agent, GuardNative.write(score.get("score")),
                (String) score.get("evidenceRoot"), (long) counted(agent, score), validSeconds);
    }
}
