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

/** Verified receipts in memory, each counted once (new in 5.0.0). */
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
    private final Function<String, String> mldsaKeyOf;
    private final boolean requirePostQuantum;
    private final Map<String, List<Held>> receipts = new HashMap<>();
    private final Set<String> seen = new HashSet<>();
    private final Set<String> excludedIds = new HashSet<>();
    private final Set<String> excludedDigests = new HashSet<>();
    private final Set<String> excludedClaims = new HashSet<>();

    /**
     * An empty ledger. Each receipt carries two signatures, so this form, with no look-up of ML-DSA
     * keys, admits none: use {@link #ReputationLedger(Function, Function)}.
     *
     * @param keyOf gives an issuer's Ed25519 key, or null when you do not know it
     */
    public ReputationLedger(Function<String, String> keyOf) {
        this(keyOf, null, true);
    }

    /**
     * An empty ledger that checks both signatures (new in 5.1.0).
     *
     * @param keyOf gives an issuer's Ed25519 key, or null when you do not know it
     * @param mldsaKeyOf gives an issuer's ML-DSA key, a "u" Multikey, or null when you do not know it
     */
    public ReputationLedger(Function<String, String> keyOf, Function<String, String> mldsaKeyOf) {
        this(keyOf, mldsaKeyOf, true);
    }

    /**
     * {@link #ReputationLedger(Function, Function)}, with {@code requirePostQuantum} false to admit
     * records of 5.0.0, which have one signature.
     *
     * @param mldsaKeyOf may then be null
     */
    public ReputationLedger(Function<String, String> keyOf, Function<String, String> mldsaKeyOf,
            boolean requirePostQuantum) {
        this.keyOf = keyOf;
        this.mldsaKeyOf = mldsaKeyOf;
        this.requirePostQuantum = requirePostQuantum;
    }

    private String mldsaKey(String issuer) {
        if (mldsaKeyOf == null || issuer == null) return null;
        try {
            return mldsaKeyOf.apply(issuer);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String issuerOf(String record) {
        try {
            Object said = JsonReader.objectStrict(record).get("issuer");
            return said instanceof String ? (String) said : JsonReader.string(said, "id");
        } catch (IllegalArgumentException e) {
            return null; // the rule says what is wrong with it
        }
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
        String issuer = issuerOf(receipt);
        Map<String, Object> request = map("fn", "reputation.admit", "receipt", receipt,
                "publicKey", issuer == null ? null : key(issuer), "requirePostQuantum", requirePostQuantum);
        String mldsa = mldsaKey(issuer);
        if (mldsa != null) request.put("mldsaPublicKey", mldsa);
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
        Map<String, String> mldsaKeys = new LinkedHashMap<>();
        for (Held held : receipts.getOrDefault(agent, List.of())) {
            texts.add(held.text);
            String key = key(held.issuer);
            if (key != null) keys.put(held.issuer, key);
            String mldsa = mldsaKey(held.issuer);
            if (mldsa != null) mldsaKeys.put(held.issuer, mldsa);
        }
        return Reputation.score(agent, texts, keys, mldsaKeys, requirePostQuantum, at, excludedIds, excludedDigests, excludedClaims);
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
     * receipt out. The arbiter's ML-DSA key comes from the ledger's look-up.
     *
     * @return true when the dispute was upheld and a receipt was left out
     * @throws LimitRefusedException when the resolution does not hold
     */
    public synchronized boolean applyResolution(String resolution, String arbiterPublicKey) {
        return applyResolution(resolution, arbiterPublicKey,
                new RecordChecking().mldsaPublicKey(mldsaKey(issuerOf(resolution)))
                        .requirePostQuantum(requirePostQuantum));
    }

    /**
     * {@link #applyResolution(String, String)}, with the arbiter's ML-DSA key given here (new in 5.1.0).
     *
     * @param checking the arbiter's ML-DSA key, or the opt-out for a resolution of 5.0.0
     * @return true when the dispute was upheld and a receipt was left out
     * @throws LimitRefusedException when the resolution does not hold
     */
    public synchronized boolean applyResolution(String resolution, String arbiterPublicKey,
            RecordChecking checking) {
        RecordCheck check = Reputation.verifyDisputeResolution(resolution, arbiterPublicKey, checking);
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
     * A signed score of the agent as the ledger has it now, with both signatures.
     *
     * @param issuer who signs
     * @param agent whose score
     * @param validSeconds how long it lasts, or null
     */
    public synchronized String snapshot(AgentIdentity issuer, String agent, Long validSeconds) {
        return snapshot(issuer, agent, validSeconds, true);
    }

    /**
     * {@link #snapshot(AgentIdentity, String, Long)}, with {@code postQuantum} false to sign with the Ed25519
     * key alone (new in 5.1.0).
     */
    public synchronized String snapshot(AgentIdentity issuer, String agent, Long validSeconds, boolean postQuantum) {
        Map<String, Object> score = scored(agent, null);
        return Reputation.buildReputationCredential(issuer, agent, GuardNative.write(score.get("score")),
                (String) score.get("evidenceRoot"), (long) counted(agent, score), validSeconds, postQuantum);
    }
}
