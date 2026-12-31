package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Keeps the pace in force, so it survives restarts and never goes back (new in
 * 5.0.0). On first use a keeper says where it starts: with the epoch
 * an earlier keeper last accepted, or as a keeper that never had a pace.
 */
public final class PaceKeeper {

    private final QuorumPolicy policy;
    private final Map<String, String> holderPublicKeys;
    private final LimitStore store;
    private final Long floorEpoch;
    private final boolean newKeeper;
    private final Map<String, Object> proofs;

    /** A keeper with the process's memory store that says nothing about where it starts. */
    public PaceKeeper(QuorumPolicy policy, Map<String, String> holderPublicKeys) {
        this(policy, holderPublicKeys, null, null, false);
    }

    /**
     * A keeper.
     *
     * @param policy the quorum
     * @param holderPublicKeys each holder's DID and key, as a Multikey or a JWK
     * @param store where the pace is kept, or null for the process's memory store
     * @param floorEpoch the epoch your earlier keeper last accepted, 1 or more, or null
     * @param newKeeper true for a keeper that never had a pace
     */
    public PaceKeeper(QuorumPolicy policy, Map<String, String> holderPublicKeys, LimitStore store,
            Long floorEpoch, boolean newKeeper) {
        this(policy, holderPublicKeys, store, floorEpoch, newKeeper, null);
    }

    /**
     * {@link #PaceKeeper(QuorumPolicy, Map, LimitStore, Long, boolean)}, and how the holders' proofs are read, as
     * {@code {"mldsaKeys", "requirePostQuantum"}}. New in 5.1.0.
     */
    public PaceKeeper(QuorumPolicy policy, Map<String, String> holderPublicKeys, LimitStore store,
            Long floorEpoch, boolean newKeeper, String postQuantumJson) {
        this.policy = policy;
        this.holderPublicKeys = new LinkedHashMap<>(holderPublicKeys);
        this.store = LimitRules.storeOrShared(store);
        this.floorEpoch = floorEpoch;
        this.newKeeper = newKeeper;
        this.proofs = PacingCall.proofMembers(postQuantumJson);
    }

    /**
     * One candidate for {@link #accept}.
     *
     * @param record the pace epoch record
     * @param endorsements its endorsements
     * @return the text {@code {"record", "endorsements"}}
     */
    public static String candidate(String record, List<String> endorsements) {
        return "{\"record\":" + LimitRules.object(record, "record")
                + ",\"endorsements\":" + LimitRules.objects(endorsements, "endorsement") + "}";
    }

    /** {@link #accept(List, Instant, List)} now, for all activity. */
    public PaceAnswer accept(List<String> candidates) {
        return accept(candidates, null, null);
    }

    /**
     * Check each candidate, choose the pace in force, and keep it.
     *
     * @param candidates each the JSON text of {@code {"record", "endorsements"}}, as you received it
     * @param at the time, or null for now
     * @param scope the activity classes this keeper is for, or null for all
     * @return what was found
     */
    public PaceAnswer accept(List<String> candidates, Instant at, List<String> scope) {
        Map<String, Object> request = map("fn", "noted.pacing.pace.accept", "policy", policy.toMap(),
                "holderPublicKeys", holderPublicKeys, "candidates", candidates,
                "at", LimitRules.time(at == null ? Instant.now() : at));
        if (scope != null) request.put("scope", scope);
        if (floorEpoch != null) request.put("floorEpoch", floorEpoch);
        if (newKeeper) request.put("newKeeper", true);
        request.putAll(proofs);
        return new PaceAnswer(LimitRules.run(store, request));
    }
}
