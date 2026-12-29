package com.vouchprotocol.core;

import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Keeps one score for each agent in a {@link LimitStore} (new in the next
 * release). Every method throws {@link LimitRefusedException} when the store
 * cannot answer: there is then no score.
 */
public final class ReputationEngine {
    private final LimitStore store;
    private final Map<String, Object> config;
    private final Clock clock;

    /** An engine with the process's memory store and the usual settings. */
    public ReputationEngine() {
        this(null, null);
    }

    /**
     * An engine.
     *
     * @param store where the scores are kept, or null for the process's memory store
     * @param config settings ({@code baseScore}, {@code maxScore}, {@code minScore},
     *     {@code successReward}, {@code failurePenalty}, {@code decayRate},
     *     {@code decayThresholdDays}, {@code defaultScore}), or null
     */
    public ReputationEngine(LimitStore store, Map<String, Number> config) {
        this(store, config, Clock.systemUTC());
    }

    /**
     * {@link #ReputationEngine(LimitStore, Map)} with your own clock.
     *
     * @param clock the clock
     */
    public ReputationEngine(LimitStore store, Map<String, Number> config, Clock clock) {
        this.store = LimitRules.storeOrShared(store);
        this.config = config == null ? null : new LinkedHashMap<>(config);
        this.clock = clock;
    }

    /** Count a success. */
    public ReputationScore recordSuccess(String did) {
        return change("success", did, null);
    }

    /** Count a failure. */
    public ReputationScore recordFailure(String did) {
        return change("failure", did, null);
    }

    /** Take points away. */
    public ReputationScore slash(String did, double amount) {
        return change("slash", did, amount);
    }

    /** Add points. */
    public ReputationScore boost(String did, double amount) {
        return change("boost", did, amount);
    }

    /** The score now. */
    public ReputationScore getScore(String did) {
        return change("read", did, null);
    }

    /** Put the score back to the base score. */
    public ReputationScore reset(String did) {
        return change("reset", did, null);
    }

    private ReputationScore change(String op, String did, Double amount) {
        if (amount != null && !Double.isFinite(amount)) {
            throw new IllegalArgumentException("amount must be a finite number");
        }
        Map<String, Object> request = LimitRules.request("fn", "reputation.standing", "op", op, "did", did,
                "now", LimitRules.time(clock.instant()), "amount", amount, "config", config);
        return new ReputationScore(did, LimitRules.mustAllow(LimitRules.run(store, request)));
    }
}
