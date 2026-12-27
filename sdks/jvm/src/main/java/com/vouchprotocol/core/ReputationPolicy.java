package com.vouchprotocol.core;

import java.util.LinkedHashMap;
import java.util.Map;

/** How good a score must be (new in the next release). */
public final class ReputationPolicy {
    private final String stakes;
    private final Map<String, Object> thresholds;

    private ReputationPolicy(String stakes, Map<String, Object> thresholds) {
        this.stakes = stakes;
        this.thresholds = thresholds;
    }

    /**
     * Your own thresholds.
     *
     * @param minComposite the lowest overall score
     * @param minDimensions the lowest score of each named dimension, or null
     * @param maxAgeSeconds how old a signed score may be, or null
     */
    public ReputationPolicy(double minComposite, Map<String, Double> minDimensions, Long maxAgeSeconds) {
        this.stakes = null;
        finite(minComposite);
        if (minDimensions != null) minDimensions.values().forEach(ReputationPolicy::finite);
        this.thresholds = LimitRules.request("minComposite", minComposite,
                "minDimensions", minDimensions == null ? null : new LinkedHashMap<>(minDimensions),
                "maxAgeSeconds", maxAgeSeconds);
    }

    // A number that JSON cannot hold must not read as no threshold.
    private static void finite(Double number) {
        if (number == null || !Double.isFinite(number)) {
            throw new IllegalArgumentException("policy thresholds must be finite numbers");
        }
    }

    /**
     * The usual policy for {@code high}, {@code medium} or {@code low} stakes.
     * Another word is refused when the policy is used.
     *
     * @param level the stakes
     * @return the policy
     */
    public static ReputationPolicy forStakes(String level) {
        return new ReputationPolicy(level, null);
    }

    void addTo(Map<String, Object> request) {
        if (thresholds == null) {
            request.put("stakes", stakes);
        } else {
            request.put("policy", thresholds);
        }
    }
}
