package com.vouchprotocol.core;

import java.util.Map;

/**
 * A compiled task (new in the next release): the signed grant chain for each
 * tool, where each argument came from, and the hash of the policy.
 */
public final class TaskPlan {
    private final Map<String, String> grants;
    private final String sources;
    private final String policyHash;
    private final long validSeconds;

    TaskPlan(Map<String, String> grants, String sources, String policyHash, long validSeconds) {
        this.grants = Map.copyOf(grants);
        this.sources = sources;
        this.policyHash = policyHash;
        this.validSeconds = validSeconds;
    }

    /** For each tool, the grant chain to give the worker, as JSON text. */
    public Map<String, String> grants() {
        return grants;
    }

    /** Where each argument came from, as JSON text. */
    public String sources() {
        return sources;
    }

    /** The hash of the compiled policy. */
    public String policyHash() {
        return policyHash;
    }

    /** How long the grants last. */
    public long validSeconds() {
        return validSeconds;
    }
}
