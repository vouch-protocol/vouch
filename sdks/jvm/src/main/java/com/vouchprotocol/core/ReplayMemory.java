package com.vouchprotocol.core;

import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

/**
 * The short-lived credentials a {@link AgentIdentity} has accepted (replay key to
 * keep-until, epoch seconds), the same rule as the Python, TypeScript and Go
 * replay stores. An entry is kept two minutes after its end. When the clock is
 * set back to before the end of an entry that was dropped, it cannot say what
 * was used before, so it refuses until the clock is past that end.
 */
final class ReplayMemory {
    /** Seconds an entry is kept after its end (the same in every language). */
    static final double KEEP_ENDED_SECONDS = 120;

    private final Map<String, Double> seen = new HashMap<>();
    // The latest end of any entry that is no longer held.
    private double dropped = Double.NEGATIVE_INFINITY;

    /**
     * Record {@code key} until {@code expires}. True for a first use; false for a
     * replay, or when the clock was set back and it cannot say.
     */
    synchronized boolean remember(String key, double expires, double now) {
        Double until = seen.get(key);
        if (until != null && now <= until) {
            return false;
        }
        if (now <= dropped) {
            return false;
        }
        for (Iterator<Double> it = seen.values().iterator(); it.hasNext();) {
            double end = it.next();
            if (end < now - KEEP_ENDED_SECONDS) {
                it.remove();
                dropped = Math.max(dropped, end);
            }
        }
        Double kept = seen.get(key);
        seen.put(key, kept == null ? expires : Math.max(kept, expires));
        return true;
    }
}
