package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.util.List;
import java.util.Map;

/** The holders of the pace control, and how many of them must agree (new in the next release). */
public final class QuorumPolicy {

    private final List<String> holders;
    private final long minimum;

    /**
     * A quorum.
     *
     * @param holders the DIDs of the holders
     * @param minimum how many of them must sign
     * @throws Vouch.VouchException for a quorum that could not protect anything
     */
    public QuorumPolicy(List<String> holders, int minimum) {
        Map<String, Object> checked =
                LimitRules.ask(map("fn", "pacing.pace.quorumPolicy", "holders", holders, "minimum", minimum));
        this.holders = List.copyOf(GuardNative.texts(checked.get("holders")));
        this.minimum = (long) LimitRules.number(checked.get("minimum"));
    }

    /**
     * The holders.
     *
     * @return their DIDs
     */
    public List<String> holders() {
        return holders;
    }

    /**
     * How many must sign.
     *
     * @return the number
     */
    public long minimum() {
        return minimum;
    }

    Map<String, Object> toMap() {
        return map("holders", holders, "minimum", minimum);
    }
}
