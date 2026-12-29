package com.vouchprotocol.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * What {@link PaceKeeper#accept} found (new in the next release). A refusal never
 * means "use your default rate": keep the last pace you had, or the stricter of
 * that and your rate for a stale pace.
 */
public final class PaceAnswer {
    private final boolean allowed;
    private final List<String> reasons;
    private final String pace;
    private final String storedPace;
    private final boolean changed;
    private final List<List<String>> candidates;

    PaceAnswer(Map<String, Object> answer) {
        this.allowed = LimitRules.allowed(answer);
        this.reasons = LimitRules.reasons(answer);
        this.pace = LimitRules.json(answer.get("pace"));
        this.storedPace = LimitRules.json(answer.get("storedPace"));
        this.changed = Boolean.TRUE.equals(answer.get("changed"));
        List<List<String>> each = new ArrayList<>();
        for (Object one : LimitRules.array(answer.get("candidates"))) {
            each.add(Collections.unmodifiableList(GuardNative.texts(one)));
        }
        this.candidates = Collections.unmodifiableList(each);
    }

    /**
     * Whether a pace is in force and safely kept.
     *
     * @return true only then
     */
    public boolean allowed() {
        return allowed;
    }

    /**
     * Why not.
     *
     * @return the codes, empty when allowed
     */
    public List<String> reasons() {
        return reasons;
    }

    /**
     * The pace in force.
     *
     * @return the record as JSON text, or null
     */
    public String pace() {
        return pace;
    }

    /**
     * The pace the store holds, as far as this answer knows.
     *
     * @return the record as JSON text, or null
     */
    public String storedPace() {
        return storedPace;
    }

    /**
     * Whether the stored pace changed.
     *
     * @return true when it did
     */
    public boolean changed() {
        return changed;
    }

    /**
     * The reasons of each candidate, in the order they were given.
     *
     * @return one list per candidate
     */
    public List<List<String>> candidates() {
        return candidates;
    }
}
