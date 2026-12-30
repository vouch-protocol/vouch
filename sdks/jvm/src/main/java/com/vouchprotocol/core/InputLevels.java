package com.vouchprotocol.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Says the level of every part of a request (new in the next release): the
 * owner's word, vouched data, or anything else. The guard is built from
 * {@link Governor#inputPolicy}.
 */
public final class InputLevels {

    // Each round judges one more part, so this is far past any request.
    private static final int MAX_ROUNDS = 100_000;

    private static final String NOT_TRUSTED = "not a trusted input";

    private final Guard guard;
    private final String ownerDid;
    private String workerDid;
    private String ownerMode;
    private Long level1BudgetBytes;

    /**
     * Levels for one owner.
     *
     * @param guard the governor's guard
     * @param ownerDid the owner
     */
    public InputLevels(Guard guard, String ownerDid) {
        this.guard = guard;
        this.ownerDid = ownerDid;
    }

    /** The governed agent: whatever it signs is level 0. */
    public InputLevels workerDid(String workerDid) {
        this.workerDid = workerDid;
        return this;
    }

    /**
     * {@code strict} (the default) refuses an unsigned owner request;
     * {@code compatible} accepts it and records that it was unsigned.
     */
    public InputLevels ownerMode(String ownerMode) {
        this.ownerMode = ownerMode;
        return this;
    }

    /** The most bytes of vouched data one request may carry. */
    public InputLevels level1BudgetBytes(long bytes) {
        this.level1BudgetBytes = bytes;
        return this;
    }

    /**
     * The assignment of a request.
     *
     * @param request {@code {"owner_policy", "owner_signature"?, "peer_inputs"?,
     *     "untrusted_inputs"?, "worker_outputs"?}} as JSON text
     * @return {@code {"spans", "denied", ...}} as JSON text
     */
    public String assign(String request) {
        String asked = LimitRules.object(request, "request");
        List<Object> results = new ArrayList<>();
        for (int round = 0; round < MAX_ROUNDS; round++) {
            Map<String, Object> step = LimitRules.askText(ask(asked, results, null));
            Object next = step.get("next");
            if ("done".equals(next)) {
                return LimitRules.json(step.get("assignment"));
            }
            if (!"check".equals(next)) break;
            results.add(checked(asked, results, step));
        }
        throw LimitRules.noStep();
    }

    private String ask(String request, List<Object> results, Map<String, Object> judge) {
        return LimitRules.with(LimitRules.request("fn", "governor.levels", "owner", ownerDid, "worker", workerDid,
                "ownerMode", ownerMode, "level1BudgetBytes", level1BudgetBytes, "results", results, "judge", judge),
                "request", request);
    }

    // One envelope, through the guard. The level is judged after every guard
    // check and before the credential is marked used.
    private Map<String, Object> checked(String request, List<Object> results, Map<String, Object> step) {
        Call call = new Call(LimitRules.text(step.get("action")), LimitRules.text(step.get("resource")));
        Object credential = step.get("credential");
        String text = credential instanceof String ? (String) credential : GuardNative.write(credential);
        Decision decision = guard.checkHooked(text, call, null, first -> {
            Map<String, Object> judge = TrustNative.map("passport", first.passport());
            Map<String, Object> judged = LimitRules.askText(ask(request, results, judge));
            if (LimitRules.allowed(judged)) return null;
            return Decision.refused(NOT_TRUSTED, (String) judged.get("reason"), null, call.action(), first);
        });
        return TrustNative.map("allowed", decision.allowed(), "reason", decision.reason(),
                "detail", decision.detail(), "issuer", decision.issuer(), "passport", decision.passport());
    }
}
