package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The check at the tool, for calls made under task grants (new in
 * 5.0.0). A call refused here uses none of the grant's calls, and one
 * refused before the guard marks its credential used can be sent again.
 */
public final class TaskGrantGuard {

    /** The current epoch of a worker. */
    public interface EpochSource {
        /**
         * The epoch.
         *
         * @param workerDid the worker
         * @return its epoch, or null when this tool does not know the worker
         * @throws Exception when the source cannot answer
         */
        Long epochOf(String workerDid) throws Exception;
    }

    private static final String NO_ANSWER = "the core gave no answer";

    private final Guard guard;
    private final String governorDid;
    private final Map<String, String> amounts = new LinkedHashMap<>();
    private Long maxTaskSeconds;
    private EpochSource epochs;

    /**
     * A check beside a tool's guard.
     *
     * @param guard the tool's guard, usually built from {@link Governor#toolPolicy}
     * @param governorDid the governor whose grants count
     */
    public TaskGrantGuard(Guard guard, String governorDid) {
        this.guard = guard;
        this.governorDid = governorDid;
    }

    /** The longest task grant accepted. Left out: one hour. */
    public TaskGrantGuard maxTaskSeconds(long seconds) {
        this.maxTaskSeconds = seconds;
        return this;
    }

    /** This tool spends what the argument {@code argument} says, whatever the task grant says. */
    public TaskGrantGuard amount(String tool, String argument) {
        amounts.put(tool, argument);
        return this;
    }

    /**
     * Where to ask for a worker's epoch, such as {@code did -> {
     * OptionalLong e = authorityEpochs.epoch(did); return e.isPresent() ?
     * e.getAsLong() : null; }}. A call is then refused unless its grant holds
     * exactly that epoch.
     */
    public TaskGrantGuard epochs(EpochSource epochs) {
        this.epochs = epochs;
        return this;
    }

    /**
     * Decide one call. Run the tool with the arguments of the decision.
     *
     * @param credential the worker's credential, as JSON text
     * @param tool the tool
     * @param arguments the JSON text of the tool's arguments alone
     */
    public Decision check(String credential, String tool, String arguments) {
        return check(credential, tool, arguments, null);
    }

    /** {@link #check(String, String, String)} with a live pass, as {@link Call#livePass} takes it. */
    public Decision check(String credential, String tool, String arguments, String livePass) {
        Map<String, Object> first;
        String resource = null;
        Map<String, Object> checkedArguments = null;
        try {
            first = LimitRules.ask(map("fn", "governor.task", "tool", tool, "arguments", arguments));
            if ("call".equals(first.get("next"))) {
                checkedArguments = JsonReader.objectStrict(arguments);
                resource = (String) first.get("resource");
            }
        } catch (RuntimeException e) {
            first = null;
        }
        if (resource == null) {
            Decision refusal = first == null || !(first.get("answer") instanceof Map)
                    ? Decision.refused(GuardReason.DID_NOT_VERIFY, null, null, tool, null)
                    : answered(first.get("answer"), tool, null);
            return guard.refuseCall(new Call(tool, ""), refusal);
        }
        // A task grant counts for who signed it, so the guard checks the governor with a key it
        // knows, wherever in the chain it stands.
        Call call = new Call(tool, resource).callersByName(List.of(governorDid));
        if (livePass != null) call.livePass(livePass);
        // The grant's rule is asked in the guard's last check, and one of its
        // calls is taken in the guard's take, after the credential is marked
        // used and checked again: a call refused at any step takes no call.
        AtomicReference<Map<String, Object>> counting = new AtomicReference<>();
        AtomicBoolean taken = new AtomicBoolean();
        Decision decision = guard.checkHooked(credential, call, checkedArguments,
                verified -> refusal(credential, tool, arguments, verified, counting),
                verified -> {
                    Map<String, Object> step = counting.get();
                    if (step == null) return unavailable(NO_ANSWER, tool, verified);
                    Decision refusal = count(step, tool, verified);
                    taken.set(refusal == null);
                    return refusal;
                });
        if (decision.allowed() && !taken.get()) {
            // Never a yes that did not take one of the grant's calls.
            return unavailable(NO_ANSWER, tool, decision);
        }
        return decision;
    }

    // A refusal as the core words it.
    private static Decision answered(Object answer, String tool, Decision verified) {
        Map<String, Object> a = GuardNative.object(answer);
        String reason = a.get("reason") instanceof String ? (String) a.get("reason") : GuardReason.DID_NOT_VERIFY;
        return Decision.refused(reason, (String) a.get("detail"), (String) a.get("note"), tool, verified);
    }

    private static Decision unavailable(String note, String tool, Decision verified) {
        return Decision.refused(GuardReason.DID_NOT_VERIFY, "a required store is unavailable", note, tool, verified);
    }

    // What the task grant says of a call the guard would allow: a refusal, or
    // null when it may run. The core's counting step is then put in counting,
    // and counted later, in the guard's take.
    private Decision refusal(String credential, String tool, String arguments, Decision verified,
            AtomicReference<Map<String, Object>> counting) {
        Map<String, Object> request = LimitRules.request("fn", "governor.task", "tool", tool,
                "arguments", arguments, "credential", credential, "governor", governorDid,
                "clockSkewSeconds", guard.clockSkewSeconds(), "amounts", amounts,
                "now", LimitRules.time(guard.now().truncatedTo(ChronoUnit.MICROS)),
                "maxTaskSeconds", maxTaskSeconds);
        Map<String, Object> known = new LinkedHashMap<>();
        if (epochs != null) request.put("epochs", known);
        Map<String, Object> step = LimitRules.ask(request);
        if ("epochs".equals(step.get("next")) && epochs != null) {
            for (String did : GuardNative.texts(step.get("dids"))) {
                known.put(did, epochOf(did));
            }
            step = LimitRules.ask(request);
        }
        if ("done".equals(step.get("next"))) {
            return answered(step.get("answer"), tool, verified);
        }
        if ("mark".equals(step.get("next"))) {
            counting.set(step);
            return null;
        }
        return unavailable(NO_ANSWER, tool, verified);
    }

    // Null: the source does not know the worker. False: the source failed.
    private Object epochOf(String did) {
        try {
            return epochs.epochOf(did);
        } catch (Exception e) {
            LimitRules.keepInterrupt(e);
            return Boolean.FALSE;
        }
    }

    private enum Marked { FIRST, USED, ENDED, FAILED }

    private Marked mark(Object slot) {
        try {
            Map<String, Object> one = GuardNative.object(slot);
            String key = LimitRules.text(one.get("key"));
            Instant until = Instant.EPOCH.plus(Math.round(LimitRules.number(one.get("expiresAt")) * 1e6),
                    ChronoUnit.MICROS);
            Instant now = guard.now();
            if (key.isEmpty()) return Marked.FAILED;
            if (now.isAfter(until)) return Marked.ENDED;
            if (!guard.replayStore().checkAndMark(key, until, now)) return Marked.USED;
            return guard.now().isAfter(until) ? Marked.ENDED : Marked.FIRST;
        } catch (Throwable e) {
            LimitRules.keepInterrupt(e);
            return Marked.FAILED;
        }
    }

    // Note the credential, then use one of the grant's calls.
    private Decision count(Map<String, Object> step, String tool, Decision verified) {
        Instant ends;
        try {
            ends = Instant.parse((String) step.get("endsAt"));
        } catch (RuntimeException e) {
            return answered(step.get("ifFailed"), tool, verified);
        }
        if (guard.now().isAfter(ends)) {
            return answered(step.get("ifEnded"), tool, verified);
        }
        switch (mark(step.get("counted"))) {
            case USED:
                return answered(step.get("ifReplayed"), tool, verified);
            case ENDED:
                return answered(step.get("ifEnded"), tool, verified);
            case FAILED:
                return answered(step.get("ifFailed"), tool, verified);
            default:
        }
        if (!(step.get("slots") instanceof java.util.List)) {
            return answered(step.get("ifFailed"), tool, verified);
        }
        for (Object slot : LimitRules.list(step.get("slots"))) {
            switch (mark(slot)) {
                case FIRST:
                    return guard.now().isAfter(ends) ? answered(step.get("ifEnded"), tool, verified) : null;
                case ENDED:
                    return answered(step.get("ifEnded"), tool, verified);
                case FAILED:
                    return answered(step.get("ifFailed"), tool, verified);
                default:
            }
        }
        return answered(step.get("ifUsedUp"), tool, verified);
    }
}
