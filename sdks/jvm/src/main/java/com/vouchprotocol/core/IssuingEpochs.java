package com.vouchprotocol.core;

import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

/**
 * The governor's side of each worker's epoch (new in 5.0.0): stored,
 * published to every tool, and only then used. A cancel succeeds only when the
 * tools confirm the new epoch. Give it a store that outlives the program, so a
 * restart carries on.
 */
public final class IssuingEpochs {

    // Cancels that could not be stored, for every object in this program: by
    // governor and worker, the number of the latest one.
    private static final Map<List<String>, Long> UNSTORED = new ConcurrentHashMap<>();
    private static final AtomicLong CANCELS = new AtomicLong();

    // The rule bounds its own rounds; this is far past them.
    private static final int MAX_ROUNDS = 200;

    private final AgentIdentity governor;
    private final Function<String, List<Long>> publish;
    private final LimitStore store;
    private final Long validSeconds;
    private final boolean postQuantum;
    private final Set<String> started = new HashSet<>();
    // For each worker, the highest epoch the tools answered this object.
    private final Map<String, Long> seen = new HashMap<>();

    /** As {@link #IssuingEpochs(AgentIdentity, Function, LimitStore, Long)}, with the process's memory store. */
    public IssuingEpochs(AgentIdentity governor, Function<String, List<Long>> publish) {
        this(governor, publish, null, null);
    }

    /**
     * The epochs of one governor's workers.
     *
     * @param governor the governor, who signs
     * @param publish delivers a signed state (JSON text) to every tool and answers with the epoch each
     *     one holds, see {@link Governor#publishTo}
     * @param store where the epochs are kept, or null for the process's memory store
     * @param validSeconds how long each published state lasts, or null for 300 seconds
     */
    public IssuingEpochs(AgentIdentity governor, Function<String, List<Long>> publish, LimitStore store,
            Long validSeconds) {
        this(governor, publish, store, validSeconds, true);
    }

    /**
     * {@link #IssuingEpochs(AgentIdentity, Function, LimitStore, Long)}, with {@code postQuantum} false to
     * sign each state with the Ed25519 key alone (new in 5.1.0). The states are otherwise signed with both
     * keys, and the tools check them with both.
     */
    public IssuingEpochs(AgentIdentity governor, Function<String, List<Long>> publish, LimitStore store,
            Long validSeconds,
            boolean postQuantum) {
        this.postQuantum = postQuantum;
        this.governor = Objects.requireNonNull(governor, "governor");
        this.publish = Objects.requireNonNull(publish, "publish");
        this.store = LimitRules.storeOrShared(store);
        this.validSeconds = validSeconds;
    }

    private List<String> markOf(String worker) {
        return List.of(governor.did(), worker);
    }

    private boolean unsure(String worker) {
        return UNSTORED.containsKey(markOf(worker));
    }

    // Take away the mark of a cancel that failed before this number was taken.
    private void through(String worker, long number) {
        UNSTORED.computeIfPresent(markOf(worker), (key, mark) -> mark < number ? null : mark);
    }

    /**
     * Publish the worker's epoch and give the one to issue under. A second start
     * of one worker is refused: raise its epoch with {@link #cancel}.
     *
     * @throws EpochNotConfirmedException when there is no epoch to issue under
     */
    public synchronized long start(String workerDid) {
        if (started.contains(workerDid)) {
            throw new IllegalStateException("this worker was already started; raise its epoch with cancel");
        }
        boolean unsure = unsure(workerDid);
        if (unsure) {
            // Finish the cancel that was not stored, so the epoch it was meant
            // to end is never published as open again.
            try {
                long epoch = cancel(workerDid);
                started.add(workerDid);
                return epoch;
            } catch (EpochNotConfirmedException e) {
                if (!e.reasons().contains("worker_unknown")) throw e;
            }
        }
        long number = CANCELS.incrementAndGet();
        long epoch = epochOf(drive("start", workerDid, unsure));
        if (unsure) through(workerDid, number);
        started.add(workerDid);
        return epoch;
    }

    /**
     * End the worker's tasks, and give its new epoch once every tool has it.
     *
     * @throws EpochNotConfirmedException when the tools did not confirm it
     */
    public synchronized long cancel(String workerDid) {
        long number = CANCELS.incrementAndGet();
        Map<String, Object> answer = null;
        try {
            answer = drive("cancel", workerDid, unsure(workerDid));
        } finally {
            if (answer == null || Boolean.TRUE.equals(answer.get("unstored"))) {
                UNSTORED.merge(markOf(workerDid), number, Math::max);
            }
        }
        long epoch = epochOf(answer);
        through(workerDid, number);
        return epoch;
    }

    /**
     * The epoch to issue this worker's grants under.
     *
     * @throws EpochNotConfirmedException when it has none: never started, or its
     *     newest state is not yet everywhere
     */
    public synchronized long read(String workerDid) {
        return epochOf(drive("read", workerDid, unsure(workerDid)));
    }

    static long epochOf(Map<String, Object> answer) {
        Object epoch = JsonReader.member(answer.get("numbers"), "epoch");
        if (!LimitRules.allowed(answer) || !(epoch instanceof Long) || (Long) epoch < 0) {
            throw new EpochNotConfirmedException(LimitRules.reasons(answer));
        }
        return (Long) epoch;
    }

    // The loop of governor.epoch.
    private Map<String, Object> drive(String op, String worker, boolean cancelUnsure) {
        Object state = null;
        Object published = null;
        Object stored = null;
        int swaps = 0;
        for (int round = 0; round < MAX_ROUNDS; round++) {
            Map<String, Object> step = LimitRules.ask(LimitRules.request("fn", "governor.epoch", "op", op,
                    "governor", governor.did(), "worker", worker, "cancelUnsure", cancelUnsure,
                    "validSeconds", validSeconds, "now", LimitRules.time(Instant.now()),
                    "seen", seen.get(worker), "state", state, "published", published, "stored", stored));
            Object heard = step.get("heard");
            if (heard != null) {
                // The rule took the tools' answer: remember the highest epoch.
                if (!(heard instanceof Long) || (Long) heard < 0) throw LimitRules.noStep();
                seen.merge(worker, (Long) heard, Math::max);
            }
            Object next = step.get("next");
            if ("done".equals(next)) {
                return GuardNative.object(step.get("answer"));
            } else if ("read".equals(next) && stored == null) {
                stored = LimitRules.readStored(store, step.get("key"));
                if (stored == null) return GuardNative.object(step.get("ifFailed"));
            } else if ("publish".equals(next)) {
                published = told(GuardNative.write(LimitRules.attach(governor, step, postQuantum)));
                state = step.get("state");
                stored = null;
            } else if ("swap".equals(next)) {
                stored = null;
                Boolean wrote = LimitRules.swap(store, step);
                if (wrote == null) return GuardNative.object(step.get("ifFailed"));
                if (!wrote) {
                    if (++swaps >= LimitRules.MAX_SWAPS) return GuardNative.object(step.get("ifBusy"));
                    LimitRules.stepAside(swaps);
                } else if (step.get("then") != null) {
                    state = step.get("then");
                    published = null;
                } else {
                    return GuardNative.object(step.get("ifSwapped"));
                }
            } else {
                break;
            }
        }
        throw LimitRules.noStep();
    }

    // Publish a state. The rule checks what the tools answered and says which
    // epoch to remember (heard).
    private Map<String, Object> told(String state) {
        try {
            List<Long> told = publish.apply(state);
            if (told == null || told.isEmpty()) {
                return TrustNative.map("told", null);
            }
            for (Long one : told) {
                if (one == null) throw new IllegalArgumentException("an epoch is missing");
            }
            return TrustNative.map("told", told);
        } catch (RuntimeException e) {
            return TrustNative.map("failed", true);
        }
    }
}
