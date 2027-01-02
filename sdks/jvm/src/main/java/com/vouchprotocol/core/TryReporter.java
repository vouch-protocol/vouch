package com.vouchprotocol.core;

import java.time.Clock;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.logging.Logger;

/**
 * A guard's reports of tries, sent to the vitals service a job card counts at.
 *
 * <p>When a card names the guard in {@code watchedBy}, each call it refuses as
 * outside the card ({@code job.isTry}) is reported, with the signed call, its
 * arguments, its job pass and its session proof. The vitals service checks each
 * one again and may pause that agent. One thread of its own sends them: a report
 * never holds up or changes the guard's answer. One that cannot be sent is
 * logged and sent again with the next try. The core decides which calls go in a
 * report ({@code job.reportNote}), so every language reports the same calls.
 * This is Python's {@code vouch.guard._reports.TryReporter}, in Java.
 */
final class TryReporter {
    private static final Logger LOGGER = Logger.getLogger("vouch.guard");
    /** The most tries one report carries (the core's limit). */
    static final int MAX_TRIES = 8;
    /** The most agents whose unsent tries are kept at once. */
    static final int MAX_KEPT = 1000;
    /** The most reports waiting to be sent. */
    static final int MAX_WAITING = 1000;

    private static final class Try {
        final String mark;
        final Object attempt;

        Try(String mark, Object attempt) {
            this.mark = mark;
            this.attempt = attempt;
        }
    }

    private static final class Send {
        final List<String> key;
        final Object card;

        Send(List<String> key, Object card) {
            this.key = key;
            this.card = card;
        }
    }

    private final AgentIdentity identity;
    private final boolean postQuantum;
    // The store for one card: with the vitals service's key the card names.
    private final Function<Object, ReportTaker> storeFor;
    private final Clock clock;
    private final Object lock = new Object();
    // (card digest, agent) -> the tries not yet sent, oldest first.
    private final LinkedHashMap<List<String>, List<Try>> unsent = new LinkedHashMap<>();
    private final Set<String> sent = new HashSet<>();
    private final ArrayDeque<String> sentOrder = new ArrayDeque<>();
    private final BlockingQueue<Send> waiting = new ArrayBlockingQueue<>(MAX_WAITING);
    private final AtomicLong done = new AtomicLong();
    private Thread worker;

    /**
     * {@code clock} dates each report: the guard passes its own clock. Reports
     * are signed with both of the identity's keys, or with the Ed25519 key alone
     * when {@code postQuantum} is false. Refused now when they cannot be signed:
     * such a report would never be sent.
     */
    TryReporter(AgentIdentity identity, boolean postQuantum, Function<Object, ReportTaker> storeFor, Clock clock) {
        if (postQuantum) identity.liveMldsaKey("a guard's report", "set signing.hybrid to false in the policy");
        this.identity = identity;
        this.postQuantum = postQuantum;
        this.storeFor = storeFor;
        this.clock = clock;
    }

    /** One refused call: reported when it is a try under a card that names this guard. Never throws. */
    void note(Object credential, Object call, Map<String, Object> arguments, String code) {
        try {
            if (!(credential instanceof String) || code == null) return;
            Map<String, Object> ask = new LinkedHashMap<>();
            ask.put("guard", identity.did());
            ask.put("code", code);
            ask.put("credential", JsonReader.parseStrict((String) credential));
            if (arguments != null) ask.put("arguments", arguments);
            if (call instanceof Map) {
                for (String name : new String[] {"livePass", "sessionProof"}) {
                    Object given = ((Map<?, ?>) call).get(name);
                    if (given instanceof String) {
                        try {
                            given = JsonReader.parseStrict((String) given);
                        } catch (RuntimeException e) {
                            given = null;
                        }
                    }
                    if (given instanceof Map || (given instanceof List && name.equals("sessionProof"))) {
                        ask.put(name, given);
                    }
                }
            }
            Object found = Job.ask("job.reportNote", ask).get("try");
            if (!(found instanceof Map)) return;
            Map<?, ?> t = (Map<?, ?>) found;
            List<String> key = Arrays.asList((String) t.get("job"), (String) t.get("member"));
            String mark = (String) t.get("mark");
            synchronized (lock) {
                if (sent.contains(mark)) return;
                List<Try> tries = unsent.computeIfAbsent(key, k -> new ArrayList<>());
                for (Try kept : tries) {
                    if (kept.mark.equals(mark)) return;
                }
                tries.add(new Try(mark, t.get("attempt")));
                while (tries.size() > MAX_TRIES) tries.remove(0);
                while (unsent.size() > MAX_KEPT) unsent.remove(unsent.keySet().iterator().next());
                if (!waiting.offer(new Send(key, t.get("card")))) {
                    LOGGER.warning("Vouch Protocol: too many reports waiting; this one goes with the next");
                    return;
                }
                if (worker == null) {
                    worker = new Thread(this::run, "vouch-try-reports");
                    worker.setDaemon(true);
                    worker.start();
                }
            }
        } catch (RuntimeException e) {
            LOGGER.warning("Vouch Protocol: a try could not be noted for its report (" + e.getMessage() + ")");
        }
    }

    /** How many reports were sent and signed as read by the vitals service. */
    long sent() {
        return done.get();
    }

    private void run() {
        while (true) {
            Send next;
            try {
                next = waiting.take();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            send(next);
        }
    }

    private void send(Send next) {
        List<Try> batch;
        synchronized (lock) {
            List<Try> tries = unsent.get(next.key);
            batch = tries == null ? new ArrayList<>() : new ArrayList<>(tries);
        }
        if (batch.isEmpty()) return;
        try {
            List<Object> tries = new ArrayList<>();
            for (Try t : batch) tries.add(t.attempt);
            Map<String, Object> ask = new LinkedHashMap<>();
            ask.put("kind", "guard");
            ask.put("by", identity.did());
            ask.put("seed", identity.reportSeedHex());
            ask.put("job", next.key.get(0));
            ask.put("member", next.key.get(1));
            ask.put("tries", tries);
            ask.put("now", Job.time(clock.instant()));
            if (postQuantum) {
                String[] pair = identity.mldsaPair();
                ask.put("mldsaSecretKey", pair[0]);
                ask.put("mldsaPublicKey", pair[1]);
            } else {
                ask.put("postQuantum", false);
            }
            Map<String, Object> made = Job.ask("job.reportBuild", ask);
            ask.clear();  // drops the keys
            storeFor.apply(next.card).report(GuardNative.write(made.get("report")), GuardNative.write(next.card));
        } catch (RuntimeException e) {
            LOGGER.warning("Vouch Protocol: a report of " + batch.size() + " tries by " + next.key.get(1)
                    + " could not be sent (" + e.getMessage() + "); it goes with the next try");
            return;
        }
        synchronized (lock) {
            List<Try> tries = unsent.get(next.key);
            if (tries != null) {
                Set<String> marks = new HashSet<>();
                for (Try b : batch) marks.add(b.mark);
                tries.removeIf(t -> marks.contains(t.mark));
                if (tries.isEmpty()) unsent.remove(next.key);
            }
            for (Try b : batch) {
                if (sent.add(b.mark)) sentOrder.add(b.mark);
            }
            while (sentOrder.size() > MAX_KEPT * MAX_TRIES) sent.remove(sentOrder.poll());
        }
        done.incrementAndGet();
    }
}
