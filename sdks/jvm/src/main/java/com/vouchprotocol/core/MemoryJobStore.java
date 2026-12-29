package com.vouchprotocol.core;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * The job counter in this process. Each call is one locked step around the
 * core's {@code job.takeStep}, which makes every decision (the counts, which
 * request a call waits on, and whether an owner's approval still checks
 * out), so it decides exactly as every other language's counter does. This
 * class only keeps what the core says to keep. One store can be used from
 * every thread.
 *
 * <pre>
 *   MemoryJobStore store = new MemoryJobStore();
 *   Guard guard = new Guard(policy, new Guard.Options().jobStore(store));
 * </pre>
 */
public final class MemoryJobStore implements JobStore {

    private static final class Line {
        Object n = 0L;
        Object total = 0L;
        final Set<String> values = new HashSet<>();
    }

    private final String storeId;
    private final Object lock = new Object();
    private final Map<String, Line> lines = new HashMap<>();
    private final Set<String> creds = new HashSet<>();
    private final List<Map<String, Object>> requests = new ArrayList<>();
    private final Map<String, Integer> calls = new HashMap<>();
    private final Map<String, Map<String, Object>> approvals = new HashMap<>();
    private final Set<String> used = new HashSet<>();
    private final Map<String, Map<String, Object>> members = new HashMap<>();
    private boolean stopped;
    // The cards a signed stop ended here, by card digest.
    private final java.util.SortedSet<String> stoppedCards = new java.util.TreeSet<>();
    private final String boot;

    /** A store with a new id. */
    public MemoryJobStore() {
        this(null);
    }

    /**
     * A store with this id.
     *
     * @param storeId the id a card's {@code countedAt.store} names, or null for a new one
     */
    public MemoryJobStore(String storeId) {
        this(storeId, null);
    }

    /**
     * A store with this id, and this start's own boot text.
     *
     * <p>A store in memory forgets everything when the process ends (its counts,
     * its stops and the yeses it used), so each start gets its own boot text, and
     * it goes into the id of every request filed at a device on its own: a yes
     * signed before a restart names an id that no longer exists, and is no yes.
     * Apply the owner's stop files again when the process starts.
     *
     * @param storeId the id a card's {@code countedAt.store} names, or null for a new one
     * @param boot this start's text, or null for a new random one; give "" only when
     *     what the store holds is kept across restarts some other way
     */
    public MemoryJobStore(String storeId, String boot) {
        this.storeId = storeId != null ? storeId : (String) Job.newIds().get("storeId");
        this.boot = boot != null ? boot : (String) Job.newIds().get("cardId");
    }

    /** Whether calls under the card of this check (or request) may not run here. */
    private boolean stoppedFor(Map<String, Object> check) {
        Object digest = check.get("cardDigest");
        return stopped || (digest instanceof String && stoppedCards.contains(digest));
    }

    @Override
    public String storeId() {
        return storeId;
    }

    /** The store a check is counted at: a device's own store, else the card's hub. */
    private static Object countingStore(Map<String, Object> check) {
        Object own = check.get("countStore");
        return own != null ? own : check.get("cardStore");
    }

    private static String answer(String answer) {
        return "{\"answer\":" + GuardNative.write(answer) + "}";
    }

    /** The open request kept under a request key, and its approval. */
    private Map<String, Object>[] open(String key) {
        @SuppressWarnings("unchecked")
        Map<String, Object>[] out = (Map<String, Object>[]) new Map<?, ?>[2];
        Integer n = calls.get(key);
        if (n == null) return out;
        Map<String, Object> request = requests.get(n - 1);
        if (used.contains((String) request.get("requestId"))) return out;
        out[0] = request;
        out[1] = approvals.get((String) request.get("requestId"));
        return out;
    }

    private void recordMembers(Map<String, Object> check) {
        Object family = check.get("family");
        if (!(family instanceof List)) return;
        for (Object one : (List<?>) family) {
            if (!(one instanceof Map)) continue;
            Map<String, Object> member = GuardNative.object(one);
            Object did = member.get("did");
            if (did instanceof String && !members.containsKey(did)) {
                members.put((String) did, new LinkedHashMap<>(member));
            }
        }
    }

    @Override
    public String take(String checkJson, String argumentsJson, String now) {
        Map<String, Object> check = JsonReader.objectStrict(checkJson);
        Map<String, Object> arguments = JsonReader.objectStrict(argumentsJson == null ? "{}" : argumentsJson);
        synchronized (lock) {
            if (!storeId.equals(countingStore(check))) return answer("wrong_store");
            String key = String.valueOf(check.get("requestKey"));
            Map<String, Object> stored = new LinkedHashMap<>();
            Object takes = check.get("takes");
            if (takes instanceof List) {
                for (Object one : (List<?>) takes) {
                    Map<String, Object> t = GuardNative.object(one);
                    String keyHex = (String) t.get("keyHex");
                    Line line = lines.getOrDefault(keyHex, new Line());
                    Map<String, Object> entry = new LinkedHashMap<>();
                    entry.put("n", line.n);
                    entry.put("total", line.total);
                    Object digest = t.get("valueDigest");
                    if (digest != null) entry.put("valueSeen", line.values.contains((String) digest));
                    stored.put(keyHex, entry);
                }
            }
            Map<String, Object>[] open = open(key);
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("check", check);
            request.put("arguments", arguments);
            request.put("stored", stored);
            request.put("credentialSeen", creds.contains(String.valueOf(check.get("credentialKey"))));
            request.put("request", open[0]);
            request.put("approval", open[1]);
            request.put("stopped", stoppedFor(check));
            request.put("now", now != null ? now : Job.time(Instant.now()));
            Map<String, Object> step = Job.ask("job.takeStep", request);
            Map<String, Object> out = new LinkedHashMap<>();
            String said = (String) step.get("answer");
            out.put("answer", said);
            if (step.containsKey("full")) out.put("full", step.get("full"));
            if ("allowed".equals(said)) {
                Object use = step.get("useApproval");
                if (use != null) {
                    used.add((String) use);
                    calls.remove(key);
                    out.put("usedApproval", use);
                }
                Object writes = step.get("writes");
                if (writes instanceof List) {
                    for (Object one : (List<?>) writes) {
                        Map<String, Object> write = GuardNative.object(one);
                        Line line = lines.computeIfAbsent((String) write.get("keyHex"), k -> new Line());
                        line.n = write.get("n");
                        line.total = write.get("total");
                        Object value = write.get("value");
                        if (value != null) line.values.add((String) value);
                    }
                }
                creds.add(String.valueOf(check.get("credentialKey")));
            } else if (step.get("newRequest") != null) {
                int n = requests.size() + 1;
                Map<String, Object> made = new LinkedHashMap<>(GuardNative.object(step.get("newRequest")));
                // At a device on its own the id comes from the request itself.
                String requestId = made.get("store") instanceof String
                        ? (String) Job.ask("job.requestId", "cardDigest", made.get("cardDigest"), "store",
                                made.get("store"), "requestKey", key, "n", (long) n, "boot", boot).get("requestId")
                        : (String) Job.newIds().get("cardId");
                made.put("n", (long) n);
                made.put("requestId", requestId);
                requests.add(made);
                calls.put(key, n);
                out.put("request", (long) n);
            } else if (step.get("request") != null) {
                out.put("request", step.get("request"));
            }
            recordMembers(check);
            return GuardNative.write(out);
        }
    }

    @Override
    public String free(String checkJson) {
        Map<String, Object> check = JsonReader.objectStrict(checkJson);
        synchronized (lock) {
            if (!storeId.equals(countingStore(check))) return answer("wrong_store");
            if (stoppedFor(check)) return answer("stopped");
            recordMembers(check);
            return answer("allowed");
        }
    }

    @Override
    public void stop(String stopJson, String cardJson, String now) {
        synchronized (lock) {
            if (stopJson != null) {
                Map<String, Object> request = new LinkedHashMap<>();
                request.put("stop", JsonReader.objectStrict(stopJson));
                request.put("card", JsonReader.objectStrict(cardJson == null ? "{}" : cardJson));
                request.put("storeId", storeId);
                request.put("now", now != null ? now : Job.time(Instant.now()));
                // A signed stop ends the card it was signed for, and no other.
                Object digest = Job.ask("job.stopVerify", request).get("cardDigest");
                if (!(digest instanceof String)) throw new Vouch.VouchException("the core named no card for this stop");
                stoppedCards.add((String) digest);
                return;
            }
            stopped = true;
        }
    }

    @Override
    public String read() {
        synchronized (lock) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("storeId", storeId);
            out.put("stopped", stopped);
            List<Object> held = new ArrayList<>();
            for (Map.Entry<String, Line> e : new TreeMap<>(lines).entrySet()) {
                Map<String, Object> line = new LinkedHashMap<>();
                line.put("keyHex", e.getKey());
                line.put("n", e.getValue().n);
                line.put("total", e.getValue().total);
                line.put("values", (long) e.getValue().values.size());
                held.add(line);
            }
            out.put("lines", held);
            List<Object> filed = new ArrayList<>();
            for (Map<String, Object> request : requests) {
                Map<String, Object> one = new LinkedHashMap<>(request);
                one.put("approved", approvals.containsKey((String) request.get("requestId")));
                one.put("used", used.contains((String) request.get("requestId")));
                filed.add(one);
            }
            out.put("requests", filed);
            out.put("members", new ArrayList<>(new TreeMap<>(members).values()));
            if (!stoppedCards.isEmpty()) out.put("stoppedCards", new ArrayList<Object>(stoppedCards));
            return GuardNative.write(out);
        }
    }

    @Override
    public void approve(long n, String approvalJson, String cardJson, String now) {
        Map<String, Object> approval = JsonReader.objectStrict(approvalJson);
        Map<String, Object> card = JsonReader.objectStrict(cardJson);
        synchronized (lock) {
            if (n < 1 || n > requests.size()) throw new Vouch.VouchException("there is no request " + n);
            Map<String, Object> request = requests.get((int) n - 1);
            if (stoppedFor(request)) throw new Vouch.VouchException("this job was stopped, so nothing can be approved");
            String when = now != null ? now : Job.time(Instant.now());
            Job.ask("approval.verify", "approval", approval, "card", card, "request", request, "now", when);
            String id = (String) request.get("requestId");
            if (used.contains(id)) throw new Vouch.VouchException("request " + n + " was approved and used already");
            Map<String, Object> kept = approvals.get(id);
            if (kept != null) {
                boolean stillGood = true;
                try {
                    Job.ask("approval.verify", "approval", kept, "card", card, "request", request, "now", when);
                } catch (Vouch.VouchException ranOut) {
                    stillGood = false; // it ran out: the new yes takes its place
                }
                if (stillGood) throw new Vouch.VouchException("request " + n + " is approved already");
            }
            approvals.put(id, new LinkedHashMap<>(approval));
        }
    }
}
