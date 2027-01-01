package com.vouchprotocol.core;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.logging.Logger;

/**
 * The guard for a robot's tools (Gemini Robotics-ER 2 function calls).
 *
 * <p>Gemini Robotics-ER 2 plans a task and asks for robot tools with function
 * calls. RobotTools sits between that call and the hardware. It checks each
 * call in the Vouch Protocol core (no emergency stop, a fresh heartbeat, a
 * grant that covers the tool and still holds, the point inside the signed
 * work area, force and speed inside the signed limits, the call rate, a
 * person's signed approval when the tool needs one) and runs the tool only
 * when every check passes. A refused call never reaches the hardware: the
 * model gets the refusal in plain words, so it can plan another step. Every
 * decision goes into a hash-chained audit trail.
 *
 * <p>Vouch Protocol is the permission and record layer. It is not collision
 * avoidance and not a safety-rated controller: keep the robot's own emergency
 * stop, limits and safety controller in place.
 *
 * <p>The guard holds a copy of the robot's seed and ML-DSA secret key.
 * {@link #close()} wipes them. A call that signs takes a second copy for that
 * call only and wipes it after.
 */
public final class RobotTools implements AutoCloseable {

    /** The {@link RobotToolsOptions#onRecord} sink did not take a line. */
    private static final class RecordNotTaken extends RuntimeException {
        private static final long serialVersionUID = 1L;

        RecordNotTaken() {
            super("the record was not taken");
        }
    }

    private static final class LastRun {
        final String key;
        final String callId;
        boolean done;
        boolean ok;
        Object result;
        long finishedMs;

        LastRun(String key, String callId) {
            this.key = key;
            this.callId = callId;
        }

        Map<String, Object> json() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("key", key);
            m.put("callId", callId);
            m.put("done", done);
            m.put("ok", ok);
            m.put("finishedMs", finishedMs);
            return m;
        }
    }

    private static final Logger LOGGER = Logger.getLogger("vouch.guard");

    private final String robotDid;
    private final byte[] seed;
    /** The robot's ML-DSA key pair, null with the opt-out. */
    private final byte[] mldsaSecret;
    private final byte[] mldsaPublic;
    private boolean closed;
    private final Object grant;
    private final Object trust;
    private final Map<String, RobotTool> tools = new LinkedHashMap<>();
    private final Map<String, Map<String, Object>> specs = new LinkedHashMap<>();
    private final Object resource;
    private final List<Map<String, Object>> declarations;
    private final List<String> statusUrls = new ArrayList<>();
    private final RobotToolsOptions opts;
    private final ReplayStore peerStore;

    private final ReentrantLock mu = new ReentrantLock();
    private final Condition ran = mu.newCondition();
    private long generation;
    private final List<String> cancelled = new ArrayList<>();
    private final Set<String> usedActions = new HashSet<>();
    private Object usedMs = List.of();
    private LastRun last;
    private Object trailState;
    private final StringBuilder trailText = new StringBuilder();
    private final List<Map<String, Object>> entries = new ArrayList<>();

    /**
     * Guard {@code tools} for the robot whose DID is {@code robotDid} and whose
     * 32-byte Ed25519 seed is {@code robotSeed} (it signs each call under the
     * grant, with this seed and the ML-DSA key pair in {@code options}), with
     * the robot's {@code grant} (a RobotToolGrant) and {@code trust}, the DIDs
     * and pins of the operators whose grants the robot accepts. A pin names
     * both keys, {@code {"ed25519": key, "mldsa": Multikey}}, as a policy's
     * {@code trust.keys} has it.
     *
     * @param tools the robot's tools
     * @param robotDid the robot's DID
     * @param robotSeed the robot's 32-byte Ed25519 seed
     * @param grant the robot's grant (a RobotToolGrant)
     * @param trust the operators the robot accepts grants from, each DID with its pin
     * @param options what the guard can also be given, or null
     * @throws Vouch.VouchException with what to fix when the guard cannot start
     */
    public RobotTools(List<RobotTool> tools, String robotDid, byte[] robotSeed, Map<String, ?> grant,
            Map<String, ?> trust, RobotToolsOptions options) {
        if (tools == null) {
            throw new IllegalArgumentException("tools must be a list of robot tools");
        }
        if (robotSeed == null || robotSeed.length != 32) {
            throw new IllegalArgumentException("robotSeed must be the robot's 32-byte Ed25519 seed");
        }
        RobotToolsOptions o = options == null ? new RobotToolsOptions() : options.copy();
        if ((o.mldsaSecretKey() == null) != (o.mldsaPublicKey() == null)) {
            throw new IllegalArgumentException("give mldsaSecretKey and mldsaPublicKey together");
        }
        List<Object> specList = new ArrayList<>();
        for (RobotTool t : tools) {
            if (t == null) {
                throw new IllegalArgumentException("each tool needs a run function");
            }
            specList.add(t.spec());
        }
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("fn", "start");
        Map<String, Object> robot = one("did", robotDid);
        if (o.postQuantum() && o.mldsaPublicKey() != null) {
            robot.put("mldsaPublicKey", Base64.getEncoder().encodeToString(o.mldsaPublicKey()));
        }
        req.put("robot", robot);
        req.put("postQuantum", o.postQuantum());
        req.put("grant", grant);
        req.put("trust", trust);
        req.put("tools", specList);
        req.put("where", o.where() != null);
        req.put("approve", o.approve() != null);
        req.put("stops", o.stops() != null);
        if (o.approvers() != null) {
            req.put("approvers", o.approvers());
        }
        if (o.threshold() != 0) {
            req.put("threshold", (long) o.threshold());
        }
        if (!o.approvalTimeout().isZero()) {
            req.put("approvalTimeoutSeconds", seconds(o.approvalTimeout()));
        }
        if (o.stopAuthorities() != null) {
            req.put("stopAuthorities", o.stopAuthorities());
        }
        if (o.fleet() != null) {
            req.put("fleet", o.fleet());
        }
        if (!o.repeatWindow().isZero()) {
            req.put("repeatWindowSeconds", seconds(o.repeatWindow()));
        }
        Map<String, Object> started = rules(req);
        logWarning(started);

        this.robotDid = robotDid;
        this.seed = robotSeed.clone();
        boolean both = o.postQuantum() && o.mldsaSecretKey() != null;
        this.mldsaSecret = both ? o.mldsaSecretKey().clone() : null;
        this.mldsaPublic = both ? o.mldsaPublicKey().clone() : null;
        // The guard's options keep no reference to the caller's secret.
        o.mldsaSecretKey(null);
        this.grant = plain(grant);
        this.trust = plain(trust);
        this.resource = started.get("resource");
        List<Map<String, Object>> declared = new ArrayList<>();
        if (started.get("declarations") instanceof List<?> given) {
            for (Object d : given) {
                declared.add(cast(d));
            }
        }
        this.declarations = Collections.unmodifiableList(declared);
        this.opts = o;
        this.peerStore = o.peerReplayStore() != null ? o.peerReplayStore() : new MemoryReplayStore();
        if (started.get("tools") instanceof List<?> normalized) {
            for (int i = 0; i < normalized.size() && i < tools.size(); i++) {
                if (normalized.get(i) instanceof Map<?, ?> spec) {
                    String name = str(spec.get("name"));
                    specs.put(name, cast(spec));
                    this.tools.put(name, tools.get(i));
                }
            }
        }
        if (started.get("statusUrls") instanceof List<?> urls) {
            for (Object u : urls) {
                if (u instanceof String s) {
                    statusUrls.add(s);
                }
            }
        }
    }

    /**
     * The robot's DID.
     *
     * @return the DID
     */
    public String robotDid() {
        return robotDid;
    }

    /**
     * The Gemini function declarations for the tools, to give the model
     * ({@code {"functionDeclarations": ...}} in a tool): the same JSON the
     * Python and TypeScript guards give.
     *
     * @return a fresh copy of the declarations each time, yours to change
     */
    public List<Map<String, Object>> declarations() {
        List<Map<String, Object>> out = new ArrayList<>(declarations.size());
        for (Map<String, Object> d : declarations) {
            out.add(cast(plain(d)));
        }
        return out;
    }

    /**
     * Wipes the guard's copy of the robot's seed and ML-DSA secret key. Calls still waiting are
     * refused, and {@link #call}, {@link #respond} with function calls,
     * {@link #readPeerMessage} and {@link #signedRecord} then throw
     * {@link IllegalStateException}. The trail can still be read. The seed
     * array you passed in is yours to wipe.
     */
    @Override
    public void close() {
        mu.lock();
        try {
            closed = true;
            generation++;
            Arrays.fill(seed, (byte) 0);
            if (mldsaSecret != null) {
                Arrays.fill(mldsaSecret, (byte) 0);
            }
            ran.signalAll();
        } finally {
            mu.unlock();
        }
    }

    private void requireOpen() {
        mu.lock();
        try {
            if (closed) {
                throw new IllegalStateException("this guard is closed");
            }
        } finally {
            mu.unlock();
        }
    }

    // ---- JSON helpers -------------------------------------------------------

    /** One robot-tools rule of the core. */
    private static Map<String, Object> rules(Map<String, Object> request) {
        return VouchRules.robotTools(cast(plain(request)));
    }

    /** Log the opt-out sentence the core gives, when it gives one. */
    private static void logWarning(Map<String, Object> answer) {
        if (answer.get("warning") instanceof String words) {
            LOGGER.warning(words);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> cast(Object m) {
        return (Map<String, Object>) m;
    }

    private static Map<String, Object> one(String key, Object value) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put(key, value);
        return m;
    }

    private static String str(Object v) {
        return v instanceof String s ? s : "";
    }

    private static boolean isTrue(Object v) {
        return Boolean.TRUE.equals(v);
    }

    private static double seconds(Duration d) {
        return d.toNanos() / 1e9;
    }

    /** A position as JSON: a number that is not finite is null. */
    private static List<Object> finiteList(double[] p) {
        List<Object> out = new ArrayList<>();
        if (p == null) {
            return out;
        }
        for (double x : p) {
            out.add(Double.isFinite(x) ? (Object) x : null);
        }
        return out;
    }

    /**
     * {@code v} as JSON can carry it, as a new tree: a number that is not
     * finite is null, and a whole number past 64 bits is read as a float (the
     * core takes no whole number it cannot hold exactly).
     */
    static Object plain(Object v) {
        if (v == null || v instanceof String || v instanceof Boolean || v instanceof Long) {
            return v;
        }
        if (v instanceof Double d) {
            return Double.isFinite(d) ? d : null;
        }
        if (v instanceof Float f) {
            return Float.isFinite(f) ? (Object) f.doubleValue() : null;
        }
        if (v instanceof Integer || v instanceof Short || v instanceof Byte) {
            return ((Number) v).longValue();
        }
        if (v instanceof BigInteger b) {
            if (b.bitLength() < Long.SIZE) {
                return b.longValue();
            }
            if (b.signum() > 0 && b.bitLength() <= Long.SIZE) {
                return b;
            }
            return plain(b.doubleValue());
        }
        if (v instanceof BigDecimal d) {
            return plain(d.doubleValue());
        }
        if (v instanceof Number n) {
            return plain(n.doubleValue());
        }
        if (v instanceof Character c) {
            return String.valueOf(c);
        }
        if (v instanceof Map<?, ?> m) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!(e.getKey() instanceof String key)) {
                    throw new IllegalArgumentException("a key is not text");
                }
                out.put(key, plain(e.getValue()));
            }
            return out;
        }
        if (v instanceof Collection<?> c) {
            List<Object> out = new ArrayList<>(c.size());
            for (Object x : c) {
                out.add(plain(x));
            }
            return out;
        }
        if (v instanceof Object[] a) {
            List<Object> out = new ArrayList<>(a.length);
            for (Object x : a) {
                out.add(plain(x));
            }
            return out;
        }
        if (v instanceof double[] a) {
            return finiteList(a);
        }
        if (v instanceof float[] a) {
            List<Object> out = new ArrayList<>(a.length);
            for (float x : a) {
                out.add(plain(x));
            }
            return out;
        }
        if (v instanceof long[] a) {
            List<Object> out = new ArrayList<>(a.length);
            for (long x : a) {
                out.add(x);
            }
            return out;
        }
        if (v instanceof int[] a) {
            List<Object> out = new ArrayList<>(a.length);
            for (int x : a) {
                out.add((long) x);
            }
            return out;
        }
        throw new IllegalArgumentException("JSON has no " + v.getClass().getSimpleName());
    }

    /** What a function of the developer's gives, or {@code fallback} when it throws. */
    private static <T> T attempt(Callable<T> f, T fallback) {
        try {
            return f.call();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return fallback;
        } catch (Throwable e) {
            return fallback;
        }
    }

    private static Map<String, Object> error(Object words) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("error", words);
        return m;
    }

    private static Map<String, Object> asMap(Object v) {
        return v instanceof Map<?, ?> m ? cast(m) : null;
    }

    // ---- clock --------------------------------------------------------------

    private Clock clock() {
        return opts.clock() != null ? opts.clock() : Clock.systemDefaultZone();
    }

    private static long offsetMinutes(Clock c, Instant at) {
        return c.getZone().getRules().getOffset(at).getTotalSeconds() / 60;
    }

    private long nowMs() {
        return clock().millis();
    }

    /** A request for a rule that needs no seed. */
    private Map<String, Object> base(String fn) {
        Clock c = clock();
        Instant now = c.instant();
        Map<String, Object> robot = new LinkedHashMap<>();
        robot.put("did", robotDid);
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("fn", fn);
        req.put("robot", robot);
        req.put("grant", grant);
        req.put("trust", trust);
        req.put("postQuantum", opts.postQuantum());
        req.put("nowMs", now.toEpochMilli());
        req.put("utcOffsetMinutes", offsetMinutes(c, now));
        return req;
    }

    /**
     * Run a rule that signs ({@code check}, {@code readPeer} and
     * {@code signedRecord}) on {@code req}, a request from {@link #base}. The
     * robot's seed and, with {@code withMldsa}, its ML-DSA key pair go into the
     * request's bytes only for the call (see
     * {@link VouchRules#robotToolsSigned}), and the copies taken here are wiped
     * after it, so {@code req} itself never holds them.
     */
    private Map<String, Object> signedRules(Map<String, Object> req, boolean withMldsa) {
        byte[] copy;
        byte[] secret;
        mu.lock();
        try {
            requireOpen();
            copy = seed.clone();
            secret = withMldsa && mldsaSecret != null ? mldsaSecret.clone() : null;
        } finally {
            mu.unlock();
        }
        try {
            Map<String, Object> request = new LinkedHashMap<>(cast(plain(req)));
            request.remove("robot");
            return VouchRules.robotToolsSigned(request, "robot", robotDid, copy,
                    secret, secret != null ? mldsaPublic : null);
        } finally {
            Arrays.fill(copy, (byte) 0);
            if (secret != null) {
                Arrays.fill(secret, (byte) 0);
            }
        }
    }

    // ---- public calls -------------------------------------------------------

    /**
     * Marks calls that have not reached the robot yet as replaced. Call it
     * whenever the app sends new text or speech to a Live session, and after a
     * reconnect: a call still waiting (for a person, for example) is then
     * refused, and an approval that comes later does not move the robot. With
     * call ids, only those calls are replaced.
     *
     * @param callIds the calls to replace, or none for every call so far
     */
    public void supersede(String... callIds) {
        mu.lock();
        try {
            if (callIds == null || callIds.length == 0) {
                generation++;
            } else {
                Collections.addAll(cancelled, callIds);
                int over = cancelled.size() - 1024;
                if (over > 0) {
                    cancelled.subList(0, over).clear();
                }
            }
            ran.signalAll();
        } finally {
            mu.unlock();
        }
    }

    private boolean replacedLocked(long gen, String cid) {
        return generation != gen || cancelled.contains(cid);
    }

    /**
     * Checks one function call and runs it when it is allowed. The guard
     * makes the call id.
     *
     * @param name the tool's name
     * @param arguments the call's arguments (a map; anything else is refused)
     * @return the function response: {@code {"output": result}} when the tool
     *     ran (or had already run), {@code {"error": words}} when it was
     *     refused or failed
     */
    public Map<String, Object> call(String name, Object arguments) {
        return call(name, arguments, null);
    }

    /**
     * Checks one function call and runs it when it is allowed.
     *
     * @param name the tool's name
     * @param arguments the call's arguments (a map; anything else is refused)
     * @param callId the function call id, or null or empty (the guard makes one)
     * @return the function response: {@code {"output": result}} when the tool
     *     ran (or had already run), {@code {"error": words}} when it was
     *     refused or failed
     */
    public Map<String, Object> call(String name, Object arguments, String callId) {
        requireOpen();
        long gen;
        mu.lock();
        try {
            gen = generation;
        } finally {
            mu.unlock();
        }
        return callAt(name == null ? "" : name, arguments, callId == null ? "" : callId, gen);
    }

    /**
     * Answers one Live API tool call message: {@code {"functionCalls": [{"id",
     * "name", "args"}]}} gives one {@code {"id", "name", "response"}} for each
     * call, in order. A cancellation ({@code {"ids": [...]}}) replaces those
     * calls and gives none.
     *
     * @param toolCall the tool call message
     * @return the function responses
     */
    public List<Map<String, Object>> respond(Map<String, ?> toolCall) {
        if (toolCall.get("ids") instanceof List<?> ids) {
            List<String> names = new ArrayList<>();
            for (Object id : ids) {
                if (id instanceof String s) {
                    names.add(s);
                }
            }
            if (!names.isEmpty()) {
                supersede(names.toArray(new String[0]));
            }
            return List.of();
        }
        requireOpen();
        List<?> calls = toolCall.get("functionCalls") instanceof List<?> l ? l : List.of(toolCall);
        long gen;
        mu.lock();
        try {
            gen = generation;
        } finally {
            mu.unlock();
        }
        List<Map<String, Object>> out = new ArrayList<>(calls.size());
        for (Object c : calls) {
            Map<String, Object> fc = asMap(c);
            Object id = fc == null ? null : fc.get("id");
            Object name = fc == null ? null : fc.get("name");
            Map<String, Object> response = callAt(str(name), fc == null ? null : fc.get("args"), str(id), gen);
            Map<String, Object> answer = new LinkedHashMap<>();
            answer.put("id", id);
            answer.put("name", name);
            answer.put("response", response);
            out.add(answer);
        }
        return out;
    }

    /**
     * The text of a signed message from another robot. It is accepted only
     * from a robot in the peers option, addressed to this robot, signed in the
     * last two minutes, not seen before and its text unchanged. Every message,
     * accepted or not, goes into the audit trail.
     *
     * @param message the signed message ({@link #robotPeerMessage})
     * @return the text, or empty when the message is dropped
     * @throws Vouch.VouchException when the message cannot be read at all
     */
    public Optional<String> readPeerMessage(Map<String, ?> message) {
        Map<String, Object> req = base("readPeer");
        req.put("peers", opts.peers());
        req.put("message", message);
        Map<String, Object> answer = signedRules(req, true);
        boolean accepted = isTrue(answer.get("ok"));
        if (accepted) {
            String key = str(answer.get("replayKey"));
            try {
                double until = ((Number) answer.get("until")).doubleValue();
                accepted = peerStore.checkAndMark(key, Instant.ofEpochMilli((long) (until * 1000)), clock().instant());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                accepted = false;
            } catch (Exception e) {
                accepted = false;
            }
        }
        Map<String, Object> peer = new LinkedHashMap<>();
        peer.put("sender", answer.get("sender"));
        peer.put("decision", accepted ? "accepted" : "refused");
        peer.put("textSha256", answer.get("textSha256"));
        mu.lock();
        try {
            recordLocked(null, null, peer);
        } catch (RuntimeException e) {
            // A message whose record is not written or not taken is refused.
            accepted = false;
        } finally {
            mu.unlock();
        }
        return accepted ? Optional.of(str(answer.get("text"))) : Optional.empty();
    }

    /**
     * Every entry of the audit trail so far.
     *
     * @return the entries, oldest first
     */
    public List<Map<String, Object>> entries() {
        mu.lock();
        try {
            return List.copyOf(entries);
        } finally {
            mu.unlock();
        }
    }

    /**
     * The audit trail's text, one JSON line for each entry.
     *
     * @return the text
     */
    public String trailText() {
        mu.lock();
        try {
            return trailText.toString();
        } finally {
            mu.unlock();
        }
    }

    /**
     * The whole audit trail, signed by the robot (a VouchAuditTrailExport). It carries the Ed25519 and the
     * ML-DSA signature, as the robot's calls do, or the Ed25519 one alone with {@code postQuantum} false in
     * the options.
     *
     * @return the signed export
     * @throws Vouch.VouchException when it cannot be signed
     */
    public Map<String, Object> signedRecord() {
        Map<String, Object> req = base("signedRecord");
        req.put("text", trailText());
        return asMap(signedRules(req, true).get("export"));
    }

    // ---- the flow of one call ----------------------------------------------

    /** The standing checks on a call (again, after a wait, with what the first check found). */
    Map<String, Object> check(String name, Object args, String cid, Map<String, Object> earlier) {
        Map<String, Object> req = base("check");
        req.put("name", name);
        req.put("tool", specs.get(name));
        req.put("arguments", args);
        if (!cid.isEmpty()) {
            req.put("callId", cid);
        }
        RobotToolsOptions o = opts;
        if (o.stops() != null) {
            req.put("stops", attempt(() -> plain(o.stops().call()), false));
            req.put("stopAuthorities", o.stopAuthorities());
            req.put("fleet", o.fleet());
        }
        if (o.heartbeat() != null) {
            req.put("heartbeat", attempt(() -> plain(o.heartbeat().call()), null));
        }
        if (o.statusLists() != null) {
            Map<String, Object> lists = new LinkedHashMap<>();
            for (String url : statusUrls) {
                lists.put(url, attempt(() -> plain(o.statusLists().fetch(url)), null));
            }
            req.put("statusLists", lists);
        }
        if (o.where() != null) {
            req.put("where", attempt(() -> finiteList(o.where().call()), null));
        }
        if (o.nearHumans() != null) {
            req.put("nearHumans", attempt(() -> o.nearHumans().call(), null));
        }
        if (o.zone() != null) {
            req.put("zone", attempt(() -> o.zone().call(), null));
        }
        req.put("resolver", o.resolve() != null);
        if (earlier != null) {
            req.put("signed", earlier.get("signed"));
            if (earlier.get("world") != null) {
                req.put("world", earlier.get("world"));
            }
        }
        Map<String, Object> answer = signedRules(req, true);
        if ("resolve".equals(answer.get("next"))) {
            Map<String, Object> given = asMap(answer.get("arguments"));
            RobotToolsOptions.Resolver resolve = o.resolve();
            Object world = resolve == null ? null
                    : attempt(() -> plain(resolve.resolve(name, cast(plain(given == null ? Map.of() : given)))), null);
            req.put("world", world);
            req.put("signed", answer.get("signed"));
            req.put("callId", answer.get("callId"));
            return signedRules(req, true);
        }
        return answer;
    }

    private void recordLocked(Object decision, Map<String, Object> checked, Map<String, Object> peer) {
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("fn", "record");
        req.put("robot", one("did", robotDid));
        req.put("nowMs", nowMs());
        req.put("state", trailState);
        if (peer != null) {
            req.put("peer", peer);
        } else {
            req.put("resource", resource);
            req.put("decision", decision);
        }
        if (checked != null) {
            if (checked.get("world") != null) {
                req.put("world", checked.get("world"));
            }
            Map<String, Object> order = asMap(checked.get("order"));
            if (order != null && order.get("id") != null) {
                req.put("orderId", order.get("id"));
            }
        }
        Map<String, Object> answer = rules(req);
        String line = str(answer.get("line"));
        handToSink(line);
        trailText.append(line).append('\n');
        trailState = answer.get("state");
        Map<String, Object> entry = asMap(answer.get("entry"));
        if (entry != null) {
            entries.add(entry);
        }
    }

    /** Hand one trail line to the sink, before it is kept. */
    private void handToSink(String line) {
        RobotToolsOptions.RecordSink sink = opts.onRecord();
        if (sink == null) {
            return;
        }
        try {
            sink.record(line);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RecordNotTaken();
        } catch (Throwable e) {
            throw new RecordNotTaken();
        }
    }

    private void record(Object decision, Map<String, Object> checked) {
        mu.lock();
        try {
            recordLocked(decision, checked, null);
        } finally {
            mu.unlock();
        }
    }

    private void tryRecordLocked(Object decision) {
        try {
            recordLocked(decision, null, null);
        } catch (RuntimeException e) {
            // The refusal stands even when it is not written.
        }
    }

    /** Records a refusal (it stands even when it is not written) and gives the model its words. */
    private Map<String, Object> refuse(Object decision) {
        mu.lock();
        try {
            tryRecordLocked(decision);
        } finally {
            mu.unlock();
        }
        Map<String, Object> d = asMap(decision);
        return error(d == null ? null : d.get("words"));
    }

    private static Map<String, Object> refusal(String tool, String code, String cid, Object args) {
        try {
            Map<String, Object> req = new LinkedHashMap<>();
            req.put("fn", "refusal");
            req.put("tool", tool);
            req.put("code", code);
            req.put("callId", cid);
            req.put("arguments", args);
            Map<String, Object> d = asMap(rules(req).get("decision"));
            if (d != null) {
                return d;
            }
        } catch (RuntimeException e) {
            // The plain refusal below.
        }
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("tool", tool);
        d.put("decision", "refused");
        d.put("reasons", List.of(code));
        d.put("words", "");
        d.put("callId", cid);
        return d;
    }

    private boolean sameAsLastLocked(String key) {
        Map<String, Object> req = base("sameAsLast");
        req.put("key", key);
        req.put("lastRun", last == null ? null : last.json());
        req.put("repeatWindowSeconds", seconds(opts.repeatWindow()));
        try {
            return isTrue(rules(req).get("same"));
        } catch (RuntimeException e) {
            return false;
        }
    }

    private void waitDoneLocked() {
        while (last != null && !last.done) {
            ran.awaitUninterruptibly();
        }
    }

    private Map<String, Object> callAt(String name, Object arguments, String callId, long gen) {
        String shown = name.isEmpty() ? "a tool" : name;
        Object raw;
        try {
            raw = plain(arguments);
        } catch (RuntimeException e) {
            return refuse(refusal(shown, "grant_not_verified", callId, null));
        }
        Map<String, Object> checked;
        try {
            checked = check(name, raw, callId, null);
        } catch (RuntimeException e) {
            return refuse(refusal(shown, "grant_not_verified", callId, raw));
        }
        if (!isTrue(checked.get("ok"))) {
            return refuse(checked.get("decision"));
        }
        RobotTool tool = tools.get(name);
        if (tool == null) {
            return error("unknown tool");
        }
        Map<String, Object> spec = specs.get(name);
        String cid = str(checked.get("callId"));
        Object args = checked.get("arguments");
        String key = str(checked.get("repeatKey"));

        // The same call, still running or done a moment ago?
        boolean waited = false;
        mu.lock();
        try {
            if (sameAsLastLocked(key)) {
                waited = last != null && !last.done;
                waitDoneLocked();
                if (last != null && last.ok && last.key.equals(key)) {
                    return repeatLocked(name, cid, args, last);
                }
            }
        } finally {
            mu.unlock();
        }

        List<Object> approvers = null;
        Map<String, Object> robotTool = asMap(spec.get("robotTool"));
        if (robotTool != null && isTrue(robotTool.get("needsApproval"))) {
            Object[] asked = askApproval(name, checked, cid, gen);
            if (asked[1] != null) {
                return refuse(asked[1]);
            }
            @SuppressWarnings("unchecked")
            List<Object> who = (List<Object>) asked[0];
            approvers = who;
        }
        if (waited || (robotTool != null && isTrue(robotTool.get("needsApproval")))) {
            // Time passed: check again, at this moment, before the robot moves,
            // on the arguments the first check read.
            Map<String, Object> again;
            try {
                again = check(name, args, cid, checked);
            } catch (RuntimeException e) {
                return refuse(refusal(name, "grant_not_verified", cid, args));
            }
            if (!isTrue(again.get("ok"))) {
                return refuse(again.get("decision"));
            }
        }

        // The last check, made at once with marking the call as running.
        mu.lock();
        try {
            Map<String, Object> req = base("gate");
            req.put("tool", name);
            req.put("callId", cid);
            req.put("arguments", args);
            req.put("replaced", replacedLocked(gen, cid));
            req.put("key", key);
            req.put("lastRun", last == null ? null : last.json());
            req.put("repeatWindowSeconds", seconds(opts.repeatWindow()));
            req.put("usedMs", usedMs);
            Map<String, Object> gate;
            try {
                gate = rules(req);
            } catch (RuntimeException e) {
                Map<String, Object> d = refusal(name, "rate_limited", cid, args);
                tryRecordLocked(d);
                return error(d.get("words"));
            }
            String next = str(gate.get("next"));
            if (next.equals("run")) {
                usedMs = gate.get("usedMs");
                last = new LastRun(key, cid);
            } else if (next.equals("repeat")) {
                waitDoneLocked();
                return repeatLocked(name, cid, args, last);
            } else {
                Map<String, Object> d = asMap(gate.get("decision"));
                if (d == null) {
                    d = refusal(name, "rate_limited", cid, args);
                }
                tryRecordLocked(d);
                return error(d.get("words"));
            }
        } finally {
            mu.unlock();
        }

        try {
            Map<String, Object> req = new LinkedHashMap<>();
            req.put("fn", "allowed");
            req.put("tool", name);
            req.put("callId", cid);
            req.put("arguments", args);
            req.put("approvers", approvers);
            Map<String, Object> allowed = rules(req);
            record(allowed.get("decision"), checked);
        } catch (RuntimeException e) {
            // A decision that is not recorded does not run.
            finish(key, false, null);
            return error(refusal(name, "not_recorded", cid, args).get("words"));
        }
        Map<String, Object> callArgs = asMap(args);
        RobotCall call = new RobotCall(callArgs == null ? Map.of() : callArgs, cid, asMap(checked.get("order")));
        Object result;
        try {
            result = tool.run().run(call);
        } catch (Throwable e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            String words = name + " failed: " + (e.getMessage() != null ? e.getMessage() : e.toString());
            Map<String, Object> failed = new LinkedHashMap<>();
            failed.put("tool", name);
            failed.put("decision", "failed");
            failed.put("callId", cid);
            failed.put("words", words);
            mu.lock();
            try {
                tryRecordLocked(failed);
            } finally {
                mu.unlock();
            }
            finish(key, false, null);
            return error(words);
        }
        finish(key, true, result);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("output", result);
        return out;
    }

    private void finish(String key, boolean ok, Object result) {
        long now = nowMs();
        mu.lock();
        try {
            if (last != null && last.key.equals(key) && !last.done) {
                last.done = true;
                last.ok = ok;
                last.result = result;
                last.finishedMs = now;
            }
            ran.signalAll();
        } finally {
            mu.unlock();
        }
    }

    private Map<String, Object> repeatLocked(String name, String cid, Object args, LastRun earlier) {
        if (earlier == null) {
            return error("no earlier run");
        }
        Map<String, Object> answer;
        try {
            Map<String, Object> lastRun = new LinkedHashMap<>();
            lastRun.put("callId", earlier.callId);
            lastRun.put("ok", earlier.ok);
            lastRun.put("finishedMs", earlier.finishedMs);
            Map<String, Object> req = new LinkedHashMap<>();
            req.put("fn", "repeat");
            req.put("tool", name);
            req.put("callId", cid);
            req.put("arguments", args);
            req.put("lastRun", lastRun);
            answer = rules(req);
        } catch (RuntimeException e) {
            return error("the repeat could not be answered");
        }
        Map<String, Object> d = asMap(answer.get("decision"));
        tryRecordLocked(d);
        if (d == null || !"already_done".equals(d.get("decision"))) {
            return error(d == null ? null : d.get("words"));
        }
        Map<String, Object> output = new LinkedHashMap<>();
        output.put("repeat", answer.get("note"));
        output.put("firstResult", earlier.result);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("output", output);
        return out;
    }

    /** {who approved, null} when the call may go on, or {null, the refusal}. */
    private Object[] askApproval(String name, Map<String, Object> checked, String cid, long gen) {
        Object args = checked.get("arguments");
        Duration timeout = opts.approvalTimeout().isZero() ? Duration.ofSeconds(60) : opts.approvalTimeout();
        Map<String, Object> req = base("approvalRequest");
        req.put("tool", name);
        req.put("arguments", args);
        req.put("world", checked.get("world"));
        req.put("callId", cid);
        req.put("timeoutSeconds", seconds(timeout));
        Map<String, Object> made;
        try {
            made = rules(req);
        } catch (RuntimeException e) {
            return new Object[] {null, refusal(name, "no_approval", cid, args)};
        }
        RobotToolsOptions.Approver approve = opts.approve();
        if (approve == null) {
            return new Object[] {null, refusal(name, "no_approval", cid, args)};
        }
        Map<String, Object> madeArgs = asMap(made.get("arguments"));
        Map<String, Object> madeWorld = asMap(made.get("world"));
        RobotApprovalRequest request = new RobotApprovalRequest(name,
                madeArgs == null ? Map.of() : madeArgs, str(made.get("actionId")), robotDid, cid,
                str(made.get("expires")), madeWorld);
        CompletableFuture<Object> got = new CompletableFuture<>();
        Thread asker = new Thread(() -> {
            Object answer;
            try {
                answer = approve.approve(request);
            } catch (Throwable e) {
                answer = null;
            }
            got.complete(answer);
        }, "vouch-robot-approval");
        asker.setDaemon(true);
        asker.start();
        long deadline = System.nanoTime() + timeout.toNanos();
        Object answer = null;
        boolean answered = false;
        while (!answered) {
            boolean replaced;
            mu.lock();
            try {
                replaced = replacedLocked(gen, cid);
            } finally {
                mu.unlock();
            }
            long left = deadline - System.nanoTime();
            if (replaced || left <= 0) {
                break;
            }
            long step = Math.min(TimeUnit.MILLISECONDS.toNanos(20), left);
            try {
                answer = got.get(step, TimeUnit.NANOSECONDS);
                answered = true;
            } catch (TimeoutException e) {
                // Not yet: look again.
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (ExecutionException e) {
                answered = true;
                answer = null;
            }
        }
        mu.lock();
        try {
            if (replacedLocked(gen, cid)) {
                return new Object[] {null, refusal(name, "superseded", cid, args)};
            }
            if (!answered || System.nanoTime() - deadline > 0) {
                answer = null;
            }
            Map<String, Object> check = base("approval");
            check.put("actionId", request.actionId());
            check.put("tool", name);
            check.put("callId", cid);
            check.put("arguments", args);
            check.put("answer", answer);
            check.put("used", usedActions.contains(request.actionId()));
            check.put("expires", request.expires());
            check.put("approvers", opts.approvers());
            check.put("threshold", opts.threshold() != 0 ? (long) opts.threshold() : 1L);
            Map<String, Object> verdict;
            try {
                verdict = rules(check);
            } catch (RuntimeException e) {
                return new Object[] {null, refusal(name, "approval_not_valid", cid, args)};
            }
            if (!isTrue(verdict.get("ok"))) {
                Map<String, Object> d = asMap(verdict.get("decision"));
                return new Object[] {null, d != null ? d : refusal(name, "approval_not_valid", cid, args)};
            }
            usedActions.add(request.actionId());
            List<Object> who = verdict.get("approvers") instanceof List<?> l ? new ArrayList<>(l) : new ArrayList<>();
            return new Object[] {who, null};
        } finally {
            mu.unlock();
        }
    }

    // ---- functions beside the guard ------------------------------------------

    private static void requireSeed(byte[] seed, String what) {
        if (seed == null || seed.length != 32) {
            throw new IllegalArgumentException(what + " must be a 32-byte Ed25519 seed");
        }
    }

    /**
     * A signed message from the robot {@code senderDid} (its 32-byte Ed25519
     * seed {@code senderSeed} and its ML-DSA-44 key pair) to the robot whose
     * DID is {@code to}, read with {@link #readPeerMessage}.
     *
     * @param senderDid the sending robot's DID
     * @param senderSeed the sending robot's 32-byte Ed25519 seed
     * @param mldsaSecretKey the sending robot's ML-DSA-44 secret key
     * @param mldsaPublicKey the sending robot's ML-DSA-44 public key
     * @param to the DID of the robot it is for
     * @param text the message
     * @return the signed message
     * @throws Vouch.VouchException when it cannot be signed
     */
    public static Map<String, Object> robotPeerMessage(String senderDid, byte[] senderSeed, byte[] mldsaSecretKey,
            byte[] mldsaPublicKey, String to, String text) {
        requireSeed(senderSeed, "senderSeed");
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("fn", "peerMessage");
        req.put("to", to);
        req.put("text", text);
        req.put("nowMs", System.currentTimeMillis());
        return VouchRules.robotToolsSigned(cast(plain(req)), "sender", senderDid, senderSeed,
                mldsaSecretKey, mldsaPublicKey);
    }

    /**
     * A robot's grant for its tools (a RobotToolGrant), signed by the operator
     * whose DID is {@code operatorDid} and whose 32-byte Ed25519 seed is
     * {@code operatorSeed}: a tool grant naming the tools the robot may call
     * and a work area grant with its area and physical limits. Give it to
     * {@link RobotTools}; the robot trusts the operator's pin. Both grants carry
     * an Ed25519 proof and an ML-DSA proof, so the options name the operator's
     * ML-DSA key pair, unless {@code postQuantum} is false.
     *
     * @param operatorDid the operator's DID
     * @param operatorSeed the operator's 32-byte Ed25519 seed
     * @param options the robot, its tools, its work area and how long the grant holds
     * @return the signed grant
     * @throws Vouch.VouchException with what to fix when the grant cannot be made
     */
    public static Map<String, Object> issueRobotGrant(String operatorDid, byte[] operatorSeed, RobotGrantOptions options) {
        if (options == null) {
            throw new IllegalArgumentException("options must say which robot, tools and area");
        }
        requireSeed(operatorSeed, "operatorSeed");
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("fn", "issueGrant");
        req.put("robot", options.robot());
        req.put("tools", options.tools());
        req.put("area", options.area());
        req.put("validSeconds", options.valid().getSeconds());
        req.put("postQuantum", options.postQuantum());
        req.put("nowMs", System.currentTimeMillis());
        if (options.limits() != null) {
            req.put("limits", options.limits());
        }
        if (options.rate() != null) {
            req.put("rate", options.rate());
        }
        if (!options.needsApproval().isEmpty()) {
            req.put("needsApproval", options.needsApproval());
        }
        if (options.resource() != null && !options.resource().isEmpty()) {
            req.put("resource", options.resource());
        }
        if (options.grantId() != null && !options.grantId().isEmpty()) {
            req.put("grantId", options.grantId());
        }
        return VouchRules.robotToolsSigned(cast(plain(req)), "operator", operatorDid, operatorSeed,
                options.postQuantum() ? options.mldsaSecretKey() : null,
                options.postQuantum() ? options.mldsaPublicKey() : null);
    }

    /**
     * {@link #checkMotorCommand(Map, String, Map, MotorCommand, RobotToolsOptions.StatusFetch)}
     * with no status lists fetched.
     *
     * @param order the signed order from a hand-off tool
     * @param robotDid the robot's DID
     * @param trust the operators the robot accepts grants from, each DID with its pin
     * @param command the motor command
     * @return what the check found
     * @throws Vouch.VouchException when the order cannot be read at all
     */
    public static MotorCheck checkMotorCommand(Map<String, ?> order, String robotDid, Map<String, ?> trust,
            MotorCommand command) {
        return checkMotorCommand(order, robotDid, trust, command, null);
    }

    /**
     * Checks one motor command on the robot's side against a signed order from
     * a hand-off tool ({@link RobotCall#order()}): no trusted stop, the order
     * signed by {@code robotDid} under a grant from someone in {@code trust}
     * and holding now, both proofs checked, no revocation ({@code statusLists} fetches a list by
     * URL; null fetches none), the point inside the signed work area and the
     * force, speed, people-near flag and zone inside the signed limits. When
     * the order carries {@code handOffLimits} (another tool needs a person's
     * approval), the command must fit them too, and those reasons start with
     * {@code "hand_off_limits: "}. A hand-off order with no such limits, under
     * a grant that names tools needing approval, is refused as
     * {@code order_not_verified}, unless its own tool is on that list.
     *
     * @param order the signed order from a hand-off tool
     * @param robotDid the robot's DID
     * @param trust the operators the robot accepts grants from, each DID with its pin
     * @param command the motor command
     * @param statusLists fetches a signed status list by URL, or null
     * @return what the check found: send the command only when it is ok
     * @throws Vouch.VouchException when the order cannot be read at all
     */
    public static MotorCheck checkMotorCommand(Map<String, ?> order, String robotDid, Map<String, ?> trust,
            MotorCommand command, RobotToolsOptions.StatusFetch statusLists) {
        if (command == null) {
            throw new IllegalArgumentException("command must say where the robot moves");
        }
        OffsetDateTime at = command.now() != null ? command.now() : OffsetDateTime.now();
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("fn", "motorCheck");
        req.put("order", order);
        req.put("robot", robotDid);
        req.put("trust", trust);
        req.put("point", finiteList(command.point()));
        req.put("nowMs", at.toInstant().toEpochMilli());
        req.put("utcOffsetMinutes", (long) (at.getOffset().getTotalSeconds() / 60));
        req.put("statusFetch", statusLists != null);
        req.put("postQuantum", command.postQuantum());
        if (command.robotKey() != null) {
            req.put("robotKey", command.robotKey());
        }
        if (command.forceN() != null) {
            req.put("forceN", command.forceN());
        }
        if (command.speedMps() != null) {
            req.put("speedMps", command.speedMps());
        }
        if (command.nearHumans() != null) {
            req.put("nearHumans", command.nearHumans());
        }
        if (command.zone() != null) {
            req.put("zone", command.zone());
        }
        if (command.stops() != null) {
            req.put("stops", command.stops());
            req.put("stopAuthorities", command.stopAuthorities());
            req.put("fleet", command.fleet());
        }
        Map<String, Object> lists = new LinkedHashMap<>();
        for (int round = 0; round < 8; round++) {
            req.put("statusLists", lists);
            Map<String, Object> answer = rules(req);
            if ("fetch".equals(answer.get("next"))) {
                if (answer.get("urls") instanceof List<?> urls) {
                    for (Object u : urls) {
                        String url = str(u);
                        lists.put(url, statusLists == null ? null : attempt(() -> plain(statusLists.fetch(url)), null));
                    }
                }
                continue;
            }
            List<String> reasons = new ArrayList<>();
            if (answer.get("reasons") instanceof List<?> rs) {
                for (Object r : rs) {
                    if (r instanceof String s) {
                        reasons.add(s);
                    }
                }
            }
            logWarning(answer);
            return new MotorCheck(isTrue(answer.get("ok")), reasons, str(answer.get("instruction")));
        }
        return new MotorCheck(false, List.of("status_unknown"), "");
    }
}
