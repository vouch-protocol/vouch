package com.vouchprotocol.core;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Decides whether one call may run, from one {@link Policy}. The caller sends
 * a signed credential with the call. The guard checks who signed it, that it
 * is for exactly this call, that it is still good, that the rules allow it,
 * and that it was not used before.
 *
 * <pre>
 *   Guard gate = new Guard(Policy.load());                       // vouch-policy.json
 *   Call call = new Call("read_customer", "customers/7");
 *
 *   Decision d = gate.check(credential, call);
 *   if (!d.allowed()) return d.help();                           // what the caller can do next
 *
 *   String row = gate.run(credential, call, () -&gt; readCustomer(7)); // or: check and run in one step
 * </pre>
 *
 * A guard refuses whenever something goes wrong, and it writes one line to the
 * log for each decision. Make one guard and use it from every thread.
 */
public final class Guard {

    /** The most rounds of questions one call may take. One more is a refusal. */
    static final int MAX_ROUNDS = 64;

    /** How the core asks once more for a status list that was kept and is no longer good. */
    private static final String FRESH_LISTS = "freshStatusLists";

    private static final Logger LOGGER = Logger.getLogger("vouch.guard");

    /** Where a guard says where it records, and when it cannot. */
    private static final Logger AUDIT = Logger.getLogger("vouch.audit");

    private final String policy;
    private final GuardNative.Core core;
    private final RevokedList revoked;
    private final ReplayStore store;
    private final Clock clock;
    private final Log log;
    private final Map<String, Ask> sources;
    private final DidVersions versions;
    private final String escrowKey;
    private final long fetchBudget;
    private volatile String told;
    private final Recording recording;

    /**
     * A guard for a policy.
     *
     * @param policy the policy
     * @throws PolicyException when the policy cannot protect anything as it is written
     */
    public Guard(Policy policy) {
        this(policy, new Options());
    }

    /**
     * A guard for a policy, with settings of its own.
     *
     * @param policy the policy
     * @param options the settings
     * @throws PolicyException when the policy cannot protect anything as it is written
     */
    public Guard(Policy policy, Options options) {
        this.policy = policy.text();
        this.core = policy.core();
        this.store = storeFor(policy, options.replayStore);
        this.clock = options.clock;
        this.log = options.log;
        this.sources = new LinkedHashMap<>(options.sources);
        this.versions = options.versions;
        this.versions.keep(policy.trustedRoot());
        this.escrowKey = options.escrowKey;
        this.fetchBudget = TimeUnit.SECONDS.toNanos(policy.fetchBudget());
        this.revoked = new RevokedList(policy.file(), policy.revokedList());
        String listed = revoked.read();
        Map<String, Object> request = request("start");
        request.put("revokedList", listed);
        GuardNative.askOrFail(core::guardRules, request, policy.source());
        sayAtStart(listed);
        this.recording = startRecording(policy, options.audit);
    }

    /**
     * The file this guard records each decision in (new in 4.5.0).
     *
     * @return the file's whole path, or null when recording is off
     */
    public String auditPath() {
        return recording == null ? null : recording.path;
    }

    /**
     * A guard for rules written in code.
     *
     * @param rules the rules
     * @throws PolicyException when the rules cannot protect anything as they are
     */
    public Guard(Rules rules) {
        this(rules.policy());
    }

    /**
     * A guard for rules written in code, with settings of its own.
     *
     * @param rules the rules
     * @param options the settings
     * @throws PolicyException when the rules cannot protect anything as they are
     */
    public Guard(Rules rules, Options options) {
        this(rules.policy(), options);
    }

    /**
     * Stop an agent, or one grant, at this server, from its next call on (new
     * in 4.5.0). The change goes to this server's revoked list, with the same
     * locks as {@code vouch revoke}. Every guard reads the list again for each
     * call, so it counts in every process.
     *
     * @param what the agent's DID (it stops the agent and everything under it),
     *     or a grant's JSON text (it stops that grant and every grant made from
     *     it). Text is never a file's name: give a grant's file as a {@link Path}
     * @return what was done
     * @throws PolicyException when the policy was given in code and names no
     *     list, when {@code what} names no agent or grant, or when the list
     *     cannot be changed; the list is then as it was
     */
    public RevokeResult revoke(String what) {
        return revokedListCall("revoke", "what", Revoking.whatText(what));
    }

    /**
     * Stop one grant, given as its file, from its next call on:
     * {@code guard.revoke(Path.of("grant.json"))}.
     *
     * @param grantFile the grant's file
     * @return what was done
     * @throws PolicyException when the policy was given in code and names no
     *     list, when the file holds no grant, or when the list cannot be changed
     */
    public RevokeResult revoke(Path grantFile) {
        return revokedListCall("revoke", "grantFile", Revoking.grantFile(grantFile));
    }

    /**
     * Let an agent or a grant in again, from its next call on. Something that
     * is not on the list is no error: {@link RevokeResult#changed()} is false.
     *
     * @param what what {@link #revoke(String)} was given, or the grant's digest that
     *     {@link #revoked()} shows
     * @return what was done
     * @throws PolicyException when the policy was given in code and names no
     *     list, or when the list cannot be changed
     */
    public RevokeResult unrevoke(String what) {
        return revokedListCall("unrevoke", "what", Revoking.whatText(what));
    }

    /**
     * Let a grant in again, given as its file.
     *
     * @param grantFile the grant's file
     * @return what was done
     * @throws PolicyException when the policy was given in code and names no
     *     list, when the file holds no grant, or when the list cannot be changed
     */
    public RevokeResult unrevoke(Path grantFile) {
        return revokedListCall("unrevoke", "grantFile", Revoking.grantFile(grantFile));
    }

    private RevokeResult revokedListCall(String fn, String key, Object what) {
        String[] place = revoked.place();
        return Revoking.change(fn, place[0], place[1], key, what, "guard.unrevoke({})", "guard.revoke({})");
    }

    /**
     * What this server has revoked, as {@code vouch revoke} lists it.
     *
     * @return one entry for each agent ({@code did}) or grant ({@code grant})
     * @throws PolicyException when the policy was given in code and names no
     *     list, or when the list cannot be read
     */
    public List<Map<String, String>> revoked() {
        String[] place = revoked.place();
        return Revoking.list(place[0], place[1]);
    }

    private static ReplayStore storeFor(Policy policy, ReplayStore given) {
        if (given != null) {
            return given;
        }
        if (!"memory".equals(policy.replayStore())) {
            // The address can hold a password, so it is not shown.
            throw new PolicyException(policy.source() + ": the policy names a shared replay store, and this SDK has "
                    + "no client for one. Give the guard yours with new Guard.Options().replayStore(...)");
        }
        return MemoryReplayStore.SHARED;
    }

    private void sayAtStart(String listed) {
        Path alone = revoked.mountedAlone(Paths.get("/proc/self/mountinfo"));
        if (alone != null) {
            LOGGER.warning("Vouch Protocol: " + alone + " is mounted by itself, so this server does not see what "
                    + "`vouch revoke` changes outside this container. Mount the folder it is in: "
                    + "-v \"$PWD:/policy:ro\" -e VOUCH_POLICY=/policy/vouch-policy.json");
        }
        String other = revoked.stillThere(listed);
        if (other != null) {
            LOGGER.warning("Vouch Protocol: " + other);
        }
    }

    /**
     * Decide one call. It never throws because of what the caller sent: a
     * check that cannot be finished is a refusal.
     *
     * @param credential the credential's JSON text as it was received, or null when none came
     * @param call what the caller wants to do
     * @return the decision
     */
    public Decision check(String credential, Call call) {
        return decided(() -> call == null ? null : call.action(), () -> decide(credential, call.toJson(), null),
                () -> shown("resource", call == null ? null : call.action(), call == null ? null : call.resource()));
    }

    /** {@link #check} for a call that is in the core's own form already. */
    Decision checkJson(String credential, Map<String, Object> call) {
        return decided(() -> JsonReader.string(call, "action"), () -> decide(credential, call, null),
                () -> shown("resource", text(call, "action"), text(call, "resource")));
    }

    /**
     * Run a function only when the guard allows the call.
     *
     * @param credential the credential's JSON text as it was received, or null when none came
     * @param call what the caller wants to do
     * @param action what to run
     * @param <T> what the function returns
     * @param <E> what the function throws
     * @return what the function returned
     * @throws RefusedException when the guard refuses. The function did not run then.
     * @throws E when the function throws it
     */
    public <T, E extends Exception> T run(String credential, Call call, Action<T, E> action) throws E {
        Objects.requireNonNull(action, "action");
        Decision decision = check(credential, call);
        if (!decision.allowed()) {
            throw new RefusedException(decision);
        }
        return action.run();
    }

    /**
     * Decide one MCP {@code tools/call}. The credential is read from the
     * request's {@code _meta}, else from the {@code credential} argument, and it
     * must be for exactly these arguments.
     *
     * @param paramsJson the request's {@code params}, as JSON text
     * @return the decision. When it allows the call, give {@link Decision#arguments()} to the tool.
     */
    public Decision checkToolCall(String paramsJson) {
        return checkToolCall(paramsJson, new Tool());
    }

    /**
     * Decide one MCP {@code tools/call} for a tool that acts on one thing.
     *
     * @param paramsJson the request's {@code params}, as JSON text
     * @param resource what the call acts on, made from its arguments, such as {@code customers/{id}}
     * @return the decision. When it allows the call, give {@link Decision#arguments()} to the tool.
     */
    public Decision checkToolCall(String paramsJson, String resource) {
        return checkToolCall(paramsJson, new Tool().resource(Objects.requireNonNull(resource, "resource")));
    }

    /**
     * Decide one MCP {@code tools/call}, with more said about the tool.
     *
     * @param paramsJson the request's {@code params}, as JSON text
     * @param tool what the guard needs to know about the tool
     * @return the decision. When it allows the call, give {@link Decision#arguments()} to the tool.
     */
    public Decision checkToolCall(String paramsJson, Tool tool) {
        String[] action = {null};
        // The call as the trail shows it: never its arguments.
        String[] logResource = {null};
        return decided(() -> action[0], () -> {
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("fn", "toolCall");
            request.put("params", JsonReader.objectStrict(paramsJson));
            request.put("resource", tool.resource);
            request.put("amount", tool.amount);
            request.put("inputSchema", tool.inputSchema == null ? null : JsonReader.objectStrict(tool.inputSchema));
            request.put("schemaDefaults", tool.schemaDefaults == null ? null : JsonReader.objectStrict(tool.schemaDefaults));
            Map<String, Object> read = GuardNative.ask(core::guardRules, request);
            Object credential = read.get("credential");
            if (credential != null && !(credential instanceof String)) {
                throw new BadAnswer("the credential is not text");
            }
            // The call goes back to the core exactly as it came: it can say that it must be refused.
            Map<String, Object> call = GuardNative.object(read.get("call"));
            action[0] = JsonReader.string(call, "action");
            logResource[0] = text(call, "logResource");
            return decide((String) credential, call, GuardNative.object(read.get("arguments")));
        }, () -> shown("logResource", action[0], logResource[0]));
    }

    // -- the decision ---------------------------------------------------------

    /** Work that ends in a decision, or in anything else, which is a refusal. */
    private interface Work {
        Decision run() throws Exception;
    }

    /**
     * Runs the work, logs its decision and records it. Whatever goes wrong on
     * the way is a refusal. {@code seen} is the call as the audit trail shows
     * it, read once the work is done.
     */
    private Decision decided(Supplier<String> action, Work work, Supplier<Map<String, Object>> seen) {
        Decision decision;
        try {
            decision = Objects.requireNonNull(work.run());
        } catch (Throwable e) {
            decision = Decision.unfinished(nameOf(e), action.get());
        }
        try {
            log.write(decision.log(), decision);
        } catch (Throwable e) {
            decision = Decision.unfinished("the log: " + nameOf(e), action.get());
        }
        return recorded(seen, decision);
    }

    // -- the audit trail ------------------------------------------------------

    /** Where a guard records: the file, whether an entry is required, the policy's id, and whether the file could be written at the start. */
    private static final class Recording {
        final String path;
        final boolean required;
        final String policyId;
        final boolean on;

        Recording(String path, boolean required, String policyId, boolean on) {
            this.path = path;
            this.required = required;
            this.policyId = policyId;
            this.on = on;
        }
    }

    /** Works out where this guard records, and checks it can write there. A file named on purpose that cannot be written stops the start. */
    private Recording startRecording(Policy policy, Audit audit) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("fn", "start");
        request.put("policy", this.policy);
        request.put("policyFile", policy.file() == null ? null : policy.file().toString());
        request.put("folder", Paths.get("").toAbsolutePath().toString());
        request.put("given", audit == null ? null : audit.given());
        Map<String, Object> answer;
        try {
            answer = GuardNative.ask(core::guardAudit, request);
        } catch (Vouch.VouchException | IllegalArgumentException e) {
            throw new PolicyException(policy.source() + ": " + e.getMessage());
        }
        String error = text(answer, "error");
        if (error != null) {
            throw new PolicyException(error);
        }
        say(answer.get("say"));
        String path = text(answer, "path");
        if (path == null) {
            return null;
        }
        return new Recording(path, Boolean.TRUE.equals(answer.get("required")), text(answer, "policyId"),
                Boolean.TRUE.equals(answer.get("ok")));
    }

    /**
     * Writes the decision to the audit trail, before it goes back. When the
     * policy requires an entry and it could not be written, the answer is a
     * no. A clock or a writer that fails is an entry not written.
     */
    private Decision recorded(Supplier<Map<String, Object>> seen, Decision decision) {
        Recording r = recording;
        if (r == null || !(r.on || r.required)) {
            return decision;
        }
        boolean written = false;
        try {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("allowed", decision.allowed());
            d.put("reason", decision.reason());
            d.put("code", decision.code());
            d.put("issuer", decision.issuer());
            d.put("ruleId", decision.ruleId());
            d.put("passport", decision.passport());
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("fn", "record");
            request.put("path", r.path);
            request.put("now", clock.instant().truncatedTo(ChronoUnit.MICROS).toString());
            request.put("policyId", r.policyId);
            request.put("call", seen.get());
            request.put("decision", d);
            Map<String, Object> answer = GuardNative.ask(core::guardAudit, request);
            written = Boolean.TRUE.equals(answer.get("written"));
            say(answer.get("say"));
        } catch (Throwable e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            // Not written.
        }
        if (written || !r.required) {
            return decision;
        }
        Decision refused = Decision.auditNotWritten(decision);
        try {
            log.write(refused.log(), refused);
        } catch (Throwable e) {
            // It is a refusal either way.
        }
        return refused;
    }

    /** Says what the core said about the audit trail, if anything, on the logger {@code vouch.audit}. */
    private static void say(Object said) {
        if (!(said instanceof Map)) {
            return;
        }
        Map<?, ?> say = (Map<?, ?>) said;
        if (say.get("text") instanceof String) {
            AUDIT.log("warning".equals(say.get("level")) ? Level.WARNING : Level.INFO, (String) say.get("text"));
        }
    }

    /** The call as the audit trail shows it. */
    private static Map<String, Object> shown(String name, String action, String resource) {
        Map<String, Object> call = new LinkedHashMap<>();
        call.put("action", action);
        call.put(name, resource);
        return call;
    }

    /** A member that is text, or null. */
    private static String text(Map<String, Object> map, String name) {
        Object value = map.get(name);
        return value instanceof String ? (String) value : null;
    }

    /**
     * Asks the core until it is done. The core holds the order of the checks.
     * This loop only brings what the core asks for, and the core sees all of it
     * again in each round.
     */
    private Decision decide(String credential, Map<String, Object> call, Map<String, Object> arguments) throws Exception {
        Map<String, Object> request = request("step");
        request.put("credential", credential);
        request.put("call", call);
        request.put("revokedList", revokedNow());
        if (escrowKey != null) request.put("escrowKey", escrowKey);
        String voucher = call.get("sessionVoucher") == null ? null : GuardNative.write(call.get("sessionVoucher"));
        Map<String, Map<String, Object>> answers = new LinkedHashMap<>();
        String[] trouble = {null}; // what went wrong here, after which no yes can follow
        long started = System.nanoTime();
        Instant now = Instant.MIN;
        for (int round = 0; round < MAX_ROUNDS; round++) {
            now = noEarlier(now);
            request.put("now", now.toString());
            request.put("answers", answersNow(answers));
            Map<String, Object> answer = GuardNative.ask(core::guardRules, request);
            String next = JsonReader.string(answer, "next");
            if ("fetch".equals(next)) {
                fetch(GuardNative.object(answer.get("fetch")), answers, voucher, started);
                continue;
            }
            if (!keepVersions(GuardNative.object(answer.get("seen")))) {
                trouble[0] = "a DID's log is older than one that was seen before";
            }
            Decision decision;
            if ("done".equals(next)) {
                decision = new Decision(noted(answer.get("decision"), trouble[0]), arguments);
                if (decision.allowed() && !Boolean.FALSE.equals(call.get("consume"))) {
                    throw new BadAnswer("the core allowed a call and did not mark its credential used");
                }
            } else if ("mark".equals(next)) {
                decision = mark(answer, arguments, trouble[0], now);
            } else {
                throw new BadAnswer("the core asked for an unknown step");
            }
            if (decision.allowed() && trouble[0] != null) {
                throw new BadAnswer(trouble[0]);
            }
            return decision;
        }
        throw new BadAnswer("the check took too many rounds");
    }

    /** Marks the credential used, last of all, and takes the decision the core made for the store's answer. */
    private Decision mark(Map<String, Object> answer, Map<String, Object> arguments, String trouble, Instant asked) {
        Map<String, Object> replay = GuardNative.object(answer.get("replay"));
        String key = JsonReader.string(replay, "key");
        Object ends = replay.get("expiresAt");
        if (key == null || key.isEmpty() || !(ends instanceof Number)) {
            throw new BadAnswer("the core named no replay key");
        }
        Instant expiresAt = Instant.EPOCH.plus(Math.round(((Number) ends).doubleValue() * 1e6), ChronoUnit.MICROS);
        Decision ifFirst = new Decision(answer.get("ifFirst"), arguments);
        Decision ifUsed = new Decision(answer.get("ifUsed"), null);
        if (ifUsed.allowed() || new Decision(answer.get("ifFailed"), null).allowed()) {
            throw new BadAnswer("the core allowed a credential that is not known to be new");
        }
        if (trouble != null) {
            throw new BadAnswer(trouble);
        }
        // Time has passed since the core was told the time.
        Instant now = stillGood(asked, expiresAt);
        boolean first;
        try {
            first = store.checkAndMark(key, expiresAt, now);
        } catch (Throwable e) {
            return new Decision(noted(answer.get("ifFailed"), nameOf(e)), null);
        }
        if (!first) {
            return ifUsed;
        }
        // A slow store can forget a key that ends while it answers, and then call it new.
        stillGood(now, expiresAt);
        return ifFirst;
    }

    /** Reads the clock again, and refuses when the credential has ended by now. */
    private Instant stillGood(Instant last, Instant expiresAt) {
        Instant now = noEarlier(last);
        if (now.isAfter(expiresAt)) {
            throw new BadAnswer("the credential ended during the check");
        }
        return now;
    }

    /** A decision of the core with what went wrong on this side added to its note and its log line. */
    private static Object noted(Object answer, String what) {
        if (what == null) {
            return answer;
        }
        Map<String, Object> d = new LinkedHashMap<>(GuardNative.object(answer));
        String note = Decision.printable(what);
        if (d.get("note") == null) d.put("note", note);
        if (d.get("log") != null) d.put("log", d.get("log") + " [" + note + "]");
        return d;
    }

    /** Brings what the core asked for. A null says that it could not be had. */
    private void fetch(Map<String, Object> wanted, Map<String, Map<String, Object>> answers,
            String voucher, long started) {
        if (wanted.isEmpty()) {
            throw new BadAnswer("the core asked for nothing");
        }
        for (Map.Entry<String, Object> kind : wanted.entrySet()) {
            Ask from = sources.get(kind.getKey());
            if (from == null) {
                throw new BadAnswer("the core asked for something this guard cannot fetch");
            }
            Map<String, Object> got = answers.computeIfAbsent(kind.getKey(), k -> new LinkedHashMap<>());
            for (String what : GuardNative.texts(kind.getValue())) {
                if (got.containsKey(what)) {
                    throw new BadAnswer("the core asked for the same thing twice");
                }
                got.put(what, null);
                if (System.nanoTime() - started > fetchBudget) continue;
                try {
                    got.put(what, from.get(what, voucher));
                } catch (Exception e) {
                    // No answer: it stays null, and the core decides, as in Rust, Swift and .NET.
                }
            }
        }
    }

    /** The answers so far. A log goes with the newest version of it that was seen, as it is known now. */
    private Map<String, Object> answersNow(Map<String, Map<String, Object>> answers) {
        Map<String, Object> out = new LinkedHashMap<>(answers);
        Map<String, Object> logs = answers.get("logs");
        if (logs != null) {
            Map<String, Object> read = new LinkedHashMap<>();
            for (Map.Entry<String, Object> log : logs.entrySet()) {
                Map<String, Object> one = null;
                if (log.getValue() != null) {
                    one = new LinkedHashMap<>();
                    one.put("text", log.getValue());
                    one.put("seen", versions.get(log.getKey()));
                }
                read.put(log.getKey(), one);
            }
            out.put("logs", read);
        }
        return out;
    }

    /** Keeps the versions the core has verified. False when another call has seen a later one meanwhile. */
    private boolean keepVersions(Map<String, Object> seen) {
        boolean newest = true;
        for (Map.Entry<String, Object> one : seen.entrySet()) {
            newest &= versions.put(one.getKey(), (String) one.getValue());
        }
        return newest;
    }

    private Map<String, Object> request(String fn) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("fn", fn);
        request.put("policy", policy);
        List<String> can = new ArrayList<>(sources.keySet());
        can.remove(FRESH_LISTS); // the core takes it as said
        request.put("can", can);
        return request;
    }

    /** The list for one call. An empty text refuses the call. */
    private String revokedNow() {
        try {
            return revoked.read();
        } catch (PolicyException e) {
            if (!e.getMessage().equals(told)) {
                told = e.getMessage(); // once, and not for every call
                LOGGER.severe("Vouch Protocol: " + told);
            }
            return "";
        }
    }

    /** The time now, and never one before {@code last}, whatever happens to the clock. */
    private Instant noEarlier(Instant last) {
        Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
        return now.isBefore(last) ? last : now;
    }

    /** What went wrong, for the log. Only this SDK's own words are shown: others can hold a secret. */
    private static String nameOf(Throwable e) {
        if (e instanceof InterruptedException) {
            Thread.currentThread().interrupt();
        }
        return e instanceof BadAnswer || e instanceof Vouch.VouchException ? e.getMessage() : e.getClass().getSimpleName();
    }

    /** The check cannot go on. */
    private static final class BadAnswer extends RuntimeException {
        BadAnswer(String message) {
            super(message);
        }
    }

    // -- what a guard takes ---------------------------------------------------

    /**
     * What {@link Guard#run} runs.
     *
     * @param <T> what it returns
     * @param <E> what it throws
     */
    @FunctionalInterface
    public interface Action<T, E extends Exception> {
        /**
         * Do it.
         *
         * @return its result
         * @throws E when it fails
         */
        T run() throws E;
    }

    /**
     * Gets one thing the guard asks for. It is called from many threads at
     * once. When it throws, the call is refused. When it fetches, use https,
     * follow no redirect to another place, and set a time limit and a size
     * limit.
     *
     * @param <T> what it gets
     */
    @FunctionalInterface
    public interface Source<T> {
        /**
         * Get it.
         *
         * @param what the DID that is asked about, or the address of a status list
         * @return what was asked for, or null when there is none
         * @throws Exception when it could not be had
         */
        T get(String what) throws Exception;
    }

    /** Says what you know about the authority of a DID. */
    @FunctionalInterface
    public interface AuthoritySource {
        /**
         * What is known now.
         *
         * @param did the DID that is asked about
         * @param sessionVoucher the voucher that came with the call, as JSON text, or null. Nobody has checked it yet.
         * @return the facts, as the text of a JSON object, or null when they could not be had
         * @throws Exception when they could not be had
         */
        String factsFor(String did, String sessionVoucher) throws Exception;
    }

    /** How the guard gets one of the things the core asks for, as JSON. */
    interface Ask {
        Object get(String what, String voucher) throws Exception;
    }

    /** Takes the one line that a guard writes for each decision. */
    @FunctionalInterface
    public interface Log {
        /**
         * Write it.
         *
         * @param line a single line of plain text
         * @param decision the decision it is about
         * @throws Exception when it cannot be written. The guard then refuses the call.
         */
        void write(String line, Decision decision) throws Exception;
    }

    /** Settings of a {@link Guard}. Each one can be left out. */
    public static final class Options {
        private ReplayStore replayStore;
        private Clock clock = Clock.systemUTC();
        private Log log = (line, decision) -> LOGGER.log(decision.allowed() ? Level.INFO : Level.WARNING, line);
        final Map<String, Ask> sources = new LinkedHashMap<>();
        DidVersions versions = DidVersions.SHARED;
        private String escrowKey;
        private Audit audit;

        /** The settings a guard has by itself. */
        public Options() {}

        /**
         * Where used credentials are remembered. By default every guard in the
         * process shares one {@link MemoryReplayStore}. Several servers need one
         * store that they share.
         *
         * @param store the store
         * @return this
         */
        public Options replayStore(ReplayStore store) {
            this.replayStore = Objects.requireNonNull(store, "store");
            return this;
        }

        /**
         * How to get a DID document: the document's JSON text, for a DID.
         * Without it, only a did:key and the keys in the policy are known.
         *
         * @param source the function
         * @return this
         */
        public Options fetchDocument(Source<String> source) {
            return source("documents", source, text -> text);
        }

        /**
         * How to get the log of a did:webvh DID: the text of its
         * {@code did.jsonl}, for a DID.
         *
         * @param source the function
         * @return this
         */
        public Options fetchDidLog(Source<String> source) {
            return source("logs", source, text -> text);
        }

        /**
         * How to get a status list, which says whether a credential was
         * revoked: its JSON text, for its address. Without it, a credential that
         * names a status list is refused.
         *
         * @param source the function
         * @return this
         */
        public Options fetchStatusList(Source<String> source) {
            source(FRESH_LISTS, source, text -> text);
            return source("statusLists", source, text -> text);
        }

        /**
         * What you know about the authority of a DID, for a tier that checks it:
         * a JSON object such as
         * {@code {"lastSeenEpoch": {"by": {"did:web:authority.example": 4}}, "currentStatus": "active"}}.
         *
         * @param source the function
         * @return this
         */
        public Options authoritySource(AuthoritySource source) {
            Objects.requireNonNull(source, "source");
            sources.put("authority", (did, voucher) -> {
                String facts = source.factsFor(did, voucher);
                return facts == null ? null : JsonReader.objectStrict(facts);
            });
            return this;
        }

        /**
         * When a DID's last heartbeat was, or null when there was none. An
         * intent that was sealed before it is then refused.
         *
         * @param source the function
         * @return this
         */
        public Options lastPulse(Source<Instant> source) {
            return source("lastPulse", source, at -> Collections.singletonMap("at", at == null ? null : at.toString()));
        }

        /**
         * The authority epochs of a DID: which epoch each authority has given
         * it, by the authority's DID. The highest one counts, and one from an
         * authority this server has revoked does not. A grant from another epoch
         * is then refused, and so is one for a DID nobody has given an epoch.
         *
         * @param source the function
         * @return this
         */
        public Options epochs(Source<Map<String, Long>> source) {
            return source("epochs", source,
                    by -> Collections.singletonMap("by", by == null ? Collections.emptyMap() : new LinkedHashMap<>(by)));
        }

        /**
         * The Ed25519 public key (Multikey text) of the escrow that seals
         * intents, for a tier that sets {@code intentSealMaxAge}.
         *
         * @param multikey the key
         * @return this
         */
        public Options escrowKey(String multikey) {
            this.escrowKey = Objects.requireNonNull(multikey, "multikey");
            return this;
        }

        private <T> Options source(String kind, Source<T> source, Function<T, Object> asJson) {
            Objects.requireNonNull(source, "source");
            sources.put(kind, (what, voucher) -> asJson.apply(source.get(what)));
            return this;
        }

        /**
         * The clock, for tests.
         *
         * @param clock the clock
         * @return this
         */
        public Options clock(Clock clock) {
            this.clock = Objects.requireNonNull(clock, "clock");
            return this;
        }

        /**
         * Where the one line for each decision goes. By default it is the
         * {@code java.util.logging} logger named {@code vouch.guard}.
         *
         * @param log the function
         * @return this
         */
        public Options log(Log log) {
            this.log = Objects.requireNonNull(log, "log");
            return this;
        }

        /**
         * Where the guard records each decision (new in 4.5.0):
         * {@link Audit#off()}, {@link Audit#file(String)} or
         * {@link Audit#defaultPlace()}, each with {@link Audit#required()} if
         * you like. Leave it out for the policy's {@code "audit"}, and without
         * that for {@code vouch-audit.jsonl} next to the policy file. Where the
         * guard records, and when it cannot, goes to the
         * {@code java.util.logging} logger named {@code vouch.audit}.
         *
         * @param audit the setting
         * @return this
         */
        public Options audit(Audit audit) {
            this.audit = Objects.requireNonNull(audit, "audit");
            return this;
        }
    }

    /** What {@link Guard#checkToolCall(String, Tool)} needs to know about a tool. Each part can be left out. */
    public static final class Tool {
        private String resource;
        private String amount;
        private String inputSchema;
        private String schemaDefaults;

        /** A tool whose credential is for exactly the arguments of the call. */
        public Tool() {}

        /**
         * What a call acts on, made from its arguments.
         *
         * @param template such as {@code customers/{id}}
         * @return this
         */
        public Tool resource(String template) {
            this.resource = template;
            return this;
        }

        /**
         * The argument that holds what a call spends, so that a spending cap
         * holds for it.
         *
         * @param argument the argument's name
         * @return this
         */
        public Tool amount(String argument) {
            this.amount = argument;
            return this;
        }

        /**
         * The tool's input schema, as your server lists it. The guard fills in
         * its defaults, and checks that the tool reads what the credential was
         * signed for.
         *
         * @param json the schema, a JSON object
         * @return this
         */
        public Tool inputSchema(String json) {
            this.inputSchema = Objects.requireNonNull(json, "json");
            return this;
        }

        /**
         * The values the tool fills in for arguments that are left out, for a
         * server that does not have the schema at hand. Give this or
         * {@link #inputSchema}: with both, every call is refused.
         *
         * @param json a JSON object, such as {@code {"limit": 10}}
         * @return this
         */
        public Tool schemaDefaults(String json) {
            this.schemaDefaults = Objects.requireNonNull(json, "json");
            return this;
        }
    }
}
