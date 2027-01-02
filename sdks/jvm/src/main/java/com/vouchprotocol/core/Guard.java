package com.vouchprotocol.core;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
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
    /** Refused lines for the default log, said once each, then counted; null with a log of your own. */
    final RepeatedLines denyLines;
    private final Map<String, Ask> sources;
    private final DidVersions versions;
    private final String escrowKey;
    private final long fetchBudget;
    private final long clockSkew;
    private final String target;
    private final SpiffeBindings spiffe;
    private final PeerCertificate peerCertificate;
    private final Consumer<Map<String, Object>> span;
    private final List<String> partners;
    private volatile String told;
    private final Recording recording;
    private final JobStore jobStore;
    // trust.keys of the policy: the keys pinned per DID.
    private final Object trustKeys;
    // Sends this guard's reports of tries to the vitals service; null without an identity.
    private final TryReporter reporter;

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
        // What is read would be of no use, and a call would run whatever
        // workspace it came from.
        if (options.peerCertificate != null && options.spiffe == null) {
            throw new PolicyException("peerCertificate says which workspace a call comes from, and the guard does not "
                    + "check it. Say which workspace each agent may call from: "
                    + "new Guard.Options().spiffe(SpiffeBindings.fromFile(Paths.get(\"bindings.json\")))");
        }
        this.policy = policy.text();
        this.clockSkew = policy.clockSkewSeconds();
        this.core = policy.core();
        this.store = storeFor(policy, options.replayStore);
        this.clock = options.clock;
        this.log = options.log;
        this.denyLines = options.logSet ? null : new RepeatedLines(line -> LOGGER.warning(line));
        this.sources = new LinkedHashMap<>(options.sources);
        this.versions = options.versions;
        this.versions.keep(policy.trustedRoot());
        this.escrowKey = options.escrowKey;
        this.fetchBudget = TimeUnit.SECONDS.toNanos(policy.fetchBudget());
        this.revoked = new RevokedList(policy.file(), policy.revokedList());
        this.target = policy.target();
        this.spiffe = options.spiffe;
        this.peerCertificate = options.peerCertificate;
        this.span = options.span;
        this.partners = options.partners;
        this.trustKeys = member(policy.filled(), "trust", "keys");
        // The policy's own pin of the vitals service checks its answers too.
        JobStore counter = options.jobStore;
        if (counter instanceof VitalsJobStore && ((VitalsJobStore) counter).mldsaKey() == null) {
            String pinned = pinnedMldsa(((VitalsJobStore) counter).vitals());
            if (pinned != null) counter = ((VitalsJobStore) counter).withKey(pinned);
        }
        this.jobStore = counter;
        if (options.identity != null) {
            if (!options.identity.did().startsWith("did:key:") || !options.identity.holdsOwnKey()) {
                throw new PolicyException("a guard's identity is a did:key with an Ed25519 key it holds");
            }
            if (!(jobStore instanceof ReportTaker)) {
                throw new PolicyException("a guard with an identity reports to a vitals service: give it a "
                        + "VitalsJobStore (Options.jobStore)");
            }
            boolean both = !Boolean.FALSE.equals(member(policy.filled(), "signing", "hybrid"));
            try {
                this.reporter = new TryReporter(options.identity, both,
                        card -> (ReportTaker) storeFor(card, false), clock);
            } catch (AgentIdentity.AgentIdentityException e) {
                throw new PolicyException(e.getMessage()
                        + " (a guard signs its reports as its policy's signing.hybrid says)");
            }
        } else {
            this.reporter = null;
        }
        String listed = revoked.read();
        Map<String, Object> request = request("start");
        request.put("revokedList", listed);
        if (spiffe != null) request.put("workspace", spiffe.toJson());
        Object said = GuardNative.askOrFail(core::guardRules, request, policy.source()).get("say");
        if (said instanceof Map && ((Map<?, ?>) said).get("text") instanceof String) {
            LOGGER.warning((String) ((Map<?, ?>) said).get("text"));
        }
        sayAtStart(listed);
        this.recording = startRecording(policy, options.audit);
    }

    private static Object member(Object value, String... path) {
        for (String name : path) {
            value = value instanceof Map ? ((Map<?, ?>) value).get(name) : null;
        }
        return value;
    }

    /** The ML-DSA key trust.keys pins for a DID, or null. */
    private String pinnedMldsa(Object did) {
        Object key = member(trustKeys, String.valueOf(did), "mldsa");
        return key instanceof String ? (String) key : null;
    }

    /** The first grant of the credential's chain, or the credential itself: where a call under a job card has its card. */
    private static Object firstGrant(Object credential) {
        Object chain = member(credential, "credentialSubject", "delegationChain");
        if (chain instanceof List && !((List<?>) chain).isEmpty()) {
            Object parent = member(((List<?>) chain).get(0), "parentCredential");
            if (parent != null) return parent;
        }
        return credential;
    }

    /** The job store for a call, from its credential's JSON text. */
    JobStore storeForCall(Object credential) {
        if (!(credential instanceof String)) return jobStore;
        try {
            return storeFor(firstGrant(JsonReader.parseStrict((String) credential)), true);
        } catch (RuntimeException e) {
            return jobStore;
        }
    }

    /**
     * The job store, with the vitals service's key from {@code card} when this
     * guard was given none: the one the card names, which counts when the policy
     * pins the ML-DSA key of the card's owner. {@code checked} is false for a
     * card whose signatures nothing has checked yet.
     */
    private JobStore storeFor(Object card, boolean checked) {
        if (!(jobStore instanceof VitalsJobStore) || ((VitalsJobStore) jobStore).mldsaKey() != null) return jobStore;
        VitalsJobStore store = (VitalsJobStore) jobStore;
        try {
            if (!checked) {
                // Both signatures: a card with two names its owner's key.
                if (member(card, "credentialSubject", "intent", "policy", "job", "mldsaPublicKey") == null) {
                    return store;
                }
                Job.ask("job.cardVerify", "card", card);
            }
            Object issuer = member(card, "issuer");
            if (issuer instanceof Map) issuer = ((Map<?, ?>) issuer).get("id");
            Map<String, Object> said = Job.ask("job.vitalsKeys", "card", card,
                    "ownerMldsaPublicKey", pinnedMldsa(issuer), "given", null);
            Object key = member(said, "keys", "mldsa");
            if (!(key instanceof String) || !store.vitals().equals(said.get("vitals"))) return store;
            return store.withKey((String) key);
        } catch (RuntimeException e) {
            return store; // not a card that can be read: no key from it
        }
    }

    /**
     * The file this guard records each decision in (new in 5.0.0).
     *
     * @return the file's whole path, or null when recording is off
     */
    public String auditPath() {
        return recording == null ? null : recording.path;
    }

    /**
     * How many reports of tries this guard sent and the vitals service signed
     * that it read.
     *
     * @return the count; zero for a guard with no identity
     */
    public long reportsSent() {
        return reporter == null ? 0 : reporter.sent();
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
     * in 5.0.0). The change goes to this server's revoked list, with the same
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
        Map<String, Object>[] sent = holder();
        return spanned("function", sent, decided(() -> call == null ? null : call.action(),
                () -> decide(credential, sent[0] = callJson(call), null, call.jobArguments(), null, null),
                () -> shown(sent[0])));
    }

    /**
     * Decide one call signed with {@link AgentIdentity#signCall}: the same
     * decision as {@link #check}, with the action and the resource read from
     * the signed call by the core. When it allows the call, run the tool with
     * exactly the request's {@code arguments}. It never throws because of what
     * the caller sent.
     *
     * @param request the signed call, {@code {"action", "arguments", "credential"}}, as the text received
     * @return the decision
     */
    public Decision checkCall(String request) {
        return checkCall(request, null);
    }

    /**
     * What else came with a call that {@link #checkCall(String, CheckCallOptions)}
     * decides, such as the agent's live pass. The action, the resource and the
     * arguments come from the signed call alone, so they are not here.
     */
    public static final class CheckCallOptions {
        private String target;
        private String tier;
        private Double amount;
        private Boolean consume;
        private String livePass;
        private String sessionProof;
        private String peerSpiffeId;
        private String spiffeBinding;
        private List<byte[]> peerCertificate;
        private Collection<String> callersByName;

        /** As {@link Call#target(String)}. */
        public CheckCallOptions target(String value) {
            target = value;
            return this;
        }

        /** As {@link Call#tier(String)}. */
        public CheckCallOptions tier(String value) {
            tier = value;
            return this;
        }

        /** As {@link Call#amount(double)}. */
        public CheckCallOptions amount(double value) {
            amount = value;
            return this;
        }

        /** As {@link Call#consume(boolean)}. */
        public CheckCallOptions consume(boolean value) {
            consume = value;
            return this;
        }

        /** As {@link Call#livePass(String)}: the live pass that came with the call, as JSON text. */
        public CheckCallOptions livePass(String livePassJson) {
            livePass = livePassJson;
            return this;
        }

        /**
         * As {@link Call#sessionProof(String)}: the session proof that came with
         * a call under a card counted at a vitals service, as JSON text. The
         * job pass goes in {@link #livePass(String)}.
         */
        public CheckCallOptions sessionProof(String sessionProofJson) {
            sessionProof = sessionProofJson;
            return this;
        }

        /** As {@link Call#peerSpiffeId(String)}. */
        public CheckCallOptions peerSpiffeId(String id) {
            peerSpiffeId = id;
            return this;
        }

        /** As {@link Call#spiffeBinding(String)}. */
        public CheckCallOptions spiffeBinding(String bindingJson) {
            spiffeBinding = bindingJson;
            return this;
        }

        /** As {@link Call#peerCertificate(List)}. */
        public CheckCallOptions peerCertificate(List<byte[]> chain) {
            peerCertificate = chain;
            return this;
        }

        /** As {@link Call#callersByName(Collection)}. */
        public CheckCallOptions callersByName(Collection<String> dids) {
            callersByName = dids;
            return this;
        }

        Call onto(Call call) {
            if (target != null) call.target(target);
            if (tier != null) call.tier(tier);
            if (amount != null) call.amount(amount);
            if (consume != null) call.consume(consume);
            if (livePass != null) call.livePass(livePass);
            if (sessionProof != null) call.sessionProof(sessionProof);
            if (peerSpiffeId != null) call.peerSpiffeId(peerSpiffeId);
            if (spiffeBinding != null) call.spiffeBinding(spiffeBinding);
            if (peerCertificate != null) call.peerCertificate(peerCertificate);
            if (callersByName != null) call.callersByName(callersByName);
            return call;
        }
    }

    /**
     * {@link #checkCall(String)}, with what else came with the call, such as
     * the live pass: {@code guard.checkCall(request, new Guard.CheckCallOptions().livePass(pass))}.
     *
     * @param request the signed call, as the text received
     * @param options what else came with the call, or null for nothing
     * @return the decision
     */
    public Decision checkCall(String request, CheckCallOptions options) {
        return checkCall(request, options, List.of());
    }

    /** {@code after}: the other guards of the same tool that let this very credential through a moment ago. */
    Decision checkCall(String request, CheckCallOptions options, List<Guard> after) {
        Map<String, Object> read;
        try {
            Object signed;
            try {
                signed = request == null ? null : JsonReader.parseStrict(request);
            } catch (RuntimeException e) {
                signed = null;
            }
            Map<String, Object> members = new LinkedHashMap<>();
            members.put("request", signed);
            read = Job.ask("job.readCall", members);
        } catch (Throwable e) {
            Decision unfinished = Decision.unfinished(nameOf(e), null);
            return refuseCall(new Call(null, null), unfinished);
        }
        Object refusal = read.get("refusal");
        if (refusal instanceof Map) {
            Map<?, ?> said = (Map<?, ?>) refusal;
            Object reason = said.get("reason");
            Object detail = said.get("detail");
            Decision denied;
            try {
                denied = Decision.refused(String.valueOf(reason), detail instanceof String ? (String) detail : null,
                        null, null, null);
            } catch (Throwable e) {
                denied = Decision.unfinished(nameOf(e), null);
            }
            return refuseCall(new Call(null, null), denied);
        }
        Map<?, ?> asked = read.get("call") instanceof Map ? (Map<?, ?>) read.get("call") : new LinkedHashMap<>();
        Object action = asked.get("action");
        Object resource = asked.get("resource");
        Call made = new Call(action instanceof String ? (String) action : "",
                resource instanceof String ? (String) resource : "");
        Call call = options == null ? made : options.onto(made);
        Map<String, Object> arguments = asked.get("arguments") instanceof Map
                ? GuardNative.object(asked.get("arguments")) : null;
        Object signed = read.get("credential");
        String credential = signed == null ? null : GuardNative.write(signed);
        // The arguments go to the job step, and to the tool when it is allowed.
        Map<String, Object>[] sent = holder();
        return spanned("function", sent, decided(call::action,
                () -> decide(credential, sent[0] = callJson(call), arguments, arguments, null,
                        after.isEmpty() ? null : new After(after)),
                () -> shown(sent[0])));
    }

    /** One more rule, asked when the guard would allow and before the credential is marked used. */
    interface LastCheck {
        /** The refusal, or null to go on. */
        Decision refusal(Decision ifFirst);
    }

    /**
     * In the place of one more rule when other guards of the same tool let this
     * very credential through a moment ago. A mark or a count they made in this
     * guard's own store is no second use. It refuses nothing, and every other
     * check is made as always.
     */
    private final class After implements LastCheck {
        private final boolean marked;
        private final boolean counted;

        After(List<Guard> guards) {
            marked = guards.stream().anyMatch(each -> each.store == store);
            // Without a store of their own, two guards count in the same folder store.
            counted = guards.stream().anyMatch(each -> each.jobStore == jobStore);
        }

        @Override
        public Decision refusal(Decision ifFirst) {
            return null;
        }
    }

    /** {@link #check} with one more rule, asked after every other check passed. */
    Decision checkHooked(String credential, Call call, Map<String, Object> arguments, LastCheck last) {
        return checkHooked(credential, call, arguments, last, null);
    }

    /**
     * {@link #checkHooked(String, Call, Map, LastCheck)} with a {@code take},
     * run after that. It takes what the call uses up, such as one of a task
     * grant's calls, as the very last step of a call every other check let
     * through: after the mark and every late check. A call refused earlier
     * takes nothing. It is handed the yes and gives the refusal, or null.
     */
    Decision checkHooked(String credential, Call call, Map<String, Object> arguments, LastCheck last,
            LastCheck take) {
        Map<String, Object>[] sent = holder();
        return spanned("function", sent, decided(() -> call.action(),
                () -> takeLast(decide(credential, sent[0] = callJson(call), arguments, null, last), take),
                () -> shown(sent[0])));
    }

    /**
     * Runs {@code take} on a call that is allowed, as the last step before the
     * yes. A trail that cannot take the entry refuses first, so it takes nothing.
     */
    private Decision takeLast(Decision decision, LastCheck take) {
        if (take == null || !decision.allowed()) return decision;
        if (!auditReady()) return Decision.auditNotWritten(null);
        Decision refusal = take.refusal(decision);
        if (refusal == null) return decision;
        if (refusal.allowed()) {
            throw new BadAnswer("a refusal that allows");
        }
        return refusal;
    }

    /** Record and log a refusal made before the guard was asked. */
    Decision refuseCall(Call call, Decision refusal) {
        Map<String, Object>[] sent = holder();
        sent[0] = call.toJson();
        return spanned("function", sent, decided(() -> call.action(), () -> refusal, () -> shown(sent[0])));
    }

    Instant now() {
        return clock.instant();
    }

    long clockSkewSeconds() {
        return clockSkew;
    }

    ReplayStore replayStore() {
        return store;
    }

    /**
     * {@link #check} for a call whose amount only your tool can say. The
     * amount is asked once every other check passed, so a refused call asks
     * for nothing. A null refuses the call, and {@link Call#amount} is not used.
     *
     * @param credential the credential's JSON text as it was received, or null when none came
     * @param call what the caller wants to do
     * @param amount says what the call spends
     * @return the decision
     */
    public Decision checkWithAmount(String credential, Call call, Supplier<Double> amount) {
        Objects.requireNonNull(amount, "amount");
        Map<String, Object>[] sent = holder();
        return spanned("function", sent, decided(() -> call == null ? null : call.action(), () -> {
            Map<String, Object> read = callJson(call);
            read.remove("amount");
            return decide(credential, sent[0] = read, null, call.jobArguments(), amount, null);
        }, () -> shown(sent[0])));
    }

    /**
     * The A2A extension of Vouch Protocol. An agent card that declares it holds
     * its credential in the {@code params} of that declaration, and a signed
     * call goes in the {@code metadata} of an A2A message under it.
     */
    public static final String A2A_EXTENSION_URI =
            "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md";

    /**
     * Whether an A2A Agent Card's credential is good for the card. A card is
     * shown to many, so its credential is not used up, unless
     * {@code singleUse} is true.
     *
     * @param card the card, as the text you received
     * @param singleUse use the credential up
     * @return the decision
     */
    public Decision checkAgentCard(String card, boolean singleUse) {
        Map<String, Object>[] sent = holder();
        sent[0] = Map.of("action", "a2a.agent_card");
        return spanned("a2a", sent, decided(() -> "a2a.agent_card", () -> {
            Map<String, Object> input = new LinkedHashMap<>();
            input.put("card", Objects.requireNonNull(card, "card"));
            input.put("singleUse", singleUse);
            return decide(input, singleUse, null, null, null);
        }, () -> shown(sent[0])));
    }

    /** {@link #checkAgentCard} for a card whose credential is shown again and again. */
    public Decision checkAgentCard(String card) {
        return checkAgentCard(card, false);
    }

    /**
     * Whether a tool call that an OpenAI model asked for may run.
     *
     * @param toolCall the model's tool call, as JSON text
     * @param credential the credential that came beside it, or null when none came
     * @param resource what the call acts on, as in {@link Tool#resource}, or null
     * @param amount the argument that holds what the call spends, or null
     * @return the decision. When it allows the call, give {@link Decision#arguments()} to the function.
     */
    public Decision checkOpenAIToolCall(String toolCall, String credential, String resource, String amount) {
        // The call as the trail shows it: never its arguments. The core sets its logResource.
        Map<String, Object>[] seen = holder();
        return spanned("openai", holder(), decided(() -> null, () -> {
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("fn", "openaiCall");
            request.put("toolCall", toolCall);
            request.put("resource", resource);
            request.put("amount", amount);
            Map<String, Object> read = GuardNative.ask(core::guardRules, request);
            Map<String, Object> call = GuardNative.object(read.get("call"));
            seen[0] = call;
            Object arguments = read.get("arguments");
            return decide(credential, call, arguments == null ? null : GuardNative.object(arguments), null);
        }, () -> shownTool(seen[0])));
    }

    /** {@link #checkOpenAIToolCall} for a function whose credential is for exactly its arguments. */
    public Decision checkOpenAIToolCall(String toolCall, String credential) {
        return checkOpenAIToolCall(toolCall, credential, null, null);
    }

    /** {@link #check} for a call that is in the core's own form already. */
    Decision checkJson(String credential, Map<String, Object> call) {
        return checkJson(credential, call, null);
    }

    Decision checkJson(String credential, Map<String, Object> call, Supplier<Double> amount) {
        return spanned("function", holder(call),
                decided(() -> JsonReader.string(call, "action"), () -> decide(credential, call, null, amount),
                        () -> shown(call)));
    }

    /** The webhook's call, which the core made. */
    Decision checkHasura(String credential, Map<String, Object> call) {
        return spanned("hasura", holder(call),
                decided(() -> JsonReader.string(call, "action"), () -> decide(credential, call, null, null),
                        () -> shown(call)));
    }

    String target() {
        return target;
    }

    GuardNative.Core core() {
        return core;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object>[] holder() {
        return (Map<String, Object>[]) new Map<?, ?>[1];
    }

    private static Map<String, Object>[] holder(Map<String, Object> call) {
        Map<String, Object>[] held = holder();
        held[0] = call;
        return held;
    }

    /** Puts the decision on a span. A span never changes a decision. */
    private Decision spanned(String transport, Map<String, Object>[] call, Decision d) {
        if (span == null) {
            return d;
        }
        try {
            Map<String, Object> said = new LinkedHashMap<>();
            said.put("action", call[0] == null ? null : call[0].get("action"));
            said.put("tier", call[0] == null ? null : call[0].get("tier"));
            Map<String, Object> decision = new LinkedHashMap<>();
            decision.put("allowed", d.allowed());
            decision.put("reason", d.reason());
            decision.put("detail", d.detail());
            decision.put("issuer", d.issuer());
            decision.put("ruleId", d.ruleId());
            decision.put("tier", d.tier());
            decision.put("passport", d.passport());
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("fn", "span");
            request.put("kind", "guard");
            request.put("transport", transport);
            request.put("recordRefusedIssuers", partners);
            request.put("call", said);
            request.put("decision", decision);
            span.accept(GuardNative.ask(core::guardRules, request));
        } catch (Throwable e) {
            LOGGER.log(Level.FINE, "Vouch Protocol: no span ({0})", e.getClass().getSimpleName());
        }
        return d;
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
        Map<String, Object>[] seen = holder();
        return spanned("mcp", holder(), decided(() -> action[0], () -> {
            Map<String, Object> request = new LinkedHashMap<>();
            Map<String, Object> params = JsonReader.objectStrict(paramsJson);
            request.put("fn", "toolCall");
            request.put("params", params);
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
            Map<String, Object> call = new LinkedHashMap<>(GuardNative.object(read.get("call")));
            readPeer(call, tool.peerCertificate);
            action[0] = JsonReader.string(call, "action");
            seen[0] = call;
            Map<String, Object> arguments = GuardNative.object(read.get("arguments"));
            // A job call may sign the arguments as the tool gets them, or as
            // they were sent: the job step reads the ones it signed.
            Map<String, Object> sent = asSent(params);
            if (jobResource((String) credential, arguments) == null && sent != null) {
                String job = jobResource((String) credential, sent);
                if (job != null) {
                    Map<String, Object> asked = new LinkedHashMap<>(call);
                    asked.put("resource", job);
                    return decide((String) credential, asked, arguments, sent, null, null);
                }
            }
            return decide((String) credential, call, arguments, null);
        }, () -> shownTool(seen[0])));
    }

    // -- HTTP requests --------------------------------------------------------

    /** Reads an HTTP request with the core: {@code httpCall}, with this guard's policy. */
    interface HttpAsk {
        Map<String, Object> ask(String policy, GuardNative.Core core) throws Exception;
    }

    /** {@link HttpGuard#check}: read the request, then decide the call the core made of it. */
    Decision checkHttp(String action, String logResource, List<byte[]> chain, HttpAsk ask) {
        Map<String, Object>[] seen = holder();
        seen[0] = new LinkedHashMap<>();
        seen[0].put("action", action);
        seen[0].put("logResource", logResource);
        Map<String, Object>[] named = holder();
        named[0] = seen[0];
        return spanned("http", named, decided(() -> action, () -> {
            Map<String, Object> asked = ask.ask(policy, core);
            if ("done".equals(asked.get("next"))) {
                return new Decision(asked.get("decision"), null);
            }
            Object credential = asked.get("credential");
            if (credential != null && !(credential instanceof String)) {
                throw new BadAnswer("the credential is not text");
            }
            // The workload comes from the client certificate alone: the core
            // never reads one from the request.
            Map<String, Object> call = new LinkedHashMap<>(GuardNative.object(asked.get("call")));
            readPeer(call, chain);
            seen[0] = call;
            return decide((String) credential, call, null, null);
        }, () -> shownTool(seen[0])));
    }

    // -- the caller's workload ------------------------------------------------

    /**
     * The call as the core takes it, with the workload taken from the
     * certificate whenever one can be involved: then an ID your code passed in
     * never counts.
     */
    private Map<String, Object> callJson(Call call) {
        Map<String, Object> json = call.toJson();
        if (peerCertificate != null || call.certificate() != null) {
            json.remove("peerSpiffeId");
            readPeer(json, call.certificate());
        }
        return json;
    }

    private void readPeer(Map<String, Object> call, List<byte[]> chain) {
        if (peerCertificate == null || chain == null) {
            return;
        }
        String id = peerCertificate.readOrNull(chain, clock.instant());
        if (id != null) {
            call.put("peerSpiffeId", id);
        }
    }

    /**
     * What a call with these arguments must name as its resource, so the sending
     * side signs the same text a guard checks. An argument named "credential" is
     * left out. Without a template it is the canonical text of all of them; with
     * one, such as "reports/{path}", the template filled from them.
     *
     * @param argumentsJson the call's arguments, as a JSON object
     * @param template the template, or null
     * @return the resource
     * @throws Vouch.VouchException when the arguments cannot make one
     */
    public static String callResource(String argumentsJson, String template) {
        Objects.requireNonNull(argumentsJson, "argumentsJson");
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("fn", "callResource");
        request.put("arguments", argumentsJson);
        request.put("resource", template);
        Map<String, Object> answer = GuardNative.ask(GuardNative.CORE::guardRules, request);
        Object resource = answer.get("resource");
        if (!(resource instanceof String)) {
            Object problem = answer.get("problem");
            throw new Vouch.VouchException(problem instanceof String ? (String) problem
                    : "the arguments cannot make a resource");
        }
        return (String) resource;
    }

    /**
     * {@link #callResource(String, String)} for all the arguments.
     *
     * @param argumentsJson the call's arguments, as a JSON object
     * @return the resource
     */
    public static String callResource(String argumentsJson) {
        return callResource(argumentsJson, null);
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
        // Recorded first, then logged once: a refusal for the trail is the one line.
        decision = recorded(seen, decision);
        try {
            if (denyLines != null && !decision.allowed() && !LOGGER.isLoggable(Level.FINE)) {
                denyLines.say(decision.log());
            } else {
                log.write(decision.log(), decision);
            }
        } catch (Throwable e) {
            decision = Decision.unfinished("the log: " + nameOf(e), action.get());
        }
        return decision;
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
        return Decision.auditNotWritten(decision);
    }

    /**
     * Whether the entry the policy requires could be written to the trail now
     * (the core's "ready"). A trail that is off or not required is ready.
     */
    private boolean auditReady() {
        Recording r = recording;
        if (r == null || !r.required) return true;
        try {
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("fn", "ready");
            request.put("path", r.path);
            return Boolean.TRUE.equals(GuardNative.ask(core::guardAudit, request).get("ready"));
        } catch (Throwable e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            return false;
        }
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

    /**
     * The call as the audit trail shows it: its action, and the resource a
     * tool call's template made ({@code logResource}) or else its resource.
     * A call not read yet shows neither.
     */
    private static Map<String, Object> shown(Map<String, Object> call) {
        if (call != null && call.containsKey("logResource")) {
            return shownTool(call);
        }
        Map<String, Object> seen = new LinkedHashMap<>();
        seen.put("action", call == null ? null : text(call, "action"));
        if (call == null) {
            seen.put("logResource", null);
        } else {
            seen.put("resource", text(call, "resource"));
        }
        return seen;
    }

    /** A tool call as the audit trail shows it: never its arguments, only the resource its template made, or null. */
    private static Map<String, Object> shownTool(Map<String, Object> call) {
        Map<String, Object> seen = new LinkedHashMap<>();
        seen.put("action", call == null ? null : text(call, "action"));
        seen.put("logResource", call == null ? null : text(call, "logResource"));
        return seen;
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
    private Decision decide(String credential, Map<String, Object> call, Map<String, Object> arguments,
            Supplier<Double> amount) throws Exception {
        return decide(credential, call, arguments, amount, null);
    }

    private Decision decide(String credential, Map<String, Object> call, Map<String, Object> arguments,
            Supplier<Double> amount, LastCheck last) throws Exception {
        if (arguments != null) {
            // A call under a job card signs the hash of its arguments, under the
            // card's resource. Taken only when the hash is of these very
            // arguments; the job step checks the card id against the card.
            String job = jobResource(credential, arguments);
            if (job != null) {
                call = new LinkedHashMap<>(call);
                call.put("resource", job);
            }
        }
        return decide(credential, call, arguments, arguments, amount, last);
    }

    /** {@code jobArguments}: the call's arguments as the job step reads them, or null for none. */
    private Decision decide(String credential, Map<String, Object> call, Map<String, Object> arguments,
            Map<String, Object> jobArguments, Supplier<Double> amount, LastCheck last) throws Exception {
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("credential", credential);
        input.put("call", call);
        String livePass = call.get("livePass") == null ? null : GuardNative.write(call.get("livePass"));
        return decide(input, !Boolean.FALSE.equals(call.get("consume")), livePass, arguments, jobArguments, amount,
                last);
    }

    /** The arguments of a tools/call as they were sent, without the credential, or null. */
    private static Map<String, Object> asSent(Map<String, Object> params) {
        Object given = params.get("arguments");
        if (!(given instanceof Map)) return null;
        Map<String, Object> sent = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : ((Map<?, ?>) given).entrySet()) {
            if (!"credential".equals(e.getKey())) sent.put(String.valueOf(e.getKey()), e.getValue());
        }
        return sent;
    }

    /** The credential's claimed resource when it is the job resource of exactly these arguments, else null. */
    private static String jobResource(String credential, Map<String, Object> arguments) {
        if (credential == null || !credential.contains("\"" + Job.RESOURCE_PREFIX)) return null;
        try {
            Object subject = JsonReader.objectStrict(credential).get("credentialSubject");
            Object intent = subject instanceof Map ? ((Map<?, ?>) subject).get("intent") : null;
            Object claimed = intent instanceof Map ? ((Map<?, ?>) intent).get("resource") : null;
            return Job.resourceOf(claimed, arguments);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * {@code input} says which call this is: {@code credential} and
     * {@code call}, or {@code card} and {@code singleUse}. {@code consume}:
     * the credential is used up.
     */
    private Decision decide(Map<String, Object> input, boolean consume, String livePass, Map<String, Object> arguments,
            Supplier<Double> amount) throws Exception {
        return decide(input, consume, livePass, arguments, arguments, amount, null);
    }

    private Decision decide(Map<String, Object> input, boolean consume, String livePass, Map<String, Object> arguments,
            Map<String, Object> jobArguments, Supplier<Double> amount, LastCheck last) throws Exception {
        Decision decision = rounds(input, consume, livePass, arguments, jobArguments, amount, last);
        if (decision.allowed()) return decision;
        decision = stoppedInstead(input, decision);
        if (reporter != null) {
            reporter.note(input.get("credential"), input.get("call"), jobArguments != null ? jobArguments : arguments,
                    decision.code());
        }
        return decision;
    }

    /**
     * A call refused for a job pass that is gone, or out of date, when the job
     * was stopped or the caller paused: that is the reason, so the guard says
     * so, the same way every time. The vitals counter's signed look decides;
     * nothing is counted, and any other answer keeps the refusal as it was.
     */
    private Decision stoppedInstead(Map<String, Object> input, Decision decision) {
        String code = decision.code();
        if (!"job_pass_missing".equals(code) && !"job_pass_stale".equals(code)
                && !"job_session_proof_missing".equals(code)) {
            return decision;
        }
        Object credential = input.get("credential");
        if (!(jobStore instanceof SignedCallCounter) || !(credential instanceof String)) return decision;
        try {
            String said = ((SignedCallCounter) storeForCall(credential)).lastLook((String) credential, Job.time(now()));
            if (!"stopped".equals(said) && !"paused".equals(said)) return decision;
            Map<String, Object> taken = new LinkedHashMap<>();
            taken.put("answer", said);
            Map<String, Object> asked = new LinkedHashMap<>();
            asked.put("check", new LinkedHashMap<String, Object>());
            asked.put("taken", taken);
            Map<String, Object> answer = JsonReader.objectStrict(Job.rule("job.answer", GuardNative.write(asked)));
            Object reason = answer.get("reason");
            Object detail = answer.get("detail");
            return Decision.refused(reason instanceof String ? (String) reason : decision.reason(),
                    detail instanceof String ? (String) detail : null, "job pass gone after " + said, null, decision);
        } catch (RuntimeException e) {
            return decision;
        }
    }

    @SuppressWarnings("unchecked")
    private Decision rounds(Map<String, Object> input, boolean consume, String livePass, Map<String, Object> arguments,
            Map<String, Object> jobArguments, Supplier<Double> amount, LastCheck last) throws Exception {
        Map<String, Object> request = request("step");
        request.putAll(input);
        // What this guard did so far for a call under a job card. The core
        // says each step: mark, take, done.
        Map<String, Object> job = new LinkedHashMap<>();
        job.put("storeId", jobStore == null ? null : jobStore.storeId());
        job.put("arguments", jobArguments == null ? new LinkedHashMap<String, Object>() : jobArguments);
        request.put("job", job);
        // A job call asks this SDK's own last check at its mark, never again.
        boolean lastAsked = false;
        // A call counted at a counter elsewhere gets one last look there.
        boolean looked = false;
        request.put("revokedList", revokedNow());
        if (escrowKey != null) request.put("escrowKey", escrowKey);
        if (spiffe != null) request.put("workspace", spiffe.toJson());
        if (amount != null) ((List<String>) request.get("can")).add("amount");
        Map<String, Map<String, Object>> answers = new LinkedHashMap<>();
        String[] trouble = {null}; // what went wrong here, after which no yes can follow
        long started = System.nanoTime();
        Instant now = Instant.MIN;
        for (int round = 0; round < MAX_ROUNDS; round++) {
            // After the take the answer is given on the take's moment: a
            // credential that ends in between has its slot taken already, so
            // it is not refused for that.
            if (!job.containsKey("taken")) now = noEarlier(now);
            request.put("now", now.toString());
            request.put("answers", answersNow(answers));
            Map<String, Object> answer = GuardNative.ask(core::guardRules, request);
            String next = JsonReader.string(answer, "next");
            if ("fetch".equals(next)) {
                fetch(GuardNative.object(answer.get("fetch")), answers, livePass, started, amount);
                continue;
            }
            if (!keepVersions(GuardNative.object(answer.get("seen")))) {
                trouble[0] = "a DID's log is older than one that was seen before";
            }
            if ("take".equals(next)) {
                if (job.containsKey("taken")) {
                    throw new BadAnswer("the core asked the job store twice");
                }
                // The entry the policy requires must be writable before a slot
                // or a yes is taken.
                if (!auditReady()) return Decision.auditNotWritten(null);
                Map<String, Object> taken = take(GuardNative.object(answer.get("take")), jobArguments, now, input);
                if (last instanceof After && ((After) last).counted && "already_used".equals(taken.get("answer"))) {
                    taken = new LinkedHashMap<>(Map.of("answer", "allowed"));
                }
                job.put("taken", taken);
                continue;
            }
            Decision decision;
            if ("done".equals(next) && job.containsKey("taken") && !looked && jobStore instanceof SignedCallCounter
                    && Boolean.TRUE.equals(GuardNative.object(answer.get("decision")).get("allowed"))) {
                // A call counted elsewhere gets a last look there, as the
                // guard's last step. A stop since the count, or no answer, is
                // given to the core as what the store said, and the core
                // refuses the call; the slot stays used.
                looked = true;
                Map<String, Object> said = lastLook(
                        (SignedCallCounter) storeForCall(input.get("credential")), input, now);
                if (said != null) {
                    job.put("taken", said);
                    continue;
                }
            }
            if ("done".equals(next)) {
                decision = new Decision(noted(answer.get("decision"), trouble[0]), arguments);
                // A call under a job card was marked before it was counted.
                if (decision.allowed() && consume && !Boolean.TRUE.equals(job.get("marked"))) {
                    throw new BadAnswer("the core allowed a call and did not mark its credential used");
                }
                // A job call asked its last check at its mark. A call that is
                // not used up (consume false) has no job mark to build the yes
                // from, so it is asked here, as for every other call.
                if (decision.allowed() && last != null && !lastAsked) {
                    Decision refusal = last.refusal(decision);
                    if (refusal != null) decision = refusal;
                }
            } else if ("mark".equals(next)) {
                // A job's mark: mark, then step again for the count.
                boolean jobMark = "step".equals(answer.get("then"));
                if (jobMark == (answer.get("ifFirst") != null) || (jobMark && job.containsKey("marked"))) {
                    throw new BadAnswer("the core asked for a mark this guard does not know");
                }
                if (jobMark) {
                    // What the core knows of the caller: every refusal it
                    // words carries the issuer, tier and passport.
                    Map<String, Object> used = GuardNative.object(answer.get("ifUsed"));
                    Map<String, Object> yes = new LinkedHashMap<>();
                    yes.put("allowed", true);
                    yes.put("issuer", used.get("issuer"));
                    yes.put("tier", used.get("tier"));
                    yes.put("passport", used.get("passport"));
                    // A rule of this SDK's own may still refuse, before the
                    // replay store is asked: a refused call uses no
                    // credential, no slot, no request and no yes.
                    if (last != null) {
                        if (trouble[0] != null) {
                            throw new BadAnswer(trouble[0]);
                        }
                        lastAsked = true;
                        Decision refusal = last.refusal(new Decision(yes, arguments));
                        if (refusal != null) {
                            if (refusal.allowed()) {
                                throw new BadAnswer("a refusal that allows");
                            }
                            return refusal;
                        }
                    }
                }
                // A call the trail cannot record is refused before its
                // credential is used up, so it can be sent again.
                if (jobMark && !auditReady()) {
                    return Decision.auditNotWritten(new Decision(GuardNative.object(answer.get("ifUsed")), arguments));
                }
                decision = mark(answer, arguments, trouble[0], now, last, jobMark);
                if (decision == null) {
                    job.put("marked", true);
                    continue;
                }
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

    /**
     * Marks the credential used, last of all, and takes the decision the core
     * made for the store's answer. A job's mark ({@code jobMark}) has no
     * decision for a first use: it gives null, and the core is asked again.
     */
    private Decision mark(Map<String, Object> answer, Map<String, Object> arguments, String trouble, Instant asked,
            LastCheck last, boolean jobMark) {
        Map<String, Object> replay = GuardNative.object(answer.get("replay"));
        String key = JsonReader.string(replay, "key");
        Object ends = replay.get("expiresAt");
        if (key == null || key.isEmpty() || !(ends instanceof Number)) {
            throw new BadAnswer("the core named no replay key");
        }
        Instant expiresAt = Instant.EPOCH.plus(Math.round(((Number) ends).doubleValue() * 1e6), ChronoUnit.MICROS);
        Decision ifFirst = jobMark ? null : new Decision(answer.get("ifFirst"), arguments);
        Decision ifUsed = new Decision(answer.get("ifUsed"), null);
        if (ifUsed.allowed() || new Decision(answer.get("ifFailed"), null).allowed()) {
            throw new BadAnswer("the core allowed a credential that is not known to be new");
        }
        if (trouble != null) {
            throw new BadAnswer(trouble);
        }
        // A rule of this SDK's own may still refuse, before anything is used up.
        if (last != null && ifFirst != null && ifFirst.allowed()) {
            Decision refusal = last.refusal(ifFirst);
            if (refusal != null) {
                if (refusal.allowed()) {
                    throw new BadAnswer("a refusal that allows");
                }
                return refusal;
            }
        }
        // Time has passed since the core was told the time.
        Instant now = stillGood(asked, expiresAt);
        boolean first;
        try {
            first = store.checkAndMark(key, expiresAt, now);
        } catch (Throwable e) {
            return new Decision(noted(answer.get("ifFailed"), nameOf(e)), null);
        }
        if (!first && !(jobMark && last instanceof After && ((After) last).marked)) {
            return ifUsed;
        }
        // A slow store can forget a key that ends while it answers, and then call it new.
        Instant after = stillGood(now, expiresAt);
        // A binding may end while the store is asked.
        Object bound = answer.get("bindingUntil");
        if (bound != null) {
            double until = ((Number) bound).doubleValue();
            if (after.getEpochSecond() + after.getNano() / 1e9 > until) {
                Decision ended = new Decision(answer.get("ifBindingEnded"), null);
                if (ended.allowed()) {
                    throw new BadAnswer("the core allowed a call whose binding had ended");
                }
                return ended;
            }
        }
        return ifFirst;
    }

    /**
     * Asks the job store what the core said to ask: this guard's store, else
     * the folder store the card names in the default folder. A store that
     * cannot answer is unavailable, and the core refuses the call.
     */
    private Map<String, Object> take(Map<String, Object> take, Map<String, Object> arguments, Instant now,
            Map<String, Object> input) {
        try {
            if (jobStore instanceof SignedCallCounter) {
                // A store on another server is handed the signed call, which
                // it checks again before it counts.
                Map<String, Object> call = GuardNative.object(input.get("call"));
                Object credential = input.get("credential");
                if (!(credential instanceof String)) throw new BadAnswer("no credential to count");
                String said = ((SignedCallCounter) storeForCall(credential)).count((String) credential,
                        GuardNative.write(arguments == null ? new LinkedHashMap<>() : arguments),
                        call.get("livePass") == null ? null : GuardNative.write(call.get("livePass")),
                        call.get("sessionProof") == null ? null : GuardNative.write(call.get("sessionProof")),
                        Job.time(now));
                return new LinkedHashMap<>(JsonReader.objectStrict(said));
            }
            JobStore at = jobStore != null ? jobStore : new FileJobStore((String) take.get("storeId"));
            String check = GuardNative.write(take.get("check"));
            String said = "free".equals(take.get("store"))
                    ? at.free(check)
                    : at.take(check, GuardNative.write(arguments == null ? new LinkedHashMap<>() : arguments),
                            Job.time(now));
            return new LinkedHashMap<>(JsonReader.objectStrict(said));
        } catch (Throwable e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            Map<String, Object> unavailable = new LinkedHashMap<>();
            unavailable.put("answer", "unavailable");
            return unavailable;
        }
    }

    /**
     * What a counter elsewhere says right before the guard allows a call it
     * counted: null when the call may run, else the store's answer the core
     * refuses it for.
     */
    private static Map<String, Object> lastLook(SignedCallCounter counter, Map<String, Object> input, Instant now) {
        String said;
        try {
            Object credential = input.get("credential");
            said = credential instanceof String ? counter.lastLook((String) credential, Job.time(now)) : "unavailable";
        } catch (RuntimeException e) {
            said = "unavailable";
        }
        if ("allowed".equals(said)) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        if ("stopped".equals(said) || "paused".equals(said)) {
            out.put("answer", said);
            return out;
        }
        out.put("answer", "unavailable");
        out.put("why", "the job counter could not be reached right before the tool was to run, "
                + "and the call was counted already");
        return out;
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
            String livePass, long started, Supplier<Double> amount) {
        if (wanted.isEmpty()) {
            throw new BadAnswer("the core asked for nothing");
        }
        for (Map.Entry<String, Object> kind : wanted.entrySet()) {
            if (amount != null && kind.getKey().equals("amount")) {
                Double said = null;
                try {
                    said = amount.get();
                } catch (RuntimeException e) {
                    // No amount: the core refuses the call.
                }
                Map<String, Object> call = new LinkedHashMap<>();
                call.put("call", said == null || !Double.isFinite(said) ? null : said);
                answers.put("amount", call);
                continue;
            }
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
                    got.put(what, from.get(what, livePass));
                } catch (Exception e) {
                    // No answer: it stays null, and the core decides, as in Rust, Swift and .NET.
                    // But a server that answered with no document or log did answer: the core
                    // refuses an empty one.
                    boolean ofDid = kind.getKey().equals("documents") || kind.getKey().equals("logs");
                    if (ofDid && unusable(e)) got.put(what, "");
                }
            }
        }
    }

    /** Whether a safe fetch said that the server sent no document or log. */
    private static boolean unusable(Throwable e) {
        for (int i = 0; e != null && i < 8; i++, e = e.getCause()) {
            if (e instanceof VouchFetch.SafeFetchException) return ((VouchFetch.SafeFetchException) e).unusable;
        }
        return false;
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
         * @param livePass the live pass that came with the call, as JSON text, or null. Nobody has checked it yet.
         * @return the facts, as the text of a JSON object, or null when they could not be had
         * @throws Exception when they could not be had
         */
        String factsFor(String did, String livePass) throws Exception;
    }

    /** How the guard gets one of the things the core asks for, as JSON. */
    interface Ask {
        Object get(String what, String livePass) throws Exception;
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
        private boolean logSet;
        final Map<String, Ask> sources = new LinkedHashMap<>();
        DidVersions versions = DidVersions.SHARED;
        private String escrowKey;
        private Audit audit;
        private SpiffeBindings spiffe;
        private PeerCertificate peerCertificate;
        private Consumer<Map<String, Object>> span;
        private List<String> partners = Collections.emptyList();
        private JobStore jobStore;
        private AgentIdentity identity;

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
            sources.put("authority", (did, livePass) -> {
                String facts = source.factsFor(did, livePass);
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

        /**
         * Ask whether a DID is on a revocation registry. The guard asks about
         * the signer, and about who gave and who got each grant. A null or an
         * exception refuses the call: not knowing is not a no.
         *
         * @param source the function
         * @return this
         */
        public Options revocationRegistry(Source<Boolean> source) {
            return source("registry", source, revoked -> revoked);
        }

        /**
         * Ask a {@link RevocationRegistry}.
         *
         * @param registry the registry
         * @return this
         */
        public Options revocationRegistry(RevocationRegistry registry) {
            Objects.requireNonNull(registry, "registry");
            return revocationRegistry((Source<Boolean>) registry::isRevoked);
        }

        /**
         * Check each grant of a chain against these authority epochs.
         *
         * @param epochs the epochs
         * @return this
         */
        public Options authorityEpochs(AuthorityEpochs epochs) {
            Objects.requireNonNull(epochs, "epochs");
            return source("epochs", epochs::said, by -> Collections.singletonMap("by", by));
        }

        /**
         * Check which workload calls, against these bindings. A guard without
         * them refuses a call that names a workload.
         *
         * @param bindings the bindings
         * @return this
         */
        public Options spiffe(SpiffeBindings bindings) {
            this.spiffe = Objects.requireNonNull(bindings, "bindings");
            return this;
        }

        /**
         * Read each caller's workload from its client certificate
         * ({@link Call#peerCertificate}). Then an ID your code passes in never
         * counts. It needs {@link #spiffe}.
         *
         * @param reader the certificate reader
         * @return these options
         */
        public Options peerCertificate(PeerCertificate reader) {
            this.peerCertificate = Objects.requireNonNull(reader, "reader");
            return this;
        }

        /**
         * Take one span for each decision, to put on your tracer:
         * {@code {"name", "attributes", "events"}}. An error from the hook
         * changes no decision.
         *
         * @param hook the function
         * @param partners the DIDs whose refusals a span may name
         * @return this
         */
        public Options onSpan(Consumer<Map<String, Object>> hook, String... partners) {
            this.span = Objects.requireNonNull(hook, "hook");
            this.partners = Arrays.asList(partners.clone());
            return this;
        }

        private <T> Options source(String kind, Source<T> source, Function<T, Object> asJson) {
            Objects.requireNonNull(source, "source");
            sources.put(kind, (what, livePass) -> asJson.apply(source.get(what)));
            return this;
        }

        /**
         * Where calls under a job card are counted, such as a
         * {@link MemoryJobStore}: give it the same store the card was signed
         * for. Left out, a call under a card is counted in the
         * {@link FileJobStore} the card names, in its default folder, and is
         * refused when that folder is not there.
         *
         * @param store the store
         * @return this
         */
        public Options jobStore(JobStore store) {
            this.jobStore = Objects.requireNonNull(store, "store");
            return this;
        }

        /**
         * The guard's own key (a did:key with an Ed25519 key it holds), so it
         * can report tries to the vitals service of a job card that names it in
         * {@code watchedBy}. Each call it refuses as outside such a card is
         * reported in the background: the answer never waits for it, and never
         * changes. The job store must then be a {@link VitalsJobStore}.
         *
         * @param identity the guard's identity
         * @return this
         */
        public Options identity(AgentIdentity identity) {
            this.identity = Objects.requireNonNull(identity, "identity");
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
         * Where the one line for each decision goes, every line. By default it
         * is the {@code java.util.logging} logger named {@code vouch.guard},
         * where the same refusal again (the same caller, action, resource and words)
         * prints in full five times and is then counted: one line says how
         * many, 10 seconds later and when the program ends. With that logger
         * at {@code FINE}, every line prints.
         *
         * @param log the function
         * @return this
         */
        public Options log(Log log) {
            this.log = Objects.requireNonNull(log, "log");
            this.logSet = true;
            return this;
        }

        /**
         * Where the guard records each decision (new in 5.0.0):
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
        private List<byte[]> peerCertificate;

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
         * The client certificate the caller's TLS connection showed, in DER,
         * leaf first, for {@link Options#peerCertificate}.
         *
         * @param chain the certificates
         * @return this tool
         */
        public Tool peerCertificate(List<byte[]> chain) {
            this.peerCertificate = chain;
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
