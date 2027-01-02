package com.vouchprotocol.core;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;
import java.util.UUID;
import java.util.function.DoubleSupplier;
import java.util.function.Function;

/**
 * Ergonomic developer-experience layer over {@link Vouch}.
 *
 * Mirrors the Agent helper in the Python and TypeScript SDKs: one object that
 * holds an identity and signs and verifies, so callers do not build credential
 * JSON or pass seeds and public keys around by hand. The credential it produces
 * is the same wire format every Vouch Protocol SDK uses; this class only adds ergonomics
 * over the existing core calls in {@link Vouch}.
 *
 * <pre>
 *   AgentIdentity agent = AgentIdentity.create("agent.example");
 *   String signed = agent.sign("read", "did:web:files", "https://files/x");
 *   boolean ok = agent.verify(signed);
 *   agent.did();
 * </pre>
 *
 * With a domain the identity is {@code did:web:<domain>}; without one it is a
 * self-certifying {@code did:key}. The credential body is built in-language, the
 * same way the Python, TypeScript, and Go SDKs build it, and signed through the
 * core.
 */
public final class AgentIdentity {

    static final int DEFAULT_EXPIRY_SECONDS = 300;

    private final String did;
    private final String seedB64;
    private final String publicB64;
    private final int defaultExpirySeconds;
    // Issuers this agent trusts (DID to base64 Ed25519 key), and the short-lived
    // credentials it has accepted (replay key to keep-until, epoch seconds).
    private final Map<String, String> trusted = new HashMap<>();
    // The ML-DSA keys pinned with trust: DID to {the key in base64, the Multikey}.
    private final Map<String, String[]> trustedMldsa = new HashMap<>();
    private final ReplayMemory seen = new ReplayMemory();
    // The clock the replay mark reads, in seconds since the epoch, with the
    // part of a second. Tests set another one.
    DoubleSupplier markClock = () -> Instant.now().toEpochMilli() / 1000.0;

    // Keys from outside are checked here, so no way of loading them can skip it.
    private AgentIdentity(String did, String seedB64, String publicB64, int defaultExpirySeconds) {
        this(did, seedB64, publicB64, defaultExpirySeconds, false);
    }

    private AgentIdentity(String did, String seedB64, String publicB64, int defaultExpirySeconds, boolean freshKeys) {
        this.did = did;
        this.seedB64 = seedB64;
        this.publicB64 = publicB64;
        this.defaultExpirySeconds = defaultExpirySeconds;
        if (!freshKeys && !checksWhatItSigns()) {
            throw new AgentIdentityException("the DID, the seed and the public key do not belong together");
        }
    }

    // An identity can check what it signs. The core refuses a did:key that is
    // another key's, and a public key that is not the seed's. Some DIDs the core
    // does not take as a trusted name (a did:web on an IP address, say): for
    // those the one-key check shows the public key is the seed's.
    private boolean checksWhatItSigns() {
        if (did == null || seedB64 == null || !isKeyText(publicB64)) {
            return false;
        }
        try {
            String signed = signPlain("check", "self", "self", DEFAULT_EXPIRY_SECONDS);
            return verify(signed, StatusCheck.byCaller(), false).valid()
                    || (!did.startsWith("did:key:") && Vouch.verifyWithKeys(signed,
                            // The one-key check signs with Ed25519 alone.
                            new VerifyOptions().publicKeyB64(publicB64).requirePostQuantum(false))
                            .contains("\"valid\":true"));
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** What {@link #sign(String, String, String, SignOptions)} can also say. */
    public static final class SignOptions {
        private Number amount;
        private Integer validSeconds;
        private Integer reputationScore;
        private String parentCredential;
        private boolean postQuantum = true;

        /** What the action spends. Needed under a grant that caps spending. */
        public SignOptions amount(Number value) {
            amount = value;
            return this;
        }

        /** How long the credential lasts, in place of the identity's own default. */
        public SignOptions validSeconds(int value) {
            validSeconds = value;
            return this;
        }

        /** This agent's own score, from 0 to 100. */
        public SignOptions reputationScore(int value) {
            reputationScore = value;
            return this;
        }

        /** The grant or grant chain you sign under, as JSON. Left out, it is the one VOUCH_GRANT names. */
        public SignOptions parentCredential(String value) {
            parentCredential = value;
            return this;
        }

        /**
         * A proof for each post-quantum key the identity holds, next to the
         * Ed25519 proof. Default: true. False signs with the Ed25519 key alone.
         * It never makes a key up.
         */
        public SignOptions postQuantum(boolean value) {
            postQuantum = value;
            return this;
        }
    }

    /** What {@link #delegate(String, String, String, String, DelegateOptions)} can also say. */
    public static final class DelegateOptions {
        private Number maxSpend;
        private Integer validSeconds;
        private Integer reputationScore;
        private String parentCredential;
        private boolean postQuantum = true;

        /** The most one action under the grant may spend. */
        public DelegateOptions maxSpend(Number value) {
            maxSpend = value;
            return this;
        }

        public DelegateOptions validSeconds(int value) {
            validSeconds = value;
            return this;
        }

        public DelegateOptions reputationScore(int value) {
            reputationScore = value;
            return this;
        }

        /** The grant you hold, to pass on part of it. */
        public DelegateOptions parentCredential(String value) {
            parentCredential = value;
            return this;
        }

        /**
         * Sign the grant with the post-quantum keys too. Default: true. False signs with the Ed25519 key
         * alone.
         */
        public DelegateOptions postQuantum(boolean value) {
            postQuantum = value;
            return this;
        }
    }

    /** What {@link #signAgentCard(String, AgentCardOptions)} can also say. */
    public static final class AgentCardOptions {
        private String parentCredential;
        private Integer validSeconds;
        private boolean postQuantum = true;

        /**
         * The grant, or the grant chain, to sign under, as JSON. Left out, the
         * card is signed under none: the one VOUCH_GRANT names is for calls.
         */
        public AgentCardOptions parentCredential(String value) {
            parentCredential = value;
            return this;
        }

        /**
         * How long the credential lasts. Left out, 30 days for a card that lists
         * the extension (the most a guard takes by default), and the identity's own default
         * for any other card.
         */
        public AgentCardOptions validSeconds(int value) {
            validSeconds = value;
            return this;
        }

        /** Sign the card with the post-quantum keys too. Default: true. False signs with the Ed25519 key alone. */
        public AgentCardOptions postQuantum(boolean value) {
            postQuantum = value;
            return this;
        }
    }

    /** What {@link #helper(List, HelperOptions)} can also say. */
    public static final class HelperOptions {
        private String parentCredential;
        private boolean postQuantum = true;

        /**
         * The job card (or the chain down to this agent's grant) to make the
         * helper under, as JSON. Left out, it is the chain this identity was
         * made with, else the grant VOUCH_GRANT names.
         */
        public HelperOptions parentCredential(String value) {
            parentCredential = value;
            return this;
        }

        /**
         * Sign the helper's grant with both keys, Ed25519 and ML-DSA (the
         * default). The grant names the helper's own ML-DSA key, so no guard
         * has to be told of it. False signs the grant with Ed25519 alone and
         * names no key. Such a helper's calls need false too, and a guard
         * whose policy sets requirePostQuantum to false.
         */
        public HelperOptions postQuantum(boolean value) {
            postQuantum = value;
            return this;
        }
    }

    /** What {@link #signCall(String, String, SignCallOptions)} can also say. */
    public static final class SignCallOptions {
        private String target;
        private String parentCredential;
        private boolean postQuantum = true;

        /** The guard's target. Left out, it is the card's. */
        public SignCallOptions target(String value) {
            target = value;
            return this;
        }

        /** As for {@link HelperOptions#parentCredential(String)}. */
        public SignCallOptions parentCredential(String value) {
            parentCredential = value;
            return this;
        }

        /**
         * Sign the call with both keys, Ed25519 and ML-DSA (the default).
         * False signs with the Ed25519 key alone, for a guard whose policy
         * sets requirePostQuantum to false and a card or grant that names no
         * key.
         */
        public SignCallOptions postQuantum(boolean value) {
            postQuantum = value;
            return this;
        }
    }

    /**
     * What {@link #jobCard(String, JobCardOptions)} needs: who the card is for,
     * the agent's tools, the guard's target, and who says yes. The rest can be
     * left out.
     */
    public static final class JobCardOptions {
        private String to;
        private String tools;
        private String target;
        private JobStore store;
        private java.util.function.BiPredicate<String, String> approve;
        private Function<String, String> suggest;
        private String contacts;
        private Integer endsIn;
        private String workspace;
        private String policy;
        private boolean keyLocked;

        /**
         * The line of the agent the card is for ({@link #agentLine()}). The
         * card then names its ML-DSA key, so no guard has to pin it. A DID
         * alone works too: a guard must then have that key.
         */
        public JobCardOptions to(String line) {
            to = line;
            return this;
        }

        /**
         * The agent's tools, as a JSON list such as
         * {@code [{"name": "crm_lookup", "label": "Look up a customer", "arguments": ["customer_id"]}]}.
         */
        public JobCardOptions tools(String toolsJson) {
            tools = toolsJson;
            return this;
        }

        /** The name the guard's policy checks calls against. */
        public JobCardOptions target(String value) {
            target = value;
            return this;
        }

        /**
         * Where the calls are counted. Give the guard the same store. Left out,
         * the counts go in a new {@link FileJobStore} under
         * {@code $VOUCH_DIR/jobs} ({@code ~/.vouch/jobs}), with the signed card
         * kept beside them.
         */
        public JobCardOptions store(JobStore value) {
            store = value;
            return this;
        }

        /**
         * Who says yes: it gets the card's screen (plain text) and its body (JSON
         * text), shows them, and returns true on yes. Without it nothing is signed.
         */
        public JobCardOptions approve(java.util.function.BiPredicate<String, String> value) {
            approve = value;
            return this;
        }

        /**
         * Your own model, to propose the card's body: it gets the request (JSON
         * text: prompt, tools, contacts) and returns a body
         * {@code {"title", "endsIn", "lines"}} as JSON text. The core then puts
         * back anything it loosens.
         */
        public JobCardOptions suggest(Function<String, String> value) {
            suggest = value;
            return this;
        }

        /** Your contacts, as a JSON list of {@code {"name", "values"}}, whose values a card may pin. */
        public JobCardOptions contacts(String contactsJson) {
            contacts = contactsJson;
            return this;
        }

        /** Seconds the card lasts (60 to 86400), in place of what the prompt says. */
        public JobCardOptions endsIn(int seconds) {
            endsIn = seconds;
            return this;
        }

        /** The folder file tools stay inside. */
        public JobCardOptions workspace(String folder) {
            workspace = folder;
            return this;
        }

        /**
         * Your guard's policy, as JSON text. A draft never goes past it: a tool
         * it does not allow is left off, a critical tier asks first, and a
         * sensitive tier is at most limited.
         */
        public JobCardOptions policy(String policyJson) {
            policy = policyJson;
            return this;
        }

        /** True only when the owner's key is locked with a passphrase. Otherwise the screen says it is not. */
        public JobCardOptions keyLocked(boolean value) {
            keyLocked = value;
            return this;
        }
    }

    /** How {@link #verifyWithOptions} judges a credential. */
    public static final class AgentVerifyOptions {
        private List<String> trustedRoot = new ArrayList<>();
        private boolean requirePostQuantum = true;
        private List<String> requireSuites = new ArrayList<>();
        private String expectedResource;
        private final Map<String, String> documents = new HashMap<>();
        private final Map<String, String> statusLists = new HashMap<>();

        /** The DIDs that may start a chain of grants. Left out: this identity and the issuers it trusts. */
        public AgentVerifyOptions trustedRoot(String... dids) {
            trustedRoot = new ArrayList<>(java.util.Arrays.asList(dids));
            return this;
        }

        /**
         * Refuse a credential with no post-quantum proof. Default: true. False
         * accepts the Ed25519 proof alone while no ML-DSA key is known for the
         * issuer; a known key always needs its proof.
         */
        public AgentVerifyOptions requirePostQuantum(boolean value) {
            requirePostQuantum = value;
            return this;
        }

        public AgentVerifyOptions requireSuites(String... names) {
            requireSuites = new ArrayList<>(java.util.Arrays.asList(names));
            return this;
        }

        public AgentVerifyOptions expectedResource(String value) {
            expectedResource = value;
            return this;
        }

        /** A DID document you fetched, as JSON text. Nothing is fetched for you. */
        public AgentVerifyOptions document(String did, String json) {
            documents.put(did, json);
            return this;
        }

        /** A status list you fetched, as JSON text. A list not given counts as a failed fetch. */
        public AgentVerifyOptions statusList(String url, String json) {
            statusLists.put(url, json);
            return this;
        }
    }

    // The calls of the core this class makes for itself.
    private interface Core extends Library {
        void vouch_string_free(Pointer s);
        Pointer vouch_identity_rules(String requestJson, PointerByReference err);
        Pointer vouch_identity_store(String requestJson, PointerByReference err);
        Pointer vouch_grant_chain_rules(String requestJson, PointerByReference err);
        Pointer vouch_check_structure_only(String requestJson, PointerByReference err);
        Pointer vouch_issue_credential(String requestJson, PointerByReference err);
    }

    private static final class Holder {
        static final Core CORE = NativeText.load(Core.class);
    }

    // The environment the keystore, VOUCH_KEY and VOUCH_GRANT are read from.
    // Tests set another one.
    static Function<Void, Map<String, String>> environmentSource = none -> System.getenv();

    private static Map<String, String> environment() {
        return environmentSource.apply(null);
    }

    // The post-quantum keys of a saved identity, and the function that signs for
    // a key held elsewhere.
    private Map<String, Object> extra = new LinkedHashMap<>();
    private Function<byte[], byte[]> backend;
    // The grant chain this identity works under (root first), when it was
    // made by helper or as a replica, or was given its job card once; null
    // otherwise.
    private volatile List<Object> held;

    // One call of the core; a refusal is thrown.
    private static Map<String, Object> call(java.util.function.BiFunction<String, PointerByReference, Pointer> run,
            Map<String, Object> request) {
        return call(run, GuardNative.write(request));
    }

    private static Map<String, Object> call(java.util.function.BiFunction<String, PointerByReference, Pointer> run,
            String request) {
        String text = NativeText.check(request);
        PointerByReference err = new PointerByReference();
        Pointer result = run.apply(text, err);
        if (result == null) {
            Pointer said = err.getValue();
            String message = said == null ? "unknown error" : NativeText.read(said);
            if (said != null) Holder.CORE.vouch_string_free(said);
            throw new AgentIdentityException(message);
        }
        String answer = NativeText.read(result);
        Holder.CORE.vouch_string_free(result);
        Map<String, Object> parsed = JsonReader.objectStrict(answer);
        if (parsed.get("refusal") instanceof String) {
            throw new AgentIdentityException((String) parsed.get("refusal"));
        }
        return parsed;
    }

    // An agent's line as {"did", "delegateeKeys"}, read by the core.
    static Map<String, Object> readAgentLine(String line) {
        return object(call(Holder.CORE::vouch_grant_chain_rules, request("fn", "readAgentLine", "text", line))
                .get("ok"));
    }

    // One rule of the core, its refusal given back rather than thrown.
    static Map<String, Object> coreRule(String request) {
        String text = NativeText.check(request);
        PointerByReference err = new PointerByReference();
        Pointer result = Holder.CORE.vouch_identity_rules(text, err);
        if (result == null) {
            Pointer said = err.getValue();
            String message = said == null ? "unknown error" : NativeText.read(said);
            if (said != null) Holder.CORE.vouch_string_free(said);
            throw new AgentIdentityException(message);
        }
        String answer = NativeText.read(result);
        Holder.CORE.vouch_string_free(result);
        return JsonReader.objectStrict(answer);
    }

    static Map<String, Object> coreStore(Map<String, Object> request) {
        return store(request);
    }

    // A grant to sign under, or null, the words that say which it is, and
    // whether it is the one VOUCH_GRANT names.
    static final class GrantUnder {
        final Object parent;
        final boolean fromEnvironment;
        final String words;

        GrantUnder(Object parent, boolean fromEnvironment) {
            this.parent = parent;
            this.fromEnvironment = fromEnvironment;
            words = parent == null ? ""
                    : fromEnvironment ? " under the grant VOUCH_GRANT names" : " under the grant";
        }
    }

    // The grant to sign under: the one given, else the chain this identity
    // holds, else the one VOUCH_GRANT names.
    final GrantUnder grantUnder(String given) {
        if (given != null && !given.isEmpty()) return new GrantUnder(grantOf(given), false);
        if (held != null) return new GrantUnder(held, false);
        Object parent = store(request("fn", "grant", "did", did)).get("parentCredential");
        return new GrantUnder(parent, parent != null);
    }

    /**
     * Call {@code tool} on a guarded MCP server: sign exactly what the server
     * publishes for it, then send it. {@code arguments} is a JSON object. What
     * comes back is the result of tools/call; a refusal by the server comes
     * back the same way. The call carries the Ed25519 proof and the
     * post-quantum proof, under a job card too, as {@code signCall} signs it.
     *
     * @throws CallNotSentException the call was not sent
     */
    public final String call(McpSession session, String tool, String arguments) {
        return VouchCalls.call(this, session, tool, arguments, null, null, null);
    }

    /**
     * {@link #call(McpSession, String, String)}, naming the target or the grant.
     *
     * @param target the name the server's policy checks calls against, or null
     *     for the one your grant is for
     * @param parentCredential the grant, or grant chain, to sign under, as
     *     JSON, or null for the one this identity holds (a helper's), else the
     *     one VOUCH_GRANT names
     */
    public final String call(McpSession session, String tool, String arguments, String target,
            String parentCredential) {
        return VouchCalls.call(this, session, tool, arguments, target, parentCredential, null);
    }

    /**
     * {@link #call(McpSession, String, String, String, String)}, with
     * {@code postQuantum} false to sign with the Ed25519 key alone, as an
     * identity with no ML-DSA key, or one whose key is held elsewhere, must.
     * True signs with both, under a job card too.
     */
    public final String call(McpSession session, String tool, String arguments, String target,
            String parentCredential, boolean postQuantum) {
        return VouchCalls.call(this, session, tool, arguments, target, parentCredential, postQuantum);
    }

    private static Map<String, Object> rules(Map<String, Object> request) {
        return call(Holder.CORE::vouch_identity_rules, request);
    }

    // PATH and the session bus let the core find the OS vault on Linux
    // (secret-tool, systemd-creds).
    private static final java.util.Set<String> PASSED = java.util.Set.of(
            "HOME", "USERPROFILE", "PATH", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS");

    private static Map<String, Object> store(Map<String, Object> request) {
        Map<String, Object> env = new LinkedHashMap<>();
        environment().forEach((name, value) -> {
            if (name.startsWith("VOUCH_") || PASSED.contains(name)) {
                env.put(name, value);
            }
        });
        request.put("env", env);
        return call(Holder.CORE::vouch_identity_store, request);
    }

    private static Map<String, Object> request(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.put((String) pairs[i], pairs[i + 1]);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> object(Object value) {
        return (Map<String, Object>) value;
    }

    // The keys of the saved identity, as the core gives them.
    static Map<String, Object> savedKeys(String did) {
        return object(store(request("fn", "load", "did", did)).get("keys"));
    }

    /**
     * The identity this computer saved, the one {@code vouch init} made: the key
     * VOUCH_KEY names, else the identity VOUCH_DID names in the keystore, else
     * the only one saved there. A locked identity opens with
     * VOUCH_KEY_PASSPHRASE. Several saved and none chosen throws.
     */
    public static AgentIdentity load() {
        return load((String) null);
    }

    /** {@link #load()} for the identity of {@code did}. */
    public static AgentIdentity load(String did) {
        Map<String, Object> keys = savedKeys(did);
        AgentIdentity agent = new AgentIdentity((String) keys.get("did"), (String) keys.get("ed25519Seed"),
                (String) keys.get("ed25519PublicKey"), DEFAULT_EXPIRY_SECONDS, true);
        agent.adopt(postQuantumKeys(keys), null);
        return agent;
    }

    static Map<String, Object> postQuantumKeys(Map<String, Object> keys) {
        Map<String, Object> found = new LinkedHashMap<>();
        for (String name : new String[] {"mldsaSecretKey", "mldsaPublicKey", "slhdsa128SecretKey",
                "slhdsa128PublicKey", "other"}) {
            if (keys.get(name) != null) found.put(name, keys.get(name));
        }
        return found;
    }

    final void adopt(Map<String, Object> postQuantum, Function<byte[], byte[]> signer) {
        this.extra = postQuantum;
        this.backend = signer;
    }

    // The public key of an identity whose key is held elsewhere, checked.
    static String publicKeyOfBackend(String publicKey, Function<byte[], byte[]> sign) {
        if (sign == null) throw new AgentIdentityException("fromBackend needs a function that signs");
        return (String) rules(request("fn", "publicKey", "text", publicKey)).get("publicKey");
    }

    // The core judges the DID and the key as it will when it signs.
    final void checkBackend() {
        prepare(intent("check", "self", "self"));
    }

    /**
     * An identity whose Ed25519 key is held elsewhere (a cloud key service, a
     * hardware key) and never comes here. {@code publicKey} is a Multikey, a JWK
     * or PEM text. {@code sign} gets the 64 bytes to sign and gives back the
     * 64-byte signature, which is checked before the credential is handed out.
     * It signs, delegates and verifies; it cannot sign post-quantum or be saved.
     */
    public static AgentIdentity fromBackend(String did, String publicKey, Function<byte[], byte[]> sign) {
        AgentIdentity agent = new AgentIdentity(did, "", publicKeyOfBackend(publicKey, sign), DEFAULT_EXPIRY_SECONDS, true);
        agent.adopt(new LinkedHashMap<>(), sign);
        agent.checkBackend();
        return agent;
    }

    /**
     * Save this identity in the keystore (~/.vouch/keys), locked with
     * {@code passphrase}. With null a random lock is made and kept in the OS
     * vault (macOS Keychain, Windows DPAPI, systemd-creds or the Secret Service
     * on Linux), else VOUCH_KEY_PASSPHRASE locks it; with neither, nothing is
     * saved and the error says what to do.
     *
     * @return where it was saved
     */
    public final String save(String passphrase) {
        return save(passphrase, null);
    }

    /** {@link #save(String)} into another folder. */
    public final String save(String passphrase, String keyDir) {
        if (backend != null) {
            throw new AgentIdentityException("the key of " + did + " is held elsewhere, so there is nothing here to save");
        }
        return (String) store(request("fn", "save", "keys", keys(), "passphrase", passphrase, "keyDir", keyDir))
                .get("location");
    }

    private Map<String, Object> keys() {
        Map<String, Object> keys = new LinkedHashMap<>(extra);
        keys.put("did", did);
        keys.put("ed25519Seed", seedB64);
        keys.put("ed25519PublicKey", standardPublicKeyB64());
        return keys;
    }

    // The core signs with this identity's keys. An identity with no ML-DSA key
    // is told how to sign with the Ed25519 key alone, or how to add one.
    private Object signedByCore(Map<String, Object> request) {
        try {
            return rules(request).get("credential");
        } catch (AgentIdentityException e) {
            if (!e.getMessage().contains("holds no post-quantum key")) throw e;
            throw new AgentIdentityException(e.getMessage() + ". To sign with the Ed25519 key alone, set "
                    + "postQuantum(false) in the options. To add an ML-DSA key to a saved identity, run "
                    + "`vouch init --did " + did + " --add-post-quantum-key`, then open it again with "
                    + "AgentIdentity.load. A new identity made with AgentIdentity.create holds one from the start.");
        }
    }

    private static Map<String, Object> intent(String action, String target, String resource) {
        return request("action", action, "target", target, "resource", resource);
    }

    /**
     * One signed heartbeat, as JSON, for the vitals service {@code to} (its
     * DID). It has both signatures, Ed25519 and ML-DSA (new in 5.1.0), and the
     * service checks the second one with this agent's ML-DSA key, which it was
     * given beforehand ({@link Vitals.Options#agentKeys}). Send it to the service:
     * {@code vitals.check(heartbeat)} gives the
     * live pass.
     *
     * @throws AgentIdentityException {@code to} names this agent, or another vitals
     *     service than the first call named (call {@link #stopHeartbeats} first
     *     to move)
     */
    public final String heartbeat(String to) {
        return Heartbeats.heartbeat(this, to, false, null);
    }

    /** With {@code retry}, the last heartbeat again with a fresh time (after a failed send or a lost answer). */
    public final String heartbeat(String to, boolean retry) {
        return Heartbeats.heartbeat(this, to, retry, null);
    }

    /**
     * {@link #heartbeat(String, boolean)}, saying how to sign (new in 5.1.0).
     * False for {@code postQuantum} signs with the Ed25519 key alone, for a
     * service on an older version. One session signs one way.
     */
    public final String heartbeat(String to, boolean retry, boolean postQuantum) {
        return Heartbeats.heartbeat(this, to, retry, postQuantum);
    }

    /** {@link #heartbeat(String, boolean, boolean)} for the DIDs of several vitals services (new in 5.1.0). */
    public final String heartbeat(List<String> to, boolean retry, boolean postQuantum) {
        return Heartbeats.heartbeat(this, to, retry, postQuantum);
    }

    /** {@link #heartbeat(String)} for the DIDs of several vitals services. */
    public final String heartbeat(List<String> to) {
        return Heartbeats.heartbeat(this, to, false, null);
    }

    /** {@link #heartbeat(String, boolean)} for the DIDs of several vitals services. */
    public final String heartbeat(List<String> to, boolean retry) {
        return Heartbeats.heartbeat(this, to, retry, null);
    }

    /** {@link #startHeartbeats(Vitals, double, java.util.function.Consumer)} every 60 seconds. */
    public final void startHeartbeats(Vitals vitals) {
        startHeartbeats(vitals, 60, null);
    }

    /**
     * Send a heartbeat to {@code vitals} now and then every {@code every}
     * seconds, until {@link #stopHeartbeats}. {@link #livePass} is the latest
     * live pass. {@code onProblem} (may be null) hears each refusal or failed
     * send in plain words.
     */
    public final void startHeartbeats(Vitals vitals, double every, java.util.function.Consumer<String> onProblem) {
        Heartbeats.start(this, vitals.did(), vitals::answer, every, onProblem, null);
    }

    /**
     * {@link #startHeartbeats(Vitals, double, java.util.function.Consumer)},
     * saying how to sign (new in 5.1.0). False for {@code postQuantum} signs
     * with the Ed25519 key alone, for a service on an older version.
     */
    public final void startHeartbeats(Vitals vitals, double every, java.util.function.Consumer<String> onProblem,
            boolean postQuantum) {
        Heartbeats.start(this, vitals.did(), vitals::answer, every, onProblem, postQuantum);
    }

    /** {@link #startHeartbeats(String, Function, double, java.util.function.Consumer)} every 60 seconds. */
    public final void startHeartbeats(String did, Function<String, String> send) {
        startHeartbeats(did, send, 60, null);
    }

    /**
     * The same for a vitals service somewhere else: its DID, and your own
     * {@code send}, which takes the heartbeat and gives back the service's
     * answer, both as JSON.
     */
    public final void startHeartbeats(String did, Function<String, String> send, double every,
            java.util.function.Consumer<String> onProblem) {
        Heartbeats.start(this, did, send, every, onProblem, null);
    }

    /**
     * {@link #startHeartbeats(String, Function, double, java.util.function.Consumer)},
     * saying how to sign (new in 5.1.0). False for {@code postQuantum} signs
     * with the Ed25519 key alone.
     */
    public final void startHeartbeats(String did, Function<String, String> send, double every,
            java.util.function.Consumer<String> onProblem, boolean postQuantum) {
        Heartbeats.start(this, did, send, every, onProblem, postQuantum);
    }

    /** {@link #startHeartbeatsAt(String, HeartbeatsAtOptions)} every 60 seconds, under the card this agent holds. */
    public final void startHeartbeatsAt(String url) {
        startHeartbeatsAt(url, null);
    }

    /**
     * Send heartbeats to the vitals service at {@code url} that counts the job
     * card this agent works under, until {@link #stopHeartbeats()}. Its calls
     * under the card then carry the job pass and session proof that service
     * gives: {@code call} and signed tools send them. The service is the one
     * the card names (countedAt.vitals). New in 5.1.0.
     *
     * <pre>{@code
     * AgentIdentity helper = lead.helper(List.of("look_up"));
     * helper.startHeartbeatsAt("http://127.0.0.1:8088");
     * }</pre>
     *
     * @throws AgentIdentityException when the agent holds no card, or no vitals service counts it
     */
    public final void startHeartbeatsAt(String url, HeartbeatsAtOptions options) {
        Heartbeats.startAt(this, url, options == null ? new HeartbeatsAtOptions() : options);
    }

    /** What {@link #startHeartbeatsAt(String, HeartbeatsAtOptions)} can also say. New in 5.1.0. */
    public static final class HeartbeatsAtOptions {
        String card;
        double every = 60;
        java.util.function.Consumer<String> onProblem;
        VouchFetch.VouchNetwork network;

        /** The job card, as JSON. Left out, it is the one the agent holds. */
        public HeartbeatsAtOptions card(String value) {
            card = value;
            return this;
        }

        /** How often to send, in seconds. 60 when left out. */
        public HeartbeatsAtOptions every(double value) {
            every = value;
            return this;
        }

        /** Hears each refusal or failed send in plain words. */
        public HeartbeatsAtOptions onProblem(java.util.function.Consumer<String> value) {
            onProblem = value;
            return this;
        }

        /** How to reach the vitals service, when the usual way does not do. */
        public HeartbeatsAtOptions network(VouchFetch.VouchNetwork value) {
            network = value;
            return this;
        }
    }

    /**
     * The job pass for the card of {@link #startHeartbeatsAt(String)}, as JSON,
     * or null. It is asked for when there is none or it has 10 seconds left or
     * less, so this may wait for the vitals service. Send it with each call
     * under the card, together with {@link #sessionProof(String)}. New in 5.1.0.
     */
    public final String jobPass() {
        return Heartbeats.jobPass(this);
    }

    /**
     * The session proof of the signed call {@code credential}, by this agent's
     * session key: what a call under a card counted at a vitals service needs
     * beside its job pass. Null before {@link #startHeartbeatsAt(String)}. New
     * in 5.1.0.
     */
    public final String sessionProof(String credential) {
        return Heartbeats.sessionProof(this, credential);
    }

    /** Stop the heartbeats. The next session follows the one that ended. */
    public final void stopHeartbeats() {
        Heartbeats.stop(this);
    }

    /** The latest live pass the heartbeat timer got, as JSON, while it is valid, or null. */
    public final String livePass() {
        return Heartbeats.livePass(this);
    }

    // The Ed25519 signature of loose bytes, by the seed or by whoever holds the key.
    final byte[] signBytes(byte[] input) {
        byte[] signature;
        try {
            signature = backend != null
                    ? backend.apply(input.clone())
                    : Base64.getDecoder().decode(Heartbeats.ed25519Sign(seedB64, Base64.getEncoder().encodeToString(input)));
        } catch (RuntimeException e) {
            throw new AgentIdentityException("the signing backend did not sign");
        }
        if (signature == null || signature.length != 64) {
            throw new AgentIdentityException("the signing backend did not sign");
        }
        return signature;
    }

    /** Sign with an amount, under a grant, or with post-quantum proofs. */
    public final String sign(String action, String target, String resource, SignOptions options) {
        Map<String, Object> what = intent(action, target, resource);
        if (options.amount != null) what.put("amount", number(options.amount));
        return made(what, options.validSeconds, options.reputationScore, options.parentCredential,
                options.postQuantum);
    }

    /**
     * Give another agent a permission: this action, at this service, on this and
     * what is under it. Returns the grant, or under VOUCH_GRANT or the chain this
     * identity holds ({@link #helper}) the whole chain, ready to hand on.
     *
     * {@code to} is the agent's line ({@link #agentLine()}). The grant then names
     * its post-quantum key, and a server that trusts you takes the agent's calls
     * with nothing more to set up. A DID alone works too: a server must then have
     * the agent's ML-DSA key in its policy.
     *
     * @param to the agent's line, or its DID
     * @param action what the agent may do
     * @param target at which service
     * @param resource on what, and what is under it
     * @return the grant, as JSON text
     */
    public final String delegate(String to, String action, String target, String resource) {
        return delegate(to, action, target, resource, new DelegateOptions());
    }

    /** {@link #delegate(String, String, String, String)}, and more about it. */
    public final String delegate(String to, String action, String target, String resource, DelegateOptions options) {
        Map<String, Object> what = intent(action, target, resource);
        what.put("delegatee", to);
        if (options.maxSpend != null) what.put("maxSpend", number(options.maxSpend));
        return made(what, options.validSeconds, options.reputationScore, options.parentCredential,
                options.postQuantum);
    }

    /**
     * Sign a job card for the agent {@code options.to}, with this identity as
     * the owner: one grant for a whole job, which the agent and every helper it
     * makes work under, with one set of limits counted at the store. For
     * owners who run a service; from a terminal, {@code vouch job} does this.
     *
     * <p>The prompt and the tools become the card with no model (the core's
     * suggester). With {@code suggest}, your own model proposes the body
     * instead, and the core puts it through the same floor. The card's screen
     * goes to {@code approve}, and only true signs. Without {@code approve}
     * nothing is signed: a library never waits for someone to type. The card is
     * a root grant, never signed under a grant this identity holds. An identity
     * that keeps an ML-DSA key names it in the card and signs with both proofs.
     *
     * <pre>
     *   MemoryJobStore store = new MemoryJobStore();
     *   String card = owner.jobCard("Look up 20 customers", new AgentIdentity.JobCardOptions()
     *       .to(agent.agentLine()).tools("[{\"name\":\"crm_lookup\",\"arguments\":[\"customer_id\"]}]")
     *       .target("acme-dev").store(store)
     *       .approve((screen, body) -&gt; { System.out.println(screen); return true; }));
     * </pre>
     *
     * @param prompt the job, in the owner's words
     * @param options who the card is for, the tools, the target and who says yes
     * @return the signed card, as JSON text
     * @throws AgentIdentityException when there is no {@code approve}, the owner
     *     said no, or the card is not one the core takes
     */
    public final String jobCard(String prompt, JobCardOptions options) {
        if (options == null || options.approve == null) {
            throw new AgentIdentityException("nobody can say yes to this job card here. Pass approve (a function that "
                    + "shows the card and returns true on yes), or run: vouch job");
        }
        if (options.to == null || options.target == null) {
            throw new AgentIdentityException("a job card needs to (the agent's DID) and target (the guard's target)");
        }
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("prompt", prompt);
        request.put("tools", jsonList(options.tools == null ? "[]" : options.tools, "tools"));
        if (options.contacts != null) request.put("contacts", jsonList(options.contacts, "contacts"));
        if (options.workspace != null) request.put("workspace", options.workspace);
        if (options.policy != null) {
            request.put("policy", options.policy);
            request.put("agentDid", options.to);
            request.put("target", options.target);
        }
        Map<String, Object> body;
        try {
            if (options.suggest == null) {
                body = new LinkedHashMap<>(object(Job.ask("job.suggest", request).get("body")));
            } else {
                Map<String, Object> review = new LinkedHashMap<>();
                review.put("proposal", JsonReader.objectStrict(options.suggest.apply(GuardNative.write(request))));
                review.putAll(request);
                body = new LinkedHashMap<>(object(Job.ask("job.review", review).get("body")));
            }
            if (options.endsIn != null) body.put("endsIn", (long) options.endsIn);
            Map<String, Object> labels = new LinkedHashMap<>();
            for (Object tool : (List<?>) request.get("tools")) {
                if (tool instanceof Map && ((Map<?, ?>) tool).get("label") instanceof String
                        && !((String) ((Map<?, ?>) tool).get("label")).isEmpty()) {
                    labels.put(String.valueOf(((Map<?, ?>) tool).get("name")), ((Map<?, ?>) tool).get("label"));
                }
            }
            String screen = (String) Job.ask("job.show", "body", body, "agentDid", options.to, "labels", labels,
                    "fence", "off", "keyLocked", options.keyLocked).get("text");
            if (!options.approve.test(screen, GuardNative.write(body))) {
                throw new AgentIdentityException("the owner said no, so no job card was signed");
            }
            JobStore counter = options.store != null ? options.store
                    : new FileJobStore((String) Job.newIds().get("storeId"), null, true);
            String now = iso(Instant.now());
            Map<String, Object> issue = new LinkedHashMap<>();
            issue.put("body", body);
            issue.put("cardId", Job.newIds().get("cardId"));
            issue.put("storeId", counter.storeId());
            issue.put("nowIso", now);
            issue.put("ownerDid", did);
            issue.put("agentDid", options.to);
            issue.put("target", options.target);
            // The card names the owner's ML-DSA key, so its yeses and stops need both proofs.
            if (holdsMldsa()) {
                issue.put("mldsaPublicKey", Multikey.encodeMldsaPublic(
                        Base64.getDecoder().decode((String) extra.get("mldsaPublicKey"))));
            }
            Map<String, Object> issued = Job.ask("job.issue", issue);
            String card = signCard(issued, now);
            // A folder store keeps its card beside its counts, for vouch job.
            if (counter instanceof FileJobStore) ((FileJobStore) counter).keepCard(card);
            return card;
        } catch (Vouch.VouchException e) {
            throw new AgentIdentityException(e.getMessage());
        }
    }

    /**
     * The owner's yes to one request a job counter filed (one of {@code read()}'s
     * "requests", as JSON), signed by this identity, the card's owner: a
     * VouchApproval for that one call, for the agent that asked. Hand it to the
     * counter's {@code approve}. A yes to a request a device filed on its own lasts
     * until the card ends; any other lasts {@code seconds} (0: 300, at most 900).
     *
     * @param cardJson the job card
     * @param requestJson the request, as {@code read()} gives it
     * @param seconds how long the yes lasts, or 0 for the default
     * @return the signed approval, as JSON text
     * @throws AgentIdentityException this identity is not the card's owner, or its key is held elsewhere
     */
    public final String signJobApproval(String cardJson, String requestJson, int seconds) {
        try {
            Map<String, Object> ask = new LinkedHashMap<>();
            ask.put("card", JsonReader.objectStrict(cardJson));
            ask.put("request", JsonReader.objectStrict(requestJson));
            ask.put("now", iso(Instant.now()));
            ask.put("seed", ownerSeedHex());
            if (holdsMldsa()) ask.put("mldsaSecretKey", extra.get("mldsaSecretKey"));
            if (seconds != 0) ask.put("seconds", (long) seconds);
            return GuardNative.write(Job.ask("approval.build", ask).get("approval"));
        } catch (Vouch.VouchException e) {
            throw new AgentIdentityException(e.getMessage());
        }
    }

    /** The owner's yes to one request, lasting the default time. See {@link #signJobApproval(String, String, int)}. */
    public final String signJobApproval(String cardJson, String requestJson) {
        return signJobApproval(cardJson, requestJson, 0);
    }

    /**
     * The owner's signed stop of a card, as this identity: a file every device that
     * counts the card on its own honours (a counter's {@code stop} with it and the
     * card), for the card's whole window. It stops that one card.
     *
     * @param cardJson the job card
     * @return the signed stop, as JSON text
     * @throws AgentIdentityException this identity is not the card's owner, or its key is held elsewhere
     */
    public final String signJobStop(String cardJson) {
        try {
            Map<String, Object> ask = new LinkedHashMap<>();
            ask.put("card", JsonReader.objectStrict(cardJson));
            ask.put("seed", ownerSeedHex());
            if (holdsMldsa()) ask.put("mldsaSecretKey", extra.get("mldsaSecretKey"));
            return GuardNative.write(Job.ask("job.stopBuild", ask).get("stop"));
        } catch (Vouch.VouchException e) {
            throw new AgentIdentityException(e.getMessage());
        }
    }

    // This identity's Ed25519 seed as hex, for the core to sign the owner's yes or stop.
    private String ownerSeedHex() {
        if (backend != null) {
            throw new AgentIdentityException("the key of " + did + " is held elsewhere, so this identity cannot sign the "
                    + "owner's yes or stop here");
        }
        StringBuilder hex = new StringBuilder(64);
        for (byte b : Base64.getDecoder().decode(seedB64)) hex.append(String.format("%02x", b & 0xff));
        return hex.toString();
    }

    // The seed a guard signs its reports of tries with (Guard.Options#identity).
    final String reportSeedHex() {
        return ownerSeedHex();
    }

    // True when this identity holds its Ed25519 key itself.
    final boolean holdsOwnKey() {
        return backend == null && seedB64 != null;
    }

    // True when this identity keeps an ML-DSA key pair of its own. The card, the
    // yes and the stop then carry two proofs; the core decides by the card.
    final boolean holdsMldsa() {
        return backend == null && extra.get("mldsaSecretKey") != null && extra.get("mldsaPublicKey") != null;
    }

    // This identity's ML-DSA public key as a "u" Multikey, for the second
    // signature of a live message. Refused when it holds none, saying how to
    // add one or how to sign with one signature (optOut). Never signs with one
    // on its own.
    final String liveMldsaKey(String what, String optOut) {
        if (holdsMldsa()) return mldsaMultikey((String) extra.get("mldsaPublicKey"));
        if (backend != null) {
            throw new AgentIdentityException(what + " has two signatures, and the key of " + did
                    + " is held elsewhere, so this identity signs with the Ed25519 key alone: " + optOut);
        }
        throw new AgentIdentityException(what + " has two signatures, and " + did + " holds no ML-DSA key. Add one "
                + "with `vouch init --did " + did + " --add-post-quantum-key`, then open it again with "
                + "AgentIdentity.load, or " + optOut + " to sign with the Ed25519 key alone");
    }

    // This identity's ML-DSA key pair in standard base64: {secret, public}.
    final String[] mldsaPair() {
        return new String[] {(String) extra.get("mldsaSecretKey"), (String) extra.get("mldsaPublicKey")};
    }

    // The card, signed as a root grant with this identity's key or the function that holds it.
    private String signCard(Map<String, Object> issued, String now) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("issuer", did);
        request.put("intent", issued.get("intent"));
        request.put("now", now);
        request.put("validFrom", issued.get("validFrom"));
        request.put("validSeconds", issued.get("validSeconds"));
        if (backend == null) {
            request.put("ed25519Seed", seedB64);
            // Only the ML-DSA key is given, so the proofs are Ed25519 then ML-DSA-44.
            if (holdsMldsa()) {
                request.put("postQuantum", true);
                request.put("mldsaSecretKey", extra.get("mldsaSecretKey"));
                request.put("mldsaPublicKey", extra.get("mldsaPublicKey"));
            }
            return GuardNative.write(call(Holder.CORE::vouch_issue_credential, request));
        }
        request.put("prepare", true);
        Map<String, Object> prepared = call(Holder.CORE::vouch_issue_credential, request);
        byte[] signature;
        try {
            signature = backend.apply(Base64.getDecoder().decode((String) prepared.get("signingInput")));
        } catch (RuntimeException e) {
            throw new AgentIdentityException("the signing backend did not sign");
        }
        Map<String, Object> state = new LinkedHashMap<>();
        state.put("credential", prepared.get("credential"));
        state.put("proof", prepared.get("proof"));
        return GuardNative.write(rules(request("fn", "attach", "prepared", state, "publicKey", publicB64,
                "signature", signature == null ? "" : Base64.getEncoder().encodeToString(signature)))
                .get("credential"));
    }

    private static List<?> jsonList(String text, String name) {
        Object read;
        try {
            read = JsonReader.parseStrict(text);
        } catch (RuntimeException e) {
            throw new AgentIdentityException(name + " is not valid JSON");
        }
        if (!(read instanceof List)) throw new AgentIdentityException(name + " must be a JSON list");
        return (List<?>) read;
    }

    // A whole number as a whole number, so the credential reads the same in every language.
    private static Object number(Number value) {
        double d = value.doubleValue();
        if (!Double.isFinite(d)) throw new AgentIdentityException("an amount must be a finite number");
        return d == Math.rint(d) && Math.abs(d) <= 9007199254740991.0 ? (Object) (long) d : (Object) d;
    }

    private Map<String, Object> prepare(Map<String, Object> sign) {
        Map<String, Object> what = new LinkedHashMap<>(sign);
        what.putIfAbsent("defaultValidSeconds", (long) defaultExpirySeconds);
        return rules(request("fn", "prepare", "did", did, "publicKey", publicB64, "now", iso(Instant.now()),
                "sign", what));
    }

    /**
     * Sign an A2A Agent Card. {@code card} is the card as JSON text, as it will
     * be served. What comes back is the card with this identity's credential on
     * it: in the extension {@link Guard#A2A_EXTENSION_URI} when the card
     * declares it, else as its {@code vouchCredential}. Whoever receives it
     * checks it with {@code Guard.checkAgentCard}.
     *
     * @throws AgentIdentityException an address in the card is not a plain https
     *     address, or does not belong to this identity. The message says which
     *     one, and what to do.
     */
    public final String signAgentCard(String card, AgentCardOptions options) {
        AgentCardOptions o = options == null ? new AgentCardOptions() : options;
        boolean given = o.parentCredential != null && !o.parentCredential.isEmpty();
        Map<String, Object> request = request("fn", "signCard", "card", card, "issuer", did);
        if (given) request.put("parentCredential", grantOf(o.parentCredential));
        Map<String, Object> asked;
        try {
            asked = GuardNative.ask(GuardNative.CORE::guardRules, request);
        } catch (Vouch.VouchException e) {
            throw new AgentIdentityException(coreWords(e));
        }
        Number lasts = o.validSeconds != null ? o.validSeconds : (Number) asked.get("validSeconds");
        String credential = made(new LinkedHashMap<>(object(asked.get("intent"))), lasts == null ? null : lasts.intValue(),
                null, o.parentCredential, o.postQuantum, false);
        return GuardNative.write(GuardNative.ask(GuardNative.CORE::guardRules, request("fn", "signedCard", "card", card,
                "credential", JsonReader.parseStrict(credential))).get("card"));
    }

    /** {@link #signAgentCard(String, AgentCardOptions)} with nothing more to say. */
    public final String signAgentCard(String card) {
        return signAgentCard(card, null);
    }

    private static Object grantOf(String text) {
        try {
            return JsonReader.parseStrict(text);
        } catch (IllegalArgumentException e) {
            throw new AgentIdentityException("parent_credential is not valid JSON");
        }
    }

    // Sign what (the core's S): under the grant given, else the chain this
    // identity holds, else the one VOUCH_GRANT names, with this identity's key
    // or with the function that holds it.
    final String made(Map<String, Object> what, Integer validSeconds, Integer reputationScore,
            String parentCredential, boolean postQuantum) {
        return made(what, validSeconds, reputationScore, parentCredential, postQuantum, true);
    }

    // The same. useHeld false: under the grant given or none, never one it
    // holds or the one VOUCH_GRANT names.
    private String made(Map<String, Object> what, Integer validSeconds, Integer reputationScore,
            String parentCredential, boolean postQuantum, boolean useHeld) {
        String signed = null;
        try {
            signed = signing(what, validSeconds, reputationScore, parentCredential, postQuantum, useHeld);
            return signed;
        } finally {
            Telemetry.signed(did, what, signed);
        }
    }

    private String signing(Map<String, Object> what, Integer validSeconds, Integer reputationScore,
            String parentCredential, boolean postQuantum, boolean useHeld) {
        what.put("defaultValidSeconds", (long) defaultExpirySeconds);
        if (validSeconds != null) what.put("validSeconds", (long) validSeconds);
        if (reputationScore != null) what.put("reputationScore", (long) reputationScore);
        boolean grant = what.containsKey("delegatee");
        boolean given = parentCredential != null && !parentCredential.isEmpty();
        Object parent = given ? grantOf(parentCredential) : useHeld ? held : null;
        if (parent == null && useHeld) parent = store(request("fn", "grant", "did", did)).get("parentCredential");
        if (parent != null) what.put("parentCredential", parent);
        Object credential;
        if (backend != null) {
            if (postQuantum) {
                throw new AgentIdentityException("the key of " + did + " is held elsewhere, so this identity signs "
                        + "with the Ed25519 key alone: a post-quantum proof set needs every key in this process. "
                        + "Set postQuantum(false) in the options");
            }
            Map<String, Object> prepared = prepare(what);
            byte[] signature;
            try {
                signature = backend.apply(Base64.getDecoder().decode((String) prepared.get("signingInput")));
            } catch (RuntimeException e) {
                throw new AgentIdentityException("the signing backend did not sign");
            }
            credential = rules(request("fn", "attach", "prepared", prepared.get("prepared"), "publicKey", publicB64,
                    "signature", signature == null ? "" : Base64.getEncoder().encodeToString(signature)))
                    .get("credential");
            // prepare gives the grant alone; a grant under VOUCH_GRANT goes on as the chain.
            if (grant && parent != null && !given) {
                Map<String, Object> chain = call(Holder.CORE::vouch_grant_chain_rules,
                        request("fn", "grantChain", "parent", parent, "grant", credential));
                if (chain.get("error") != null) throw new AgentIdentityException(String.valueOf(chain.get("error")));
                return GuardNative.write(chain.get("ok"));
            }
        } else {
            credential = signedByCore(request("fn", "sign", "keys", keys(), "now", iso(Instant.now()), "sign", what,
                    "postQuantum", postQuantum));
            // With the grant you named, the grant itself comes back, not the chain.
            if (grant && given && credential instanceof List && !((List<?>) credential).isEmpty()) {
                List<?> links = (List<?>) credential;
                return GuardNative.write(links.get(links.size() - 1));
            }
        }
        return GuardNative.write(credential);
    }

    /** How long a replica grant lasts when nothing is said: one day. */
    public static final int DEFAULT_REPLICA_SECONDS = 86400;

    // A replica grant, signed by this identity alone, or under the chain this
    // identity holds when it was made by helper (then the replica works under
    // the same job card). It is never signed under the grant VOUCH_GRANT names:
    // the replica copies this identity, it is not a step further down a chain.
    private String replicaGrant(AgentIdentity replica, String action, String target, String resource, int validSeconds,
            String credentialStatus, boolean postQuantum, List<Object> chain) {
        if (did.equals(replica.did())) throw new AgentIdentityException("a replica needs a DID of its own");
        // The grant names the copy's post-quantum key, so no server has to be told of a copy made
        // a moment ago.
        Map<String, Object> what = request("action", action, "target", target, "resource", resource,
                "delegatee", postQuantum ? replica.agentLine() : replica.did(), "replicaOf", did, "validSeconds", (long) validSeconds);
        if (credentialStatus != null) {
            Object status;
            try {
                status = JsonReader.parseStrict(credentialStatus);
            } catch (IllegalArgumentException e) {
                status = null;
            }
            if (!(status instanceof Map) && !(status instanceof List)) {
                throw new AgentIdentityException("credentialStatus must be an object, or a list of them");
            }
            what.put("credentialStatus", status);
        }
        if (chain != null) what.put("parentCredential", chain);
        Object credential;
        if (backend == null) {
            credential = signedByCore(request("fn", "sign", "keys", keys(), "now", iso(Instant.now()), "sign", what,
                    "postQuantum", postQuantum));
        } else {
            if (postQuantum) {
                throw new AgentIdentityException("the key of " + did + " is held elsewhere, so this identity signs "
                        + "with the Ed25519 key alone: a post-quantum proof set needs every key in this process. "
                        + "Set postQuantum(false) in the options");
            }
            Map<String, Object> prepared = prepare(what);
            byte[] signature;
            try {
                signature = backend.apply(Base64.getDecoder().decode((String) prepared.get("signingInput")));
            } catch (RuntimeException e) {
                throw new AgentIdentityException("the signing backend did not sign");
            }
            credential = rules(request("fn", "attach", "prepared", prepared.get("prepared"), "publicKey", publicB64,
                    "signature", signature == null ? "" : Base64.getEncoder().encodeToString(signature)))
                    .get("credential");
        }
        // Under a chain the core gives the chain back: the grant is its last.
        if (credential instanceof List && !((List<?>) credential).isEmpty()) {
            List<?> links = (List<?>) credential;
            credential = links.get(links.size() - 1);
        }
        return GuardNative.write(credential);
    }

    /**
     * Make a replica identity of this agent: a running copy with a DID of its
     * own, and the grant it acts under. The replica may do this action, at this
     * service, on this resource and what is under it, and no more. The replica
     * works under its grant from then on: its own {@code sign}, {@code signCall}
     * and, under a job card, {@code helper} need no parent credential. Without
     * a job card it cannot hand the grant on: every verifier refuses a chain
     * that goes on past a replica grant ({@code replica_chain_too_long}).
     *
     * <p>An identity made by {@link #helper} signs the replica grant under the
     * chain it holds, so the replica works under the same job card.
     *
     * <pre>
     *   Map.Entry&lt;AgentIdentity, String&gt; made = parent.issueReplica("read", "crm", "customers");
     *   AgentIdentity copy = made.getKey();
     *   String grant = made.getValue();
     * </pre>
     *
     * @return the replica (key) and its replica grant as JSON (value)
     * @throws AgentIdentityException the replica has this identity's own DID, the
     *     status entry is not a JSON object or list, or the core refuses to sign
     */
    public final Map.Entry<AgentIdentity, String> issueReplica(String action, String target, String resource,
            ReplicaOptions options) {
        ReplicaOptions o = options == null ? new ReplicaOptions() : options;
        AgentIdentity replica = o.replica() != null ? o.replica() : AgentIdentity.create((String) null);
        List<Object> chain = held;
        String grant = replicaGrant(replica, action, target, resource,
                o.validSeconds() != null ? o.validSeconds() : DEFAULT_REPLICA_SECONDS, o.credentialStatus(),
                o.postQuantum(), chain);
        Object signed = JsonReader.parseStrict(grant);
        if (chain == null) {
            List<Object> one = new ArrayList<>();
            one.add(signed);
            replica.held = one;
        } else {
            replica.held = chainWith(chain, signed);
        }
        return new java.util.AbstractMap.SimpleImmutableEntry<>(replica, grant);
    }

    /** {@link #issueReplica(String, String, String, ReplicaOptions)} with a fresh did:key replica, for one day. */
    public final Map.Entry<AgentIdentity, String> issueReplica(String action, String target, String resource) {
        return issueReplica(action, target, resource, null);
    }

    // -- job cards in one line each -------------------------------------------

    // The whole chain (root first) that grant joins, by the core's grantChain rule.
    @SuppressWarnings("unchecked")
    private static List<Object> chainWith(List<Object> chain, Object grant) {
        Map<String, Object> answer = call(Holder.CORE::vouch_grant_chain_rules,
                request("fn", "grantChain", "parent", chain, "grant", grant));
        if (answer.get("error") != null) throw new AgentIdentityException(String.valueOf(answer.get("error")));
        return new ArrayList<>((List<Object>) answer.get("ok"));
    }

    // The whole chain this identity works under, root first: the one given,
    // the one it was made with, or the one VOUCH_GRANT names.
    @SuppressWarnings("unchecked")
    List<Object> heldChain(String given) {
        Object found;
        if (given != null && !given.isEmpty()) {
            found = grantOf(given);
        } else if (held != null) {
            found = held;
        } else {
            found = store(request("fn", "grant", "did", did)).get("parentCredential");
        }
        if (found instanceof List && !((List<?>) found).isEmpty()) {
            return new ArrayList<>((List<Object>) found);
        }
        if (found instanceof Map) {
            List<Object> one = new ArrayList<>();
            one.add(found);
            return one;
        }
        throw new AgentIdentityException("this agent holds no job card. Give the card the owner signed for it once, "
                + "as parent_credential, or run it under: vouch job");
    }

    // The core's words for a refusal, without the error kind in front.
    private static String coreWords(RuntimeException e) {
        String text = String.valueOf(e.getMessage());
        return text.startsWith("json error: ") ? text.substring("json error: ".length()) : text;
    }

    /** {@link #helper(List, HelperOptions)} under the chain this agent holds. */
    public final AgentIdentity helper(List<String> actions) {
        return helper(actions, null);
    }

    /**
     * Make a helper: a new identity, kept in memory, with a grant from this
     * agent for {@code actions} under the job card this agent holds. Its calls
     * count against the card's limits with the whole family's. It may do only
     * what this agent may, and only the actions named; a helper may make
     * helpers of its own the same way.
     *
     * <pre>
     *   AgentIdentity helper = lead.helper(List.of("crm_lookup"),
     *       new AgentIdentity.HelperOptions().parentCredential(card));
     *   String request = helper.signCall("crm_lookup", "{\"customer_id\":\"C1\"}");
     * </pre>
     *
     * @param actions the tool names the helper may call
     * @param options the card to make it under, when this agent was not made with one. This agent
     *     keeps the card given, so later calls need no parent credential
     * @return the helper, which remembers its whole chain
     * @throws AgentIdentityException this agent holds no grant, or the actions are
     *     not ones it may hand on
     */
    public final AgentIdentity helper(List<String> actions, HelperOptions options) {
        if (actions == null || actions.isEmpty() || actions.stream().anyMatch(a -> a == null || a.isEmpty())) {
            throw new AgentIdentityException("actions must be a list of tool names");
        }
        String given = options == null ? null : options.parentCredential;
        List<Object> chain = heldChain(given);
        Object policy = intentOf(chain.get(0)).get("policy");
        if (!(policy instanceof Map) || !((Map<?, ?>) policy).containsKey("job")) {
            throw new AgentIdentityException("this agent holds no job card: the first grant of its chain is not one. "
                    + "A helper is made under a job card (vouch job, or owner.job_card(...))");
        }
        Map<String, Object> own = intentOf(chain.get(chain.size() - 1));
        List<Object> names = new ArrayList<>(new java.util.TreeSet<>(actions));
        AgentIdentity made = AgentIdentity.create((String) null);
        boolean both = options == null || options.postQuantum;
        Map<String, Object> what = request("action", names, "target", own.get("target"), "resource",
                own.get("resource"), "delegatee", both ? made.agentLine() : made.did());
        String grant = made(what, null, null, GuardNative.write(chain), both);
        made.held = chainWith(chain, JsonReader.parseStrict(grant));
        keep(chain, given);
        return made;
    }

    // Remember the card given once, so later calls need no parent credential.
    // A chain this identity already holds is kept.
    private synchronized void keep(List<Object> chain, String given) {
        if (given != null && !given.isEmpty() && held == null) held = chain;
    }

    private static Map<String, Object> intentOf(Object grant) {
        Object subject = grant instanceof Map ? ((Map<?, ?>) grant).get("credentialSubject") : null;
        Object intent = subject instanceof Map ? ((Map<?, ?>) subject).get("intent") : null;
        return intent instanceof Map ? object(intent) : new LinkedHashMap<>();
    }

    /** {@link #signCall(String, String, SignCallOptions)} with the card's target. */
    public final String signCall(String action, String argumentsJson) {
        return signCall(action, argumentsJson, null);
    }

    /**
     * Sign one tool call under the job card this agent holds. What comes back
     * is the signed call, {@code {"action", "arguments", "credential"}} as JSON
     * text: send it to the tool's server, which checks it with
     * {@link Guard#checkCall(String)} and runs the tool with exactly these
     * arguments.
     *
     * @param action the tool's name
     * @param argumentsJson the tool's arguments, as the text of a JSON object
     * @param options the guard's target, or the card to sign under
     * @return the signed call, as JSON text
     * @throws AgentIdentityException this agent holds no job card, the action is
     *     not on the card or not in this agent's grant, or the arguments are not
     *     an object a card can take
     */
    public final String signCall(String action, String argumentsJson, SignCallOptions options) {
        SignCallOptions o = options == null ? new SignCallOptions() : options;
        List<Object> chain = heldChain(o.parentCredential);
        String cannot = "cannot sign '" + action + "': ";
        Object arguments;
        try {
            arguments = JsonReader.parseStrict(argumentsJson == null ? "{}" : argumentsJson);
        } catch (RuntimeException e) {
            throw new AgentIdentityException(cannot + "the arguments are not valid JSON");
        }
        Map<String, Object> asked;
        try {
            asked = Job.ask("job.callIntent", "chain", chain, "action", action, "arguments", arguments, "target",
                    o.target);
        } catch (RuntimeException e) {
            throw new AgentIdentityException(cannot + coreWords(e));
        }
        String credential = made(new LinkedHashMap<>(object(asked.get("intent"))), null, null, GuardNative.write(chain),
                o.postQuantum);
        keep(chain, o.parentCredential);
        return GuardNative.write(request("action", action, "arguments", arguments, "credential",
                JsonReader.parseStrict(credential)));
    }

    // True when the Ed25519 key is held elsewhere, so no seed is here.
    final boolean keyHeldElsewhere() {
        return backend != null;
    }

    /**
     * Verify with whom you trust named: a chain of grants must start at a
     * {@link AgentVerifyOptions#trustedRoot}. One use, as {@link #verify} is.
     */
    public final synchronized VerifyOutcome verifyWithOptions(String credentialJson, AgentVerifyOptions options) {
        try {
            Map<String, Object> own = publicKeys();
            // The core takes this identity's own DID in "own" only, so an ML-DSA
            // key pinned for it goes there, when it holds none of its own.
            String[] pinnedOwn = trustedMldsa.get(did);
            if (own.get("mldsaPublicKey") == null && pinnedOwn != null) own.put("mldsaPublicKey", pinnedOwn[0]);
            Map<String, Object> roots = new LinkedHashMap<>();
            for (Map.Entry<String, String> e : trusted.entrySet()) {
                if (e.getKey().equals(did)) continue;
                Map<String, Object> key = request("ed25519", e.getValue());
                String[] ml = trustedMldsa.get(e.getKey());
                if (ml != null) key.put("mldsa", ml[0]);
                roots.put(e.getKey(), key);
            }
            Map<String, Object> ask = request("fn", "verifyStep", "credential", credentialJson,
                    "now", iso(Instant.now()), "own", own, "trusted", roots, "checkStatus", true,
                    "requirePostQuantum", options.requirePostQuantum,
                    "can", List.of("documents", "statusLists"));
            if (!options.trustedRoot.isEmpty()) ask.put("trustedRoot", options.trustedRoot);
            if (!options.requireSuites.isEmpty()) ask.put("requireSuites", options.requireSuites);
            if (options.expectedResource != null) ask.put("expectedResource", options.expectedResource);
            Map<String, Object> answers = request("documents", new LinkedHashMap<String, Object>(),
                    "statusLists", new LinkedHashMap<String, Object>());
            for (int round = 0; round < 32; round++) {
                ask.put("answers", answers);
                Map<String, Object> reply = rules(ask);
                Object next = reply.get("next");
                if ("done".equals(next)) return outcome(reply.get("outcome"));
                if ("mark".equals(next)) {
                    Map<String, Object> replay = object(reply.get("replay"));
                    double until = ((Number) replay.get("expiresAt")).doubleValue();
                    double now = markClock.getAsDouble();
                    if (until < now) break;
                    return outcome(reply.get(seen.remember((String) replay.get("key"), until, now)
                            ? "ifFirst" : "ifUsed"));
                }
                if (!"fetch".equals(next)) break;
                for (Map.Entry<String, Object> wanted : object(reply.get("fetch")).entrySet()) {
                    Map<String, String> given = "documents".equals(wanted.getKey()) ? options.documents
                            : "statusLists".equals(wanted.getKey()) ? options.statusLists : Map.of();
                    Map<String, Object> found = object(answers.computeIfAbsent(wanted.getKey(),
                            k -> new LinkedHashMap<String, Object>()));
                    for (Object name : (List<?>) wanted.getValue()) {
                        found.put((String) name, given.get(name));
                    }
                }
            }
            return VerifyOutcome.refused(null);
        } catch (AgentIdentityException e) {
            return VerifyOutcome.refused(e.getMessage());
        } catch (RuntimeException e) {
            return VerifyOutcome.refused(null);
        }
    }

    /** {@link #checkStructureOnly(String, String)} with no resource to compare. */
    public static VerifyOutcome checkStructureOnly(String credentialJson) {
        return checkStructureOnly(credentialJson, null);
    }

    /**
     * Check a credential's shape and dates WITHOUT checking any signature. It
     * never says who made the credential: anyone can write one that passes. Use
     * it to reject junk early, never to trust one.
     */
    public static VerifyOutcome checkStructureOnly(String credentialJson, String expectedResource) {
        if (!isOneJsonObject(credentialJson)) return VerifyOutcome.refused("the credential is not a JSON object");
        Map<String, Object> rest = request("now", iso(Instant.now()), "clockSkewSeconds", 30L);
        if (expectedResource != null) rest.put("expectedResource", expectedResource);
        // The credential goes in as the text the caller gave.
        String text = GuardNative.write(rest);
        text = text.substring(0, text.length() - 1) + ",\"credential\":" + credentialJson + "}";
        try {
            Map<String, Object> answer = call(Holder.CORE::vouch_check_structure_only, text);
            Object problem = answer.get("problem");
            return problem instanceof String ? VerifyOutcome.refused((String) problem) : VerifyOutcome.GOOD;
        } catch (RuntimeException e) {
            return VerifyOutcome.refused("the credential is malformed");
        }
    }

    private static VerifyOutcome outcome(Object value) {
        if (Boolean.TRUE.equals(JsonReader.member(value, "valid"))) return VerifyOutcome.GOOD;
        String reason = JsonReader.string(value, "reason");
        return VerifyOutcome.refused(reason == null ? "the credential did not verify" : reason);
    }

    /**
     * Mint a fresh identity: an Ed25519 key, and an ML-DSA-44 key for
     * post-quantum signing. With a domain it is did:web, without one did:key.
     */
    public static AgentIdentity create(String domain) {
        return create(domain, DEFAULT_EXPIRY_SECONDS);
    }

    public static AgentIdentity create(String domain, int defaultExpirySeconds) {
        return create(domain, defaultExpirySeconds, "mldsa44-jcs-2024");
    }

    /**
     * {@link #create(String, int)} at the ML-DSA level {@code postQuantumSuite}
     * names: "mldsa44-jcs-2024" (ML-DSA-44, the default) or "mldsa65-jcs-2024"
     * (ML-DSA-65). An empty one makes an identity with the Ed25519 key alone.
     * Its DID holds only the Ed25519 key, so a verifier pins the ML-DSA key
     * with {@link #trust(String, String, String)}.
     */
    public static AgentIdentity create(String domain, int defaultExpirySeconds, String postQuantumSuite) {
        List<String> suites = postQuantumSuite == null || postQuantumSuite.isEmpty()
                ? List.of() : List.of(postQuantumSuite);
        Map<String, Object> keys = object(rules(request("fn", "create",
                "postQuantumSuites", suites)).get("keys"));
        String did = (domain != null && !domain.isEmpty()) ? "did:web:" + domain : (String) keys.get("did");
        AgentIdentity agent = new AgentIdentity(did, (String) keys.get("ed25519Seed"),
                (String) keys.get("ed25519PublicKey"), defaultExpirySeconds, true);
        agent.adopt(postQuantumKeys(keys), null);
        return agent;
    }

    /**
     * Rehydrate an agent from stored key material (no new identity is minted).
     * The public key must be the seed's, and a did:key must be that key's own, or
     * this throws a {@link AgentIdentityException}. Any other DID is not compared
     * with the key.
     */
    public static AgentIdentity load(String did, String seedB64, String publicB64) {
        return new AgentIdentity(did, seedB64, publicB64, DEFAULT_EXPIRY_SECONDS);
    }

    public final String did() {
        return did;
    }

    public final String publicKeyB64() {
        return publicB64;
    }

    /** This identity's ML-DSA public key, base64, for a verifier to pin with {@link #trust(String, String, String)}. Null when it holds none. */
    public final String mldsaPublicKeyB64() {
        Object key = extra.get("mldsaPublicKey");
        return key instanceof String ? (String) key : null;
    }

    /**
     * The line this agent hands to whoever gives it permission: its DID and, for
     * a did:key, every post-quantum key it signs with, as public text
     * ({@code did:key:z6Mk...=uZg...}). {@code vouch whoami --keys} prints the
     * same line. Give it to {@link #delegate(String, String, String, String)},
     * and a server that trusts the owner needs to be told nothing about this
     * agent.
     */
    public final String agentLine() {
        return (String) rules(request("fn", "agentLine", "keys", publicKeys())).get("line");
    }

    // The keys without their secrets, as the core takes them.
    private Map<String, Object> publicKeys() {
        Map<String, Object> keys = request("did", did, "ed25519PublicKey", standardPublicKeyB64());
        for (String name : new String[] {"mldsaPublicKey", "slhdsa128PublicKey"}) {
            if (extra.get(name) != null) keys.put(name, extra.get(name));
        }
        return keys;
    }

    /** Package-private: the raw seed, for same-package ergonomic layers (e.g. VouchFleet). */
    final String seedB64() {
        return seedB64;
    }

    /** Package-private: whether this identity's key is held elsewhere. */
    final boolean heldElsewhere() {
        return backend != null;
    }

    /** Package-private: this identity's ML-DSA secret key, base64, or null. */
    final String mldsaSecretKeyB64() {
        Object key = extra.get("mldsaSecretKey");
        return key instanceof String ? (String) key : null;
    }

    /** Package-private, for tests that load a fixed person of a shared vector: this identity with that ML-DSA key pair (base64). */
    final AgentIdentity withMldsaKeys(String secretB64, String publicB64) {
        extra.put("mldsaSecretKey", secretB64);
        extra.put("mldsaPublicKey", publicB64);
        return this;
    }

    /** Package-private: the Ed25519 public key in standard base64, whatever form it was given in. */
    final String standardPublicKeyB64() {
        StringBuilder standard = new StringBuilder(publicB64.replace('-', '+').replace('_', '/'));
        while (standard.length() % 4 != 0) standard.append('=');
        return standard.toString();
    }

    /** Package-private: sign these bytes (base64) where the key is held. */
    final String signElsewhere(String inputB64) {
        return Base64.getEncoder().encodeToString(backend.apply(Base64.getDecoder().decode(inputB64)));
    }

    // Sign a credential the core built (a trust credential, a fleet grant) with
    // this identity's keys: both proofs, or the Ed25519 one alone with
    // postQuantum false. optOut says how to opt out where the caller is.
    final String signBuilt(Object credential, String created, boolean postQuantum, String optOut) {
        if (backend != null) {
            throw new Vouch.VouchException(postQuantum
                    ? "the key of " + did + " is held elsewhere, so this identity signs with the Ed25519 key alone: "
                            + optOut + ", and sign it where the key is"
                    : "the key of " + did + " is held elsewhere: sign this credential where the key is");
        }
        Map<String, Object> request = request("op", "sign", "credential", credential, "keys", keys(),
                "created", created, "postQuantum", postQuantum);
        try {
            return GuardNative.write(TrustNative.ask(TrustNative::root, request, Vouch.VouchException::new)
                    .get("credential"));
        } catch (Vouch.VouchException e) {
            if (e.getMessage() != null && e.getMessage().contains("holds no post-quantum key")) {
                throw new Vouch.VouchException(e.getMessage() + ": " + optOut + " to sign with the Ed25519 key alone");
            }
            throw e;
        }
    }

    /**
     * Sign an intent as a Vouch Protocol credential, returning the signed
     * credential JSON. It carries an Ed25519 proof and a post-quantum proof.
     */
    public final String sign(String action, String target, String resource) {
        return sign(action, target, resource, defaultExpirySeconds);
    }

    public final String sign(String action, String target, String resource, int validSeconds) {
        return sign(action, target, resource, new SignOptions().validSeconds(validSeconds));
    }

    // Signs with the Ed25519 key alone and no grant: how load checks that the
    // keys belong together.
    private String signPlain(String action, String target, String resource, int validSeconds) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        String validFrom = iso(now);
        String validUntil = iso(now.plusSeconds(validSeconds));
        String credentialId = "urn:uuid:" + UUID.randomUUID();
        String signed = null;
        try {
            String unsigned = VouchCredentials.build(
                    did, action, target, resource, validFrom, validUntil, credentialId);
            signed = Vouch.attachProof(unsigned, seedB64, signerMethod(did), validFrom);
            return signed;
        } finally {
            if (Telemetry.enabled()) {
                Map<String, Object> intent = new LinkedHashMap<>();
                intent.put("action", action);
                intent.put("target", target);
                intent.put("resource", resource);
                Telemetry.signed(did, intent, signed);
            }
        }
    }

    /**
     * Trust another issuer: its DID and its Ed25519 public key (base64). Only this
     * agent's own DID and the issuers named here are accepted; a did:key is
     * accepted only once it is named here with its key. Throws
     * IllegalArgumentException when the DID is empty or the key is not a 32-byte
     * key in base64.
     */
    public final void trust(String issuerDid, String issuerPublicB64) {
        trust(issuerDid, issuerPublicB64, null);
    }

    /**
     * {@link #trust(String, String)}, with the issuer's ML-DSA public key
     * (base64, from {@link #mldsaPublicKeyB64()}) when it signs post-quantum.
     * A DID holds only the Ed25519 key, so a post-quantum proof is checked only
     * with the ML-DSA key given here. Throws IllegalArgumentException when the
     * ML-DSA key is not an ML-DSA public key in base64.
     */
    public final synchronized void trust(String issuerDid, String issuerPublicB64, String issuerMldsaPublicB64) {
        if (issuerDid == null || issuerDid.isEmpty() || !isKeyText(issuerPublicB64)) {
            throw new IllegalArgumentException("trust needs a DID and its public key");
        }
        String multikey = issuerMldsaPublicB64 == null || issuerMldsaPublicB64.isEmpty()
                ? null : mldsaMultikey(issuerMldsaPublicB64);
        trusted.put(issuerDid, issuerPublicB64);
        if (multikey == null) {
            trustedMldsa.remove(issuerDid);
        } else {
            trustedMldsa.put(issuerDid, new String[] {issuerMldsaPublicB64, multikey});
        }
    }

    // An ML-DSA public key (base64) as a Multikey; its length says its level.
    private static String mldsaMultikey(String publicB64) {
        try {
            return Multikey.encodeMldsaPublic(Base64.getDecoder().decode(publicB64));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException(
                    "the ML-DSA key is not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 public key in base64");
        }
    }

    /**
     * Verify a credential with the core's decision, the same rules as every other
     * SDK. True only when all of this holds: the issuer is this agent or one it
     * trusts ({@link #trust}), under the pinned key; the proof, the issuer binding,
     * the validity window and any delegation chain hold; a short-lived credential
     * is shown for the first time; and the credential names no status list. For one
     * that does, pass a {@link StatusCheck}. It does not compare the credential
     * with the call you are about to run: read its action, target and resource for
     * that.
     */
    public final boolean verify(String credentialJson) {
        return verify(credentialJson, StatusCheck.NO_LISTS).valid();
    }

    /**
     * The same, with the status lists you fetched ({@link StatusCheck#lists}) or
     * with the status left to your own code ({@link StatusCheck#byCaller}), and
     * with the reason of a refusal.
     */
    public final VerifyOutcome verify(String credentialJson, StatusCheck status) {
        return verify(credentialJson, status, true);
    }

    /**
     * {@link #verify(String, StatusCheck)}. {@code requirePostQuantum} false
     * accepts a credential with the Ed25519 proof alone while no ML-DSA key is
     * known for its issuer. A known ML-DSA key (this identity's own, or one
     * pinned with {@link #trust(String, String, String)}) always requires its
     * proof.
     */
    public final synchronized VerifyOutcome verify(String credentialJson, StatusCheck status,
            boolean requirePostQuantum) {
        StringBuilder keys = new StringBuilder("{");
        keys.append(VouchCredentials.str(did)).append(':').append(VouchCredentials.str(jwkText(publicB64)));
        for (Map.Entry<String, String> e : trusted.entrySet()) {
            if (e.getKey().equals(did)) continue;
            keys.append(',').append(VouchCredentials.str(e.getKey())).append(':')
                    .append(VouchCredentials.str(jwkText(e.getValue())));
        }
        keys.append('}');
        // The ML-DSA keys, as Multikeys: this identity's own, and those pinned.
        // A key pinned for this identity's own DID counts too: its own key, when
        // it holds one, comes first.
        StringJoiner mldsaKeys = new StringJoiner(",", "{", "}");
        String own = mldsaPublicKeyB64();
        if (own != null) mldsaKeys.add(VouchCredentials.str(did) + ":" + VouchCredentials.str(mldsaMultikey(own)));
        for (Map.Entry<String, String[]> e : trustedMldsa.entrySet()) {
            if (own != null && e.getKey().equals(did)) continue;
            mldsaKeys.add(VouchCredentials.str(e.getKey()) + ":" + VouchCredentials.str(e.getValue()[1]));
        }
        // No StatusCheck at all is the same as one with no lists.
        StatusCheck check = status == null ? StatusCheck.NO_LISTS : status;
        String request = "{\"credential\":" + VouchCredentials.str(credentialJson)
                + ",\"now\":" + VouchCredentials.str(iso(Instant.now()))
                + ",\"clockSkewSeconds\":30,\"trustedKeys\":" + keys
                + ",\"mldsaKeys\":" + mldsaKeys + ",\"requirePostQuantum\":" + requirePostQuantum
                // No policy names anybody beside the trusted keys above.
                + ",\"requireTrustedIssuer\":true,\"callersByName\":[],\"statusLists\":" + readableLists(check)
                + ",\"checkStatus\":" + (check.statusLists != null) + "}";
        String answer;
        try {
            answer = Vouch.verifyDecision(request);
        } catch (RuntimeException e) {
            return spanned(VerifyOutcome.refused(e.getMessage()), null, credentialJson);
        }
        return spanned(accept(answer), answer, credentialJson);
    }

    // Put the outcome on a span, and give it back unchanged.
    private static VerifyOutcome spanned(VerifyOutcome outcome, String answer, String credential) {
        if (Telemetry.enabled()) {
            Object passport = null;
            if (outcome.valid()) {
                passport = JsonReader.member(JsonReader.parse(answer), "passport");
            }
            Telemetry.verified(outcome.valid(), outcome.reason(), passport, credential);
        }
        return outcome;
    }

    // The statusLists object of a request, as JSON text. A list that cannot be
    // read is left out, and for it the core says status_unavailable.
    private static String readableLists(StatusCheck check) {
        StringJoiner lists = new StringJoiner(",", "{", "}");
        if (check.statusLists != null) {
            for (Map.Entry<String, String> e : check.statusLists.entrySet()) {
                if (e.getKey() == null || !isReadableList(e.getValue())) continue;
                lists.add(VouchCredentials.str(e.getKey()) + ":" + e.getValue());
            }
        }
        return lists.toString();
    }

    // True when the core reads the text as one JSON object with no key named
    // twice. The grant digest is the core's strictest reader, and only that read
    // is wanted here, so the digest itself is dropped.
    private static boolean isOneJsonObject(String text) {
        if (text == null || text.indexOf('\0') >= 0) {
            return false;
        }
        try {
            Vouch.grantDigest(text);
            return true;
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    // True when a status list can go into a verify request: it is one JSON object
    // (isOneJsonObject), and it still reads where it will sit in the request, two
    // levels down, so a page too deep for the request is left out.
    private static boolean isReadableList(String text) {
        return isOneJsonObject(text) && isOneJsonObject("{\"a\":{\"b\":" + text + "}}");
    }

    /**
     * Read the core's answer to a verify request, and mark a credential for one
     * use as used. Only a whole answer is a yes: a part that is missing, or is not
     * what the core sends, is a refusal.
     */
    final synchronized VerifyOutcome accept(String answer) {
        if (!isOneJsonObject(answer)) {
            return VerifyOutcome.refused(null);
        }
        Object decision;
        try {
            decision = JsonReader.parse(answer);
        } catch (RuntimeException e) {
            return VerifyOutcome.refused(null);
        }
        if (!Boolean.TRUE.equals(JsonReader.member(decision, "valid"))) {
            return VerifyOutcome.refused(JsonReader.string(decision, "reason"));
        }
        Object replay = JsonReader.member(decision, "replay");
        String key = JsonReader.string(replay, "key");
        Object singleUse = JsonReader.member(replay, "singleUse");
        Object expiresAt = JsonReader.member(replay, "expiresAt");
        if (key == null || key.isEmpty() || !(singleUse instanceof Boolean)
                || !(expiresAt instanceof Double) || !Double.isFinite((Double) expiresAt)) {
            return VerifyOutcome.refused(null);
        }
        double keepUntil = (Double) expiresAt;
        // Read once more here: a credential that ended while it was being
        // checked is refused.
        double now = markClock.getAsDouble();
        if (keepUntil < now) {
            return VerifyOutcome.refused(null);
        }
        if (!Boolean.TRUE.equals(singleUse)) {
            return VerifyOutcome.GOOD;
        }
        // The core keeps a key until validUntil plus the largest skew any
        // verifier may allow (120 s); this agent allows 30 s.
        final double largestSkew = 120, skew = 30;
        if (keepUntil - largestSkew + skew < now) {
            return VerifyOutcome.refused(null);
        }
        if (!seen.remember(key, keepUntil, now)) {
            return VerifyOutcome.refused("this credential was already used");
        }
        return VerifyOutcome.GOOD;
    }

    /**
     * Check a credential's signature and validity window under one key (base64),
     * with no issuer check, no replay memory and no look at a status list. Prefer
     * {@link #verify}, which pins the issuer. A post-quantum proof is required,
     * so a credential signed with Ed25519 alone is not valid here: check one with
     * {@link Vouch#verifyWithKeys(String, VerifyOptions)} and
     * {@code requirePostQuantum(false)}.
     */
    @SuppressWarnings("unchecked")
    public static boolean verifyWith(String credentialJson, String publicB64) {
        return verifyWith(credentialJson, publicB64, null);
    }

    /**
     * {@link #verifyWith(String, String)} with the issuer's ML-DSA key (base64):
     * a credential with a post-quantum proof needs it, and with it that proof
     * is required.
     */
    @SuppressWarnings("unchecked")
    public static boolean verifyWith(String credentialJson, String publicB64, String mldsaPublicB64) {
        String result = mldsaPublicB64 == null || mldsaPublicB64.isEmpty()
                ? Vouch.verify(credentialJson, publicB64, iso(Instant.now()), 30)
                : Vouch.verifyWithKeys(credentialJson,
                        new VerifyOptions().publicKeyB64(publicB64).mldsaPublicKeyB64(mldsaPublicB64));
        Object parsed = JsonReader.parse(result);
        return parsed instanceof Map && Boolean.TRUE.equals(((Map<String, Object>) parsed).get("valid"));
    }

    // True when the text is a 32-byte key in base64 or base64url: 43 letters of
    // those alphabets, and at most one "=" after them. The last letter holds only
    // the key's last 4 bits, so it is one of the 16 letters whose 2 low bits are
    // zero. Each key then has one text, as the Python reference reads it.
    static boolean isKeyText(String b64) {
        if (b64 == null) {
            return false;
        }
        String x = b64.endsWith("=") ? b64.substring(0, b64.length() - 1) : b64;
        if (x.length() != 43) {
            return false;
        }
        for (int i = 0; i < x.length(); i++) {
            char ch = x.charAt(i);
            boolean letter = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
            if (!letter && ch != '+' && ch != '/' && ch != '-' && ch != '_') {
                return false;
            }
        }
        return "AEIMQUYcgkosw048".indexOf(x.charAt(42)) >= 0;
    }

    // An Ed25519 key (base64) as JWK text, the form trustedKeys takes.
    private static String jwkText(String publicKeyB64) {
        if (!isKeyText(publicKeyB64)) {
            throw new AgentIdentityException("the public key is not a 32-byte key in base64");
        }
        String x = publicKeyB64.replace('+', '-').replace('/', '_').replaceAll("=+$", "");
        return "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + x + "\"}";
    }

    /**
     * Resolve the Ed25519 public key (base64) for a did:key issuer. Returns null
     * for non-did:key issuers, which need an explicit key or DID-document lookup.
     */
    public static String publicKeyForIssuer(String issuer) {
        if (issuer == null || !issuer.startsWith("did:key:")) {
            return null;
        }
        try {
            byte[] pub = Multibase.decodeEd25519DidKey(issuer);
            return Base64.getEncoder().encodeToString(pub);
        } catch (RuntimeException e) {
            return null;
        }
    }

    // -- internal helpers -----------------------------------------------------

    /**
     * The verificationMethod an Ed25519 proof by {@code did} names: a did:key
     * names its key the way the did:key method does, with the key value as the
     * fragment ({@code did:key:<mb>#<mb>}); any other DID names {@code <did>#key-1}.
     */
    public static String signerMethod(String did) {
        String prefix = "did:key:";
        if (did.startsWith(prefix)) {
            String mb = did.substring(prefix.length());
            if (!mb.isEmpty() && mb.indexOf('#') < 0) {
                return did + "#" + mb;
            }
        }
        return did + "#key-1";
    }

    static String iso(Instant instant) {
        return instant.truncatedTo(ChronoUnit.SECONDS).toString().replace("Z", "") + "Z";
    }

    /** Read a top-level string field from a JSON document. */
    static String jsonString(String json, String key) {
        String value = JsonReader.string(JsonReader.object(json), key);
        if (value == null) {
            throw new AgentIdentityException("field not found: " + key);
        }
        return value;
    }

    /** Thrown when the ergonomic layer cannot parse or build a value. */
    public static final class AgentIdentityException extends RuntimeException {
        public AgentIdentityException(String message) {
            super(message);
        }
    }
}
