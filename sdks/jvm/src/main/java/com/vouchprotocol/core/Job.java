package com.vouchprotocol.core;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Job cards: one owner-signed grant for a whole job.
 *
 * <p>You give your agent one prompt. A job card says what the agent, and
 * every helper it makes, is free to do, may do only so many times, and must
 * ask you about first. You sign it once, with
 * {@link AgentIdentity#jobCard(String, AgentIdentity.JobCardOptions)}. Each tool
 * sits behind a guard ({@link Guard.Options#jobStore}), which checks each call
 * against the card and counts it in one place ({@link JobStore}), so the
 * whole family shares one set of limits. A tool called as a plain function,
 * with no guard, is not checked: put a guard in front of it.
 *
 * <p>Every rule is the core's, so Java decides exactly as Python, TypeScript
 * and the other SDKs do. This class only hands JSON text to the core.
 *
 * <pre>
 *   String card = owner.jobCard("Look up 20 customers", new AgentIdentity.JobCardOptions()
 *       .to(agent.agentLine()).tools("[{\"name\":\"crm_lookup\",\"arguments\":[\"customer_id\"]}]")
 *       .target("acme-dev").store(store).approve((screen, body) -&gt; showAndAsk(screen)));
 *   String resource = Job.callResource(cardId, "{\"customer_id\":\"C1\"}");
 * </pre>
 */
public final class Job {

    private Job() {}

    /** The MCP {@code _meta} key that carries a call's session proof. */
    public static final String SESSION_PROOF_META_KEY = "com.vouch-protocol/session-proof";

    /** What every job resource starts with. */
    static final String RESOURCE_PREFIX = "job:";

    interface Lib extends Library {
        Pointer vouch_job_rules(String request, PointerByReference err);

        void vouch_string_free(Pointer text);
    }

    private static final class Loaded {
        static final Lib LIB = NativeText.load(Lib.class);
    }

    /**
     * Run the core's job rule {@code fn} (such as {@code job.check}) on a request.
     *
     * @param fn the rule's name, such as {@code job.suggest} or {@code job.takeStep}
     * @param requestJson the rule's members, as the text of a JSON object, or null for none
     * @return the core's answer, as JSON text
     * @throws Vouch.VouchException when the core refuses the request; the message says why
     * @throws IllegalArgumentException when the request is not a JSON object
     */
    public static String rule(String fn, String requestJson) {
        if (fn == null || fn.isEmpty()) {
            throw new IllegalArgumentException("fn must name a job rule, such as job.check");
        }
        String members = requestJson == null ? "{}" : requestJson.trim();
        Map<String, Object> read;
        try {
            read = JsonReader.objectStrict(members);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("the request is not a JSON object");
        }
        if (read.containsKey("fn")) {
            throw new IllegalArgumentException("the request names fn already: give the rule as fn alone");
        }
        // The members go to the core as they were written, so no number changes on the way.
        String rest = members.substring(1).trim();
        String request = "{\"fn\":" + GuardNative.write(fn) + (rest.equals("}") ? "}" : "," + rest);
        return call(request);
    }

    /**
     * The resource a call under a card signs: {@code job:<card id>/sha256:<hex>},
     * the hex being SHA-256 of the JCS of the call's arguments.
     *
     * @param cardId the card's id, the text after {@code job:} in the card's resource
     * @param argumentsJson the call's arguments, as the text of a JSON object
     * @return the resource
     * @throws Vouch.VouchException when the arguments hold the reserved name
     *     {@code credential}, or a number JSON cannot carry exactly
     */
    public static String callResource(String cardId, String argumentsJson) {
        String arguments = LimitRules.object(argumentsJson == null ? "{}" : argumentsJson, "arguments");
        String request = "{\"fn\":\"job.callResource\",\"cardId\":" + GuardNative.write(cardId) + ",\"arguments\":"
                + arguments + "}";
        return (String) JsonReader.objectStrict(call(request)).get("resource");
    }

    // -- job passes and session proofs ---------------------------------------

    /**
     * What a call under a card counted at a vitals service needs a job pass for.
     *
     * @param credentialJson the signed call credential, as JSON text
     * @return {@code {"vitals","cardDigest","cardUntil"}} as JSON text, or null
     *     when the call needs no job pass
     * @throws Vouch.VouchException when the core refuses the request
     */
    public static String passContext(String credentialJson) {
        String request = "{\"fn\":\"job.passContext\",\"credential\":"
                + LimitRules.object(credentialJson, "credential") + "}";
        Object job = JsonReader.objectStrict(call(request)).get("job");
        return job == null ? null : GuardNative.write(job);
    }

    /**
     * The post-quantum keys of the vitals service that a job card is counted at.
     *
     * <p>Give it a card that you have verified. A key you give stands first. A
     * key the card names counts only when its owner signed the card with an
     * ML-DSA key you already had. Take no key for the service from anywhere
     * else: not from a pass, not from its own answers.
     *
     * @param cardJson the verified job card, as JSON text
     * @param ownerMldsaPublicKey the ML-DSA key you have for the card's owner,
     *     as a Multikey, or null
     * @param givenJson the keys you have for the service itself, as JSON text
     *     ({@code {"mldsa","slhdsa128"}}, one or both), or null
     * @return {@code {"vitals","keys","namedBy"}} as JSON text, or
     *     {@code {"problem":"job_vitals_key_mismatch"}} when the card names
     *     another key than the one you gave: refuse the call
     * @throws Vouch.VouchException when the core refuses the request
     */
    public static String vitalsKeys(String cardJson, String ownerMldsaPublicKey, String givenJson) {
        String request = "{\"fn\":\"job.vitalsKeys\",\"card\":" + LimitRules.object(cardJson, "card")
                + ",\"ownerMldsaPublicKey\":" + GuardNative.write(ownerMldsaPublicKey)
                + ",\"given\":" + (givenJson == null ? "null" : LimitRules.object(givenJson, "given")) + "}";
        return call(request);
    }

    /** How a session proof is signed (new in 5.1.0). */
    public static final class SessionProofOptions {
        private String mldsaSecretKey;
        private String mldsaPublicKey;
        private boolean postQuantum = true;

        /**
         * The session's own ML-DSA key pair, which makes the second signature,
         * both in standard base64 (as {@link Vouch#generateMldsa()} gives
         * them). Make it with each session key, keep it in memory, and never
         * write it down.
         */
        public SessionProofOptions mldsaKey(String secretKeyB64, String publicKeyB64) {
            mldsaSecretKey = secretKeyB64;
            mldsaPublicKey = publicKeyB64;
            return this;
        }

        /** False signs with the Ed25519 session key alone, for a guard on an older version. */
        public SessionProofOptions postQuantum(boolean value) {
            postQuantum = value;
            return this;
        }
    }

    /**
     * The session proof of a call, made now.
     *
     * @param callJson the signed call credential, as JSON text
     * @param sessionSeed the session key's 32-byte Ed25519 seed
     * @return the session proof, as JSON text
     * @see #sessionProof(String, byte[], String, SessionProofOptions)
     */
    public static String sessionProof(String callJson, byte[] sessionSeed) {
        return sessionProof(callJson, sessionSeed, time(Instant.now()));
    }

    /**
     * {@link #sessionProof(String, byte[], String, SessionProofOptions)} with
     * the default options. A session proof has two signatures, and these have
     * no ML-DSA key, so this is refused: pass the options.
     *
     * @param callJson the signed call credential, as JSON text
     * @param sessionSeed the session key's 32-byte Ed25519 seed
     * @param created when it is made, {@code YYYY-MM-DDTHH:MM:SSZ}
     * @return the session proof, as JSON text
     * @throws Vouch.VouchException always, naming the fix
     */
    public static String sessionProof(String callJson, byte[] sessionSeed, String created) {
        return sessionProof(callJson, sessionSeed, created, new SessionProofOptions());
    }

    /**
     * The session proof of a call by the session keys its job pass names (new
     * in 5.1.0): the Ed25519 key of this seed, and the ML-DSA key in
     * {@code options}. It is a list of two proofs, or the Ed25519 proof alone
     * with {@code postQuantum(false)}. It travels beside the call: as
     * {@code _meta} member {@link #SESSION_PROOF_META_KEY} in MCP, or in
     * {@link Call#sessionProof}.
     *
     * @param callJson the signed call credential, as JSON text
     * @param sessionSeed the session key's 32-byte Ed25519 seed
     * @param created when it is made, {@code YYYY-MM-DDTHH:MM:SSZ}
     * @param options the session's ML-DSA key pair, or the opt-out
     * @return the session proof, as JSON text
     * @throws IllegalArgumentException when the seed is not 32 bytes
     * @throws Vouch.VouchException when two signatures are asked for and there is
     *     no ML-DSA key, or the core refuses the request
     */
    public static String sessionProof(String callJson, byte[] sessionSeed, String created,
            SessionProofOptions options) {
        SessionProofOptions o = options == null ? new SessionProofOptions() : options;
        if (o.postQuantum && (o.mldsaSecretKey == null || o.mldsaPublicKey == null)) {
            throw new Vouch.VouchException("a session proof has two signatures: give mldsaKey, the session's ML-DSA "
                    + "key pair (Vouch.generateMldsa()), in Job.SessionProofOptions, or postQuantum(false) to sign "
                    + "with the Ed25519 key alone");
        }
        Object proof = buildSessionProof(LimitRules.object(callJson, "call"), sessionSeed, created, o)
                .get("sessionProof");
        return GuardNative.write(proof);
    }

    /**
     * The session key (an Ed25519 Multikey) of a session seed. The vitals
     * service names it in each job pass it signs for the agent.
     *
     * @param sessionSeed the 32-byte Ed25519 seed
     * @return the session key, such as {@code z6Mk...}
     * @throws IllegalArgumentException when the seed is not 32 bytes
     */
    public static String sessionKeyOf(byte[] sessionSeed) {
        return (String) buildSessionProof("{}", sessionSeed, "1970-01-01T00:00:00Z",
                new SessionProofOptions().postQuantum(false)).get("sessionKey");
    }

    /**
     * Why a proof is not the session key's proof of a call now. Both signatures
     * are asked for, and this form has no ML-DSA key: use
     * {@link #sessionProofProblem(String, String, String, String, RecordChecking)}.
     *
     * @param proofJson the session proof, as JSON text
     * @param callJson the signed call credential, as JSON text
     * @param sessionKey the session key the job pass names
     * @return the problem, or null when the proof holds
     */
    public static String sessionProofProblem(String proofJson, String callJson, String sessionKey) {
        return sessionProofProblem(proofJson, callJson, sessionKey, time(Instant.now()));
    }

    /**
     * {@link #sessionProofProblem(String, String, String)} at {@code now}.
     *
     * @param proofJson the session proof, as JSON text
     * @param callJson the signed call credential, as JSON text
     * @param sessionKey the session key the job pass names
     * @param now the time of the check, {@code YYYY-MM-DDTHH:MM:SSZ}
     * @return the problem, or null when the proof holds
     * @throws Vouch.VouchException when the core refuses the request
     */
    public static String sessionProofProblem(String proofJson, String callJson, String sessionKey, String now) {
        return sessionProofProblem(proofJson, callJson, sessionKey, now, null);
    }

    /**
     * Why a proof is not the session keys' proof of a call at {@code now} (new in
     * 5.1.0).
     *
     * @param proofJson the session proof, as JSON text
     * @param callJson the signed call credential, as JSON text
     * @param sessionKey the session key the job pass names
     * @param now the time of the check, {@code YYYY-MM-DDTHH:MM:SSZ}
     * @param checking the {@code sessionMldsaKey} the verified job pass names, as
     *     {@link RecordChecking#mldsaPublicKey}, or
     *     {@code requirePostQuantum(false)} to check the Ed25519 signature alone;
     *     null for the defaults
     * @return the problem, or null when the proof holds
     * @throws Vouch.VouchException when the core refuses the request
     */
    public static String sessionProofProblem(String proofJson, String callJson, String sessionKey, String now,
            RecordChecking checking) {
        String request = "{\"fn\":\"job.sessionProofVerify\",\"sessionProof\":" + proofText(proofJson)
                + ",\"call\":" + LimitRules.object(callJson, "call")
                + ",\"sessionKey\":" + GuardNative.write(sessionKey) + ",\"now\":" + GuardNative.write(now)
                + ",\"sessionMldsaKey\":" + GuardNative.write(checking == null ? null : checking.key())
                + ",\"requirePostQuantum\":" + (checking == null || checking.both()) + "}";
        return (String) JsonReader.objectStrict(call(request)).get("problem");
    }

    // A session proof is one proof, or the list of two.
    private static String proofText(String json) {
        if (json == null) return "null";
        Object read;
        try {
            read = JsonReader.parseStrict(json);
        } catch (RuntimeException e) {
            read = null;
        }
        if (!(read instanceof Map) && !(read instanceof java.util.List)) {
            throw new IllegalArgumentException("sessionProof is not a JSON object or a list of two");
        }
        return json;
    }

    private static Map<String, Object> buildSessionProof(String call, byte[] sessionSeed, String created,
            SessionProofOptions options) {
        if (sessionSeed == null || sessionSeed.length != 32) {
            throw new IllegalArgumentException("the session seed must be 32 bytes");
        }
        StringBuilder hex = new StringBuilder(64);
        for (byte b : sessionSeed) {
            hex.append(Character.forDigit((b >> 4) & 0xf, 16)).append(Character.forDigit(b & 0xf, 16));
        }
        String second = options.postQuantum
                ? ",\"mldsaSecretKey\":" + GuardNative.write(options.mldsaSecretKey) + ",\"mldsaPublicKey\":"
                        + GuardNative.write(options.mldsaPublicKey)
                : ",\"postQuantum\":false";
        String request = "{\"fn\":\"job.sessionProofBuild\",\"call\":" + call + ",\"sessionSeed\":\"" + hex
                + "\",\"created\":" + GuardNative.write(created) + second + "}";
        return JsonReader.objectStrict(call(request));
    }

    // -- for this package ----------------------------------------------------

    /** One rule, with its members as values. */
    static Map<String, Object> ask(String fn, Map<String, Object> members) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("fn", fn);
        request.putAll(members);
        return JsonReader.objectStrict(call(GuardNative.write(request)));
    }

    /** {@link #ask} with members given as name and value pairs. */
    static Map<String, Object> ask(String fn, Object... pairs) {
        Map<String, Object> members = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            members.put((String) pairs[i], pairs[i + 1]);
        }
        return ask(fn, members);
    }

    /** A protocol time ({@code YYYY-MM-DDTHH:MM:SSZ}) for a moment. */
    static String time(Instant moment) {
        return AgentIdentity.iso(moment);
    }

    /** A fresh {@code cardId} and {@code storeId}, 16 random bytes each. */
    static Map<String, Object> newIds() {
        return ask("job.newIds", new LinkedHashMap<>());
    }

    /** {@code claimed} when it is a job call resource for exactly these arguments, else null. */
    static String resourceOf(Object claimed, Map<String, Object> arguments) {
        if (!(claimed instanceof String) || arguments == null) return null;
        String text = (String) claimed;
        if (!text.startsWith(RESOURCE_PREFIX)) return null;
        String rest = text.substring(RESOURCE_PREFIX.length());
        int slash = rest.indexOf('/');
        String cardId = slash < 0 ? rest : rest.substring(0, slash);
        try {
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("cardId", cardId);
            request.put("arguments", arguments);
            return text.equals(ask("job.callResource", request).get("resource")) ? text : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String call(String request) {
        Lib lib = Loaded.LIB;
        PointerByReference err = new PointerByReference();
        Pointer result;
        try {
            result = lib.vouch_job_rules(request, err);
        } catch (UnsatisfiedLinkError old) {
            throw new Vouch.VouchException("the native library is older than this package and has no job cards: "
                    + "use the one that comes with the package");
        }
        if (result == null) {
            Pointer error = err.getValue();
            String message = error == null ? "unknown error" : NativeText.read(error);
            if (error != null) lib.vouch_string_free(error);
            throw new Vouch.VouchException(message);
        }
        String text = NativeText.read(result);
        lib.vouch_string_free(result);
        return text;
    }
}
