package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;
import java.math.BigDecimal;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import java.util.logging.Logger;

/**
 * The limit rules of the core (budgets, pacing, reputation, governor), the loop
 * that runs a rule over a {@link LimitStore}, and the signing they share. The
 * core holds every rule and every reason.
 */
final class LimitRules {
    private static final Logger LOGGER = Logger.getLogger("vouch.pacing");

    private LimitRules() {}

    /** How many times a swap may say false before the limit answers that it is busy. */
    static final int MAX_SWAPS = 20;

    interface Lib extends Library {
        Pointer vouch_limits_rules(String request, PointerByReference err);

        Pointer vouch_grant_chain_rules(String request, PointerByReference err);

        void vouch_string_free(Pointer text);
    }

    private static final class Loaded {
        static final Lib LIB = NativeText.load(Lib.class);
    }

    private static String take(Pointer result, PointerByReference err) {
        if (result == null) {
            Pointer error = err.getValue();
            String message = error == null ? "unknown error" : NativeText.read(error);
            if (error != null) Loaded.LIB.vouch_string_free(error);
            throw new Vouch.VouchException(message);
        }
        String text = NativeText.read(result);
        Loaded.LIB.vouch_string_free(result);
        return text;
    }

    /**
     * One rule, as JSON text in and out. An error of the core is thrown, which means refuse. The answer of a rule
     * named "noted.pacing.*" also says what a check left open, which goes to the log.
     */
    static Map<String, Object> askText(String request) {
        PointerByReference err = new PointerByReference();
        Map<String, Object> answer = JsonReader.objectStrict(take(Loaded.LIB.vouch_limits_rules(request, err), err));
        if (!request.contains("\"noted.pacing.") || !(answer.get("notes") instanceof List<?>)) return answer;
        Map<String, Object> read = new LinkedHashMap<>(answer);
        for (Object line : (List<?>) read.remove("notes")) LOGGER.warning(String.valueOf(line));
        return read;
    }

    static Map<String, Object> ask(Map<String, Object> request) {
        return askText(GuardNative.write(request));
    }

    /** A request without its null members. */
    static Map<String, Object> request(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            if (pairs[i + 1] != null) out.put((String) pairs[i], pairs[i + 1]);
        }
        return out;
    }

    // -- JSON given as text --------------------------------------------------------

    /** {@code text} as it was written, after checking that it is one JSON object. No number changes on the way. */
    static String object(String text, String name) {
        if (text == null) return "null";
        try {
            JsonReader.objectStrict(text);
        } catch (IllegalArgumentException | IndexOutOfBoundsException e) {
            throw new IllegalArgumentException(name + " is not a JSON object");
        }
        return text;
    }

    /** A JSON array of the given objects, or null. */
    static String objects(Iterable<String> texts, String name) {
        if (texts == null) return null;
        StringBuilder out = new StringBuilder("[");
        for (String text : texts) {
            if (out.length() > 1) out.append(',');
            out.append(object(text, name));
        }
        return out.append(']').toString();
    }

    /** {@code request} with more members that are already JSON; a null one is left out. */
    static String with(Map<String, Object> request, String... nameAndJson) {
        StringBuilder out = new StringBuilder(GuardNative.write(request));
        out.setLength(out.length() - 1);
        for (int i = 0; i < nameAndJson.length; i += 2) {
            if (nameAndJson[i + 1] == null) continue;
            if (out.length() > 1) out.append(',');
            out.append(GuardNative.write(nameAndJson[i])).append(':').append(nameAndJson[i + 1]);
        }
        return out.append('}').toString();
    }

    /** A member of an answer as JSON text, or null when it is null or missing. */
    static String json(Object value) {
        return value == null ? null : GuardNative.write(value);
    }

    static String text(Object value) {
        if (!(value instanceof String)) throw noStep();
        return (String) value;
    }

    static boolean bool(Object value) {
        if (!(value instanceof Boolean)) throw noStep();
        return (Boolean) value;
    }

    static double number(Object value) {
        if (!(value instanceof Number)) throw noStep();
        return ((Number) value).doubleValue();
    }

    // -- answers ----------------------------------------------------------------

    static boolean allowed(Map<String, Object> answer) {
        return Boolean.TRUE.equals(answer.get("allowed"));
    }

    static List<String> reasons(Map<String, Object> answer) {
        return Collections.unmodifiableList(GuardNative.texts(answer.get("reasons")));
    }

    static Map<String, Object> mustAllow(Map<String, Object> answer) {
        if (!allowed(answer)) throw new LimitRefusedException(reasons(answer), null);
        return answer;
    }

    /** A member that is an object, or null. */
    static Map<String, Object> maybeObject(Object value) {
        return value == null ? null : Collections.unmodifiableMap(GuardNative.object(value));
    }

    // -- the store loop ------------------------------------------------------------

    static LimitStore storeOrShared(LimitStore store) {
        return store == null ? MemoryLimitStore.shared() : store;
    }

    /** What the store holds, as the request's {@code stored} member, or null when it could not say. */
    static Map<String, Object> readStored(LimitStore store, Object key) {
        if (!(key instanceof String)) return null;
        try {
            String k = (String) key;
            return Collections.singletonMap(k, store.read(k));
        } catch (Throwable e) {
            keepInterrupt(e);
            return null;
        }
    }

    /** True, false, or null when the store could not say or the step does not say what to write. */
    static Boolean swap(LimitStore store, Map<String, Object> step) {
        try {
            Object until = step.get("keepUntil");
            Instant keepUntil = until == null ? null : Instant.parse((String) until);
            String key = (String) step.get("key");
            String next = (String) step.get("new");
            if (key == null || next == null) return null;
            return store.swap(key, (String) step.get("old"), next, keepUntil);
        } catch (DateTimeParseException | ClassCastException e) {
            return null;
        } catch (Throwable e) {
            keepInterrupt(e);
            return null;
        }
    }

    static void keepInterrupt(Throwable e) {
        if (e instanceof InterruptedException) Thread.currentThread().interrupt();
    }

    /** A short random wait after another writer got there first. */
    static void stepAside(int turn) {
        try {
            Thread.sleep(ThreadLocalRandom.current().nextInt(1 + Math.min(20, turn * 2)));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    static IllegalStateException noStep() {
        return new IllegalStateException("the core gave no answer this SDK knows");
    }

    /**
     * Run a rule that keeps a record and give its finished answer. A store that
     * cannot answer gets the refusal the core made ready. The request holds its
     * own {@code now}, so every round sees the same time.
     */
    static Map<String, Object> run(LimitStore store, Map<String, Object> request) {
        Map<String, Object> asked = new LinkedHashMap<>(request);
        int swaps = 0;
        for (;;) {
            Map<String, Object> step = ask(asked);
            Object next = step.get("next");
            if ("done".equals(next)) {
                return GuardNative.object(step.get("answer"));
            } else if ("read".equals(next) && !asked.containsKey("stored")) {
                Map<String, Object> stored = readStored(store, step.get("key"));
                if (stored == null) return GuardNative.object(step.get("ifFailed"));
                asked.put("stored", stored);
            } else if ("swap".equals(next)) {
                Boolean wrote = swap(store, step);
                if (wrote == null) return GuardNative.object(step.get("ifFailed"));
                if (wrote) return GuardNative.object(step.get("ifSwapped"));
                if (++swaps >= MAX_SWAPS) return GuardNative.object(step.get("ifBusy"));
                asked.remove("stored");
                stepAside(swaps);
            } else {
                throw noStep();
            }
        }
    }

    // -- times and amounts -----------------------------------------------------------

    /** {@code at} as a rule takes it, or now when it is null. */
    static String time(Instant at) {
        return TrustNative.micros(at);
    }

    /** {@code at} as a rule takes it, or null when it is not known. */
    static String timeOrNull(Instant at) {
        return at == null ? null : TrustNative.micros(at);
    }

    static String amount(BigDecimal amount) {
        return amount == null ? null : amount.toPlainString();
    }

    /** The chain a worker signs under: the parent's grants, then {@code grant}, as the core checks them. */
    static List<Object> grantChain(Object parent, Map<String, Object> grant) {
        PointerByReference err = new PointerByReference();
        Map<String, Object> answer = JsonReader.objectStrict(take(Loaded.LIB.vouch_grant_chain_rules(
                GuardNative.write(map("fn", "grantChain", "parent", parent, "grant", grant)), err), err));
        if (answer.get("error") != null || !(answer.get("ok") instanceof List)) {
            throw new Vouch.VouchException(String.valueOf(answer.get("error")));
        }
        return array(answer.get("ok"));
    }

    // -- signing -----------------------------------------------------------------------

    private static String signature(AgentIdentity signer, Object signingInput) {
        byte[] signature = signer.signBytes(Base64.getDecoder().decode((String) signingInput));
        return signature == null ? "" : Base64.getEncoder().encodeToString(signature);
    }

    /** {@code document} with the signer's {@code eddsa-jcs-2022} proof, made by the proof rules. */
    static Map<String, Object> withProof(AgentIdentity signer, Map<String, Object> document, Instant now) {
        Map<String, Object> prepared = Multikey.ask(map("op", "prepare", "document", document,
                "verificationMethod", AgentIdentity.signerMethod(signer.did()),
                "created", ProtocolTime.formatProtocolTime(now)));
        Map<String, Object> attached = Multikey.ask(map("op", "attach", "proof", prepared.get("proof"),
                "signature", signature(signer, prepared.get("signingInput"))));
        Map<String, Object> signed = new LinkedHashMap<>(document);
        signed.put("proof", attached.get("proof"));
        return signed;
    }

    /**
     * {@code document} with the Ed25519 proof of the signer, and its ML-DSA proof too when {@code postQuantum}
     * is true. A signer with no ML-DSA key is refused then.
     */
    static Map<String, Object> withProofs(AgentIdentity signer, Map<String, Object> document, Instant now,
            boolean postQuantum) {
        if (!postQuantum) return withProof(signer, document, now);
        String secret = signer.mldsaSecretKeyB64();
        String mldsaPublic = signer.mldsaPublicKeyB64();
        if (secret == null || mldsaPublic == null) {
            throw new Vouch.VouchException(signer.did() + " holds no post-quantum key, so it cannot sign with one. "
                    + "Give it an ML-DSA key, or sign with postQuantum false");
        }
        Map<String, Object> prepared = Multikey.ask(map("op", "prepare", "document", document,
                "verificationMethod", AgentIdentity.signerMethod(signer.did()),
                "created", ProtocolTime.formatProtocolTime(now)));
        Map<String, Object> credential = new LinkedHashMap<>(document);
        credential.put("proof", prepared.get("proof"));
        return JsonReader.objectStrict(VouchRobotics.call("finish", GuardNative.write(map(
                "credential", credential, "publicKey", signer.publicKeyB64(),
                "signature", signature(signer, prepared.get("signingInput")),
                "mldsaSecretKey", secret, "mldsaPublicKey", mldsaPublic))));
    }

    /** The credential of a rule that answered {@code prepared} and {@code signingInput}. */
    static Map<String, Object> attach(AgentIdentity signer, Map<String, Object> step) {
        return attach(signer, step, false);
    }

    /**
     * {@link #attach(AgentIdentity, Map)}, and with {@code withMldsa} the signer's ML-DSA proof beside the
     * Ed25519 one when it holds an ML-DSA key: the governor's records, checked under the default rule that
     * both proofs are there.
     */
    static Map<String, Object> attach(AgentIdentity signer, Map<String, Object> step, boolean withMldsa) {
        Map<String, Object> request = map("fn", "attach",
                "prepared", step.get("prepared"), "publicKey", signer.publicKeyB64(),
                "signature", signature(signer, step.get("signingInput")));
        String secret = signer.mldsaSecretKeyB64();
        String mldsaPublic = signer.mldsaPublicKeyB64();
        if (withMldsa && secret != null && mldsaPublic != null) {
            request.put("mldsaSecretKey", secret);
            request.put("mldsaPublicKey", mldsaPublic);
        }
        Map<String, Object> answer = AgentIdentity.coreRule(GuardNative.write(request));
        if (!(answer.get("credential") instanceof Map)) {
            throw new Vouch.VouchException("the signature was refused: " + answer.get("refusal"));
        }
        return GuardNative.object(answer.get("credential"));
    }

    static List<Object> list(Object value) {
        if (value == null) return Collections.emptyList();
        return array(value);
    }

    /** A member that must be a list. */
    static List<Object> array(Object value) {
        if (!(value instanceof List)) throw noStep();
        return new ArrayList<Object>((List<?>) value);
    }
}
