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
 * {@link AgentIdentity#jobCard(String, AgentIdentity.JobCardOptions)}. Every call
 * goes through a guard ({@link Guard.Options#jobStore}), which checks it
 * against the card and counts it in one place ({@link JobStore}), so the
 * whole family shares one set of limits.
 *
 * <p>Every rule is the core's, so Java decides exactly as Python, TypeScript
 * and the other SDKs do. This class only hands JSON text to the core.
 *
 * <pre>
 *   String card = owner.jobCard("Look up 20 customers", new AgentIdentity.JobCardOptions()
 *       .to(agent.did()).tools("[{\"name\":\"crm_lookup\",\"arguments\":[\"customer_id\"]}]")
 *       .target("acme-dev").store(store).approve((screen, body) -&gt; showAndAsk(screen)));
 *   String resource = Job.callResource(cardId, "{\"customer_id\":\"C1\"}");
 * </pre>
 */
public final class Job {

    private Job() {}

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
