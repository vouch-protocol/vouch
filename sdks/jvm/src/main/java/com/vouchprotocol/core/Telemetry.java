package com.vouchprotocol.core;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * Trace spans for signing and checking, for your own tracer. Off by default. The
 * names and fields are those of the Python SDK. A guard gives its own spans to
 * {@code Guard.Options.onSpan}.
 */
public final class Telemetry {
    private static volatile Consumer<Map<String, Object>> hook;

    private Telemetry() {}

    /**
     * Give each span of a {@link AgentIdentity} sign, delegate or verify, and of a
     * {@link LivePass} check, in this process to {@code onSpan}: {@code name}, {@code attributes} and {@code events}. A span
     * never changes a result.
     *
     * @param onSpan your tracer
     */
    public static void enable(Consumer<Map<String, Object>> onSpan) {
        hook = onSpan;
    }

    /** Turn the spans off again. */
    public static void disable() {
        hook = null;
    }

    static boolean enabled() {
        return hook != null;
    }

    /**
     * The span of a signing, or of a grant when the intent has a delegatee. A
     * null credential is a refused signing: no text the caller chose goes on it.
     */
    static void signed(String did, Map<String, Object> intent, String credential) {
        if (!enabled()) {
            return;
        }
        Map<String, Object> said = new LinkedHashMap<>();
        if (intent.get("action") != null) {
            said.put("action", credential == null ? "<action>" : intent.get("action"));
        }
        if (intent.get("delegatee") != null) {
            // An agent's line holds its keys after the =: a span shows the DID.
            said.put("delegatee",
                    credential == null ? "<did>" : String.valueOf(intent.get("delegatee")).split("=", 2)[0]);
        }
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("fn", "span");
        request.put("kind", "sign");
        request.put("did", did);
        request.put("intent", said);
        if (credential != null) {
            // Under VOUCH_GRANT the answer is the whole chain: the new grant is its last link.
            request.put("credential", credential.startsWith("[") ? lastLink(credential) : credential);
        }
        emit(request);
    }

    private static Object lastLink(String chain) {
        try {
            List<?> links = (List<?>) JsonReader.parse(chain);
            return links.get(links.size() - 1);
        } catch (RuntimeException e) {
            return chain;
        }
    }

    /** The span of a live pass check, with the live pass as its text. */
    static void livePassChecked(boolean ok, String reason, String livePass) {
        if (!enabled()) {
            return;
        }
        Map<String, Object> decision = new LinkedHashMap<>();
        decision.put("ok", ok);
        decision.put("reason", reason);
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("fn", "span");
        request.put("kind", "live_pass.verify");
        request.put("decision", decision);
        request.put("livePass", livePass);
        emit(request);
    }

    static void verified(boolean valid, String reason, Object passport, String credential) {
        if (!enabled()) {
            return;
        }
        Map<String, Object> decision = new LinkedHashMap<>();
        decision.put("valid", valid);
        decision.put("reason", reason);
        decision.put("passport", passport);
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("fn", "span");
        request.put("kind", "verify");
        request.put("decision", decision);
        request.put("credential", credential);
        emit(request);
    }

    private static void emit(Map<String, Object> request) {
        Consumer<Map<String, Object>> to = hook;
        if (to == null) {
            return;
        }
        try {
            to.accept(GuardNative.ask(GuardNative.CORE::guardRules, request));
        } catch (RuntimeException e) {
            // A span, and a tracer that fails, change nothing.
        }
    }
}
