package com.vouchprotocol.core;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.Function;

/**
 * Signed tools, checks for a set of tools, the key scan, and signing every call
 * an agent's functions make. Every method takes the request's members, with the
 * same names in every Vouch Protocol SDK.
 */
public final class VouchTools {
    private VouchTools() {}

    private static Map<String, Object> rule(String fn, Map<String, ?> members, boolean needsNow) {
        return VouchRules.tool(VouchRules.request(fn, members, needsNow));
    }

    /**
     * Sign a tool description with both keys: give the publisher's "mldsaSecretKey" and
     * "mldsaPublicKey" beside its seed, or "postQuantum": false for the Ed25519 key alone.
     */
    public static Map<String, Object> signTool(Map<String, ?> members) {
        return rule("toolSign", members, true);
    }

    /**
     * Check a signed tool. Both signatures are asked for: pin each publisher in "publishers" as
     * {DID: {"ed25519": key, "mldsa": "u" Multikey}}. "requirePostQuantum": false reads a tool
     * signed by 5.0.0.
     */
    public static Map<String, Object> checkTool(Map<String, ?> members) {
        return rule("toolCheck", members, false);
    }

    /** Check a tool a person is approving. When allowed, keep its "digest" under its "name". */
    public static Map<String, Object> approveTool(Map<String, ?> members) {
        Map<String, Object> all = new LinkedHashMap<>(members);
        all.put("approve", true);
        return rule("toolCheck", all, false);
    }

    public static Map<String, Object> toolDigest(Map<String, ?> members) {
        return rule("toolDigest", members, false);
    }

    /**
     * Whether a set of tools can read private data, take in strange text and send things out
     * ("capabilities", or a "credential": the JSON text of a credential, a grant or a grant chain).
     * Throws when the credential cannot be read in full, or names nothing.
     */
    public static Map<String, Object> analyzeTrifecta(Map<String, ?> members) {
        return rule("trifecta", members, false);
    }

    /** Find private keys in a text. The answer never holds a letter of a key. */
    public static Map<String, Object> scanText(String text) {
        return rule("scanText", VouchRules.one("text", text), false);
    }

    /** What each call is signed for. */
    public static final class SignToolsOptions {
        private String target;
        private String resource;
        private String amount;
        private String parentCredential;
        private Integer validSeconds;
        private BiConsumer<String, String> onSigned;
        private boolean postQuantum = true;

        /**
         * A template for the target. Left out, it is the grant's target, else the first of the arguments
         * target, url, endpoint, to, host and service that is text, else agent:tool-call.
         */
        public SignToolsOptions target(String value) {
            target = value;
            return this;
        }

        /**
         * A template for the resource. Left out, it is the first of the arguments resource, path, id,
         * invoice_id, query and table that is not null, else the function's name.
         */
        public SignToolsOptions resource(String value) {
            resource = value;
            return this;
        }

        /** The argument that holds what a call spends. */
        public SignToolsOptions amount(String value) {
            amount = value;
            return this;
        }

        /** The grant or grant chain to sign under, as JSON. */
        public SignToolsOptions parentCredential(String value) {
            parentCredential = value;
            return this;
        }

        public SignToolsOptions validSeconds(int value) {
            validSeconds = value;
            return this;
        }

        /**
         * Sign each call with the post-quantum keys too. Default: true. False
         * signs with the Ed25519 key alone, as an identity with no ML-DSA key,
         * or one whose key is held elsewhere, must.
         */
        public SignToolsOptions postQuantum(boolean value) {
            postQuantum = value;
            return this;
        }

        /** Called with each credential and tool name before the function runs. */
        public SignToolsOptions onSigned(BiConsumer<String, String> value) {
            onSigned = value;
            return this;
        }
    }

    /**
     * Wrap each function so that every call is signed by {@code agent} before it
     * runs. Each takes its arguments as a JSON object and the credential of the
     * call. A call that cannot be signed does not run.
     */
    public static Map<String, Function<String, String>> signTools(AgentIdentity agent,
            Map<String, BiFunction<String, String, String>> tools, SignToolsOptions options) {
        java.util.Objects.requireNonNull(agent, "agent");
        SignToolsOptions opts = options == null ? new SignToolsOptions() : options;
        Map<String, Function<String, String>> signed = new LinkedHashMap<>();
        tools.forEach((name, run) -> {
            if (name == null || name.isEmpty() || run == null) {
                throw new IllegalArgumentException("signTools cannot sign '" + name + "': it needs a name and a function");
            }
            signed.put(name, arguments -> run(agent, name, run, opts, arguments));
        });
        return signed;
    }

    private static String run(AgentIdentity agent, String name, BiFunction<String, String, String> run,
            SignToolsOptions options, String arguments) {
        String cannot = name + " was not run: ";
        try {
            VouchCalls.checkArguments(arguments);
        } catch (IllegalArgumentException e) {
            throw new SigningRefusedException(cannot + "an argument has no JSON form (" + e.getMessage() + ")");
        }
        boolean named = agent.named(options.parentCredential);
        Object parent;
        Map<String, Object> answer;
        try {
            parent = agent.grantUnder(options.parentCredential);
            Map<String, Object> ask = VouchCalls.request("fn", "functionCall", "name", name, "target",
                    options.target, "resource", options.resource, "amount", options.amount, "parentCredential",
                    parent, "grantFromEnvironment", parent != null && !named, "validSeconds",
                    options.validSeconds == null ? null : (long) options.validSeconds);
            answer = AgentIdentity.coreRule(VouchCalls.splice(ask, "arguments", arguments));
        } catch (AgentIdentity.AgentIdentityException e) {
            throw new SigningRefusedException(cannot + e.getMessage());
        }
        if (answer.get("refusal") != null) throw new SigningRefusedException((String) answer.get("refusal"));
        String under = parent == null ? "" : named ? " under the grant" : " under the grant VOUCH_GRANT names";
        String credential;
        try {
            credential = VouchCalls.sign(agent, answer.get("sign"), named ? options.parentCredential : null,
                    options.postQuantum);
        } catch (AgentIdentity.AgentIdentityException e) {
            throw new SigningRefusedException(cannot + "it cannot be signed" + under + " (" + e.getMessage() + ")");
        }
        if (options.onSigned != null) options.onSigned.accept(credential, name);
        return run.apply(GuardNative.write(answer.get("arguments")), credential);
    }
}
