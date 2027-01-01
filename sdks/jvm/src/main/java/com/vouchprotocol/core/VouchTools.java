package com.vouchprotocol.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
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
    private static final java.util.logging.Logger LOGGER = java.util.logging.Logger.getLogger("vouch.guard");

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
        private Boolean postQuantum;
        private Guard guard;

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
         * invoice_id, query and table that is not null, else the function's name. It is not used under a
         * job card: a call there signs the hash of its own arguments.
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

        /**
         * The grant or grant chain to sign under, as JSON. Left out, it is the one the agent holds (a
         * helper's), else the one VOUCH_GRANT names. A call the job card does not allow does not run.
         */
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
         * or one whose key is held elsewhere, must. Left out, so does a call
         * under a job card by an agent {@code helper} made.
         */
        public SignToolsOptions postQuantum(boolean value) {
            postQuantum = value;
            return this;
        }

        /**
         * A guard that checks each call under a job card right here, after it is signed and before the
         * function runs, so the card's limits hold for a function in this process. Leave it out when a
         * server with its own guard checks the call: it would be counted twice. New in 5.1.0.
         */
        public SignToolsOptions guard(Guard value) {
            guard = value;
            return this;
        }

        private SignToolsOptions copy() {
            SignToolsOptions same = new SignToolsOptions();
            same.target = target;
            same.resource = resource;
            same.amount = amount;
            same.parentCredential = parentCredential;
            same.validSeconds = validSeconds;
            same.onSigned = onSigned;
            same.postQuantum = postQuantum;
            same.guard = guard;
            return same;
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
        // A copy, so that setting the same options for another agent later changes nothing here.
        SignToolsOptions opts = options == null ? new SignToolsOptions() : options.copy();
        Map<String, Function<String, String>> signed = new LinkedHashMap<>();
        tools.forEach((name, run) -> {
            if (name == null || name.isEmpty() || run == null) {
                throw new IllegalArgumentException("signTools cannot sign '" + name + "': it needs a name and a function");
            }
            Object tool = new Object();
            signed.put(name, arguments -> run(agent, name, run, opts, arguments, tool));
        });
        return signed;
    }

    private static String run(AgentIdentity agent, String name, BiFunction<String, String, String> run,
            SignToolsOptions options, String arguments, Object tool) {
        String cannot = name + " was not run: ";
        try {
            VouchCalls.checkArguments(arguments);
        } catch (IllegalArgumentException e) {
            throw new SigningRefusedException(cannot + "an argument has no JSON form (" + e.getMessage() + ")");
        }
        AgentIdentity.GrantUnder grant;
        Map<String, Object> answer;
        try {
            grant = agent.grantUnder(options.parentCredential);
            Map<String, Object> ask = VouchCalls.request("fn", "functionCall", "name", name, "target",
                    options.target, "resource", options.resource, "amount", options.amount, "parentCredential",
                    grant.parent, "grantFromEnvironment", grant.fromEnvironment, "validSeconds",
                    options.validSeconds == null ? null : (long) options.validSeconds);
            ask.put("postQuantum", options.postQuantum);
            ask.put("helper", agent.isHelper);
            ask.put("guard", options.guard != null);
            answer = AgentIdentity.coreRule(VouchCalls.splice(ask, "arguments", arguments));
        } catch (AgentIdentity.AgentIdentityException e) {
            throw new SigningRefusedException(cannot + e.getMessage());
        }
        if (answer.get("refusal") != null) throw new SigningRefusedException((String) answer.get("refusal"));
        String sent = GuardNative.write(answer.get("arguments"));
        CheckedCall call = null;
        String passed = null;
        if (options.guard != null) {
            // How long the credential lasts does not make it another call.
            Map<String, Object> same = new LinkedHashMap<>();
            ((Map<?, ?>) answer.get("sign")).forEach((key, value) -> same.put((String) key, value));
            same.remove("validSeconds");
            call = new CheckedCall(agent.did() + GuardNative.write(grant.parent) + GuardNative.write(same),
                    CHECKED.get());
            passed = call.handedOver(tool);
        }
        boolean counted = passed != null;
        String credential;
        try {
            credential = counted ? passed : VouchCalls.sign(agent, answer.get("sign"), options.parentCredential,
                    VouchCalls.postQuantum(answer));
        } catch (AgentIdentity.AgentIdentityException e) {
            throw new SigningRefusedException(cannot + "it cannot be signed" + grant.words + " (" + e.getMessage() + ")");
        }
        if (options.onSigned != null && !counted) options.onSigned.accept(credential, name);
        if (call != null && !call.went.guards.contains(options.guard)) {
            String[] passes = Heartbeats.passesFor(agent, credential);
            Guard.CheckCallOptions came = new Guard.CheckCallOptions().livePass(passes[0]).sessionProof(passes[1]);
            Decision decision = options.guard.checkCall("{\"action\":" + GuardNative.write(name)
                    + ",\"arguments\":" + sent + ",\"credential\":" + credential + "}", came, call.went.guards);
            if (!decision.allowed()) {
                String detail = decision.detail() == null ? "" : " (" + decision.detail() + ")";
                String still = counted ? ". Another guard let it through first, so the call still counts" : "";
                call.went.refused = new SigningRefusedException(
                        cannot + "the guard refused it: " + decision.reason() + detail + still);
                throw call.went.refused;
            }
        }
        if (call == null) return run.apply(sent, credential);
        call.went.tools.add(tool);
        call.went.guards.add(options.guard);
        call.credential.set(credential);
        CHECKED.set(call);
        try {
            String result = run.apply(sent, credential);
            // A function that a guard inside it refused this call gives no answer.
            if (call.went.refused != null) throw call.went.refused;
            return result;
        } catch (RuntimeException e) {
            // The function around this one, which counted the call, says it. A refusal says it itself.
            if (counted || e == call.went.refused) throw e;
            String said = (String) answer.get("counted");
            e.addSuppressed(new IllegalStateException(said));
            LOGGER.warning("Vouch Protocol: " + said);
            throw e;
        } finally {
            call.credential.set(null);
            if (call.outer == null) {
                CHECKED.remove();
            } else {
                CHECKED.set(call.outer);
            }
        }
    }

    private static final ThreadLocal<CheckedCall> CHECKED = new ThreadLocal<>();

    // What one call went through so far, on its own thread: the signed functions, the guards that
    // let it through, and the refusal of one that did not.
    private static final class Passage {
        private final List<Object> tools = new ArrayList<>();
        private final List<Guard> guards = new ArrayList<>();
        private SigningRefusedException refused;
    }

    // A call that a guard here let through and counted, while its function runs. Another signed
    // function inside it that makes the same call is that call: it runs with the same credential, a
    // guard that checked it is not asked again, and another guard checks it without counting it twice
    // in the same store. It is good for one call, so a second one counts, and so does a function that
    // calls itself.
    private static final class CheckedCall {
        private Passage went = new Passage();
        private final String call;
        private final CheckedCall outer;
        private final java.util.concurrent.atomic.AtomicReference<String> credential =
                new java.util.concurrent.atomic.AtomicReference<>();

        CheckedCall(String call, CheckedCall outer) {
            this.call = call;
            this.outer = outer;
        }

        // The credential of this call when another signed function around this one had it checked and counted.
        String handedOver(Object tool) {
            for (CheckedCall each = outer; each != null; each = each.outer) {
                if (!each.call.equals(call) || each.went.tools.contains(tool)) continue;
                String passed = each.credential.getAndSet(null);
                if (passed == null) continue;
                went = each.went;
                return passed;
            }
            return null;
        }
    }
}
