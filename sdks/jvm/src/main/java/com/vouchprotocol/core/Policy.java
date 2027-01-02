package com.vouchprotocol.core;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The policy a {@link Guard} decides by: who may call, and what each caller
 * may do. It is the same {@code vouch-policy.json} that every Vouch Protocol
 * SDK reads, with the same checks and the same messages. Nothing is allowed
 * unless a rule allows it.
 *
 * <pre>
 *   Guard gate = new Guard(Policy.load());
 * </pre>
 *
 * To write the rules in code instead, see {@link Rules}.
 */
public final class Policy {

    private final String text;
    private final Map<String, Object> filled;
    private final String source;
    private final Path file;
    private final GuardNative.Core core;

    private Policy(Map<String, Object> answer, String source, Path file, GuardNative.Core core) {
        this.text = JsonReader.string(answer, "text");
        Object policy = answer.get("policy");
        if (text == null || !(policy instanceof Map)) {
            throw new PolicyException(source + ": the Vouch Protocol library gave no usable answer (no policy)");
        }
        this.filled = GuardNative.object(policy);
        this.source = source;
        this.file = file;
        this.core = core;
    }

    /**
     * Load the policy file: the one VOUCH_POLICY names, else
     * {@code vouch-policy.json} in the working directory.
     *
     * @return the policy
     * @throws PolicyException when there is none, or it cannot be used
     */
    public static Policy load() {
        return load(PolicyFile.find(System::getenv));
    }

    /**
     * Load a policy file. It must be a regular file of at most 1 MiB that only
     * its owner can change.
     *
     * @param file the file's name
     * @return the policy
     * @throws PolicyException when the file cannot be read, or the policy cannot be used
     */
    public static Policy load(String file) {
        return load(file, GuardNative.CORE);
    }

    /**
     * Load a policy file.
     *
     * @param file the file
     * @return the policy
     * @throws PolicyException when the file cannot be read, or the policy cannot be used
     * @see #load(String)
     */
    public static Policy load(Path file) {
        return load(file.toString());
    }

    static Policy load(String file, GuardNative.Core core) {
        String name = file.toLowerCase(Locale.ROOT);
        if (name.endsWith(".yaml") || name.endsWith(".yml")) {
            throw new PolicyException(file + ": the Java SDK reads a policy as JSON only. Write it as " + PolicyFile.DEFAULT_NAME);
        }
        return fromBytes(PolicyFile.readPolicy(file), file, Paths.get(file).toAbsolutePath(), core);
    }

    /**
     * Read a policy from its JSON text, for a policy that is not in a file.
     *
     * @param json what the file would hold
     * @return the policy
     * @throws PolicyException when the policy cannot be used
     */
    public static Policy fromJson(String json) {
        return fromJson(json, GuardNative.CORE);
    }

    static Policy fromJson(String json, GuardNative.Core core) {
        String source = "<memory>";
        if (!JsonReader.wholeText(json)) {
            throw new PolicyException(source + ": not valid JSON (not UTF-8 text)");
        }
        return fromBytes(json.getBytes(StandardCharsets.UTF_8), source, null, core);
    }

    private static Policy fromBytes(byte[] raw, String source, Path file, GuardNative.Core core) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("textB64", Base64.getEncoder().encodeToString(raw));
        return read(request, source, file, core, System.getenv("VOUCH_REPLAY_STORE"));
    }

    /** The core reads and checks {@code request}, which holds the policy's text or its document. */
    static Policy read(Map<String, Object> request, String source, Path file, GuardNative.Core core, String replayStoreEnv) {
        request.put("fn", "load");
        request.put("source", source);
        request.put("replayStoreEnv", replayStoreEnv);
        return new Policy(GuardNative.askOrFail(core::policyRules, request, source), source, file, core);
    }

    /**
     * Ask the rules alone whether a caller may do something. It checks no
     * credential, so it never says that a call may run: only a {@link Guard}
     * says that.
     *
     * @param did the caller
     * @param action the action
     * @param target the target
     * @param resource the resource
     * @param chain the DIDs of the caller's delegation chain, root first; empty when it has none, null when it is not known
     * @return what the rules say
     */
    public RuleDecision checkRules(String did, String action, String target, String resource, List<String> chain) {
        try {
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("fn", "check");
            request.put("policy", text);
            request.put("did", did);
            request.put("action", action);
            request.put("target", target);
            request.put("resource", resource);
            request.put("chain", chain);
            return new RuleDecision(GuardNative.ask(core::policyRules, request));
        } catch (RuntimeException | LinkageError e) {
            return new RuleDecision(Map.of("allow", false, "reason", GuardReason.MALFORMED_RULES));
        }
    }

    /** What the rules alone say about one call. */
    public static final class RuleDecision {
        private final boolean allow;
        private final String reason;
        private final String ruleId;
        private final String tier;

        private RuleDecision(Map<String, Object> answer) {
            this.allow = Boolean.TRUE.equals(answer.get("allow"));
            this.reason = JsonReader.string(answer, "reason");
            this.ruleId = JsonReader.string(answer, "ruleId");
            this.tier = JsonReader.string(answer, "tier");
        }

        /**
         * Whether a rule allows it.
         *
         * @return true when one does
         */
        public boolean allow() {
            return allow;
        }

        /**
         * Why.
         *
         * @return {@code allowed}, or the reason for the refusal
         */
        public String reason() {
            return reason;
        }

        /**
         * The rule that allows it.
         *
         * @return its id, or null when it has none
         */
        public String ruleId() {
            return ruleId;
        }

        /**
         * The tier the rule sets.
         *
         * @return the tier, or null when it sets none
         */
        public String tier() {
            return tier;
        }
    }

    /**
     * The policy with every default filled in. It is a policy document too.
     *
     * @return JSON text
     */
    public String toJson() {
        return GuardNative.write(filled);
    }

    /**
     * The name callers sign for.
     *
     * @return the policy's target, or null when it names none
     */
    public String target() {
        return JsonReader.string(filled, "target");
    }

    /**
     * Where the policy came from.
     *
     * @return the file's name, or a text in angle brackets for a policy made in code
     */
    public String source() {
        return source;
    }

    /** The text the core decides by. It was read once, when the policy was loaded. */
    String text() {
        return text;
    }

    Path file() {
        return file;
    }

    GuardNative.Core core() {
        return core;
    }

    /** The policy with its defaults filled in, as the core gave it. */
    Map<String, Object> filled() {
        return filled;
    }

    /** {@code trust.roots}. */
    List<String> trustedRoot() {
        Object roots = JsonReader.member(filled.get("trust"), "roots");
        return roots == null ? Collections.emptyList() : GuardNative.texts(roots);
    }

    /** What the policy calls its revoked list, or null. */
    String revokedList() {
        return JsonReader.string(filled.get("checks"), "revokedList");
    }

    /** {@code credential.clockSkew}, in seconds. */
    long clockSkewSeconds() {
        return seconds(JsonReader.string(filled.get("credential"), "clockSkew"));
    }

    /** {@code network.fetchBudget}: how long one call may fetch, in seconds. */
    long fetchBudget() {
        return seconds(JsonReader.string(filled.get("network"), "fetchBudget"));
    }

    private static long seconds(String budget) {
        if (budget == null || !budget.matches("[0-9]{1,9}[smhd]")) {
            return 0; // not a time, so nothing is fetched
        }
        long count = Long.parseLong(budget.substring(0, budget.length() - 1));
        char unit = budget.charAt(budget.length() - 1);
        return count * (unit == 's' ? 1 : unit == 'm' ? 60 : unit == 'h' ? 3600 : 86400);
    }

    /** {@code network.replayStore}: "memory", or the address of a shared store. */
    String replayStore() {
        return JsonReader.string(filled.get("network"), "replayStore");
    }
}
