package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;
import java.util.function.Function;

/**
 * The governor of one task (new in the next release). A governor decides what a
 * worker agent may do for one request, and hands it grants that hold only that:
 * these tools, these arguments, this many calls. The pieces, in order:
 *
 * <ol>
 *   <li>{@link InputLevels} says which parts of a request may be acted on.</li>
 *   <li>{@link #compileTask} turns the task policy into signed grants.</li>
 *   <li>The worker signs each call with {@link #signGovernedCall}.</li>
 *   <li>The tool checks it with {@link TaskGrantGuard#check}.</li>
 *   <li>The governor records what it decided ({@link #buildDecisionRecord}).</li>
 * </ol>
 *
 * {@link IssuingEpochs} ends a worker's tasks at once. Records and credentials
 * are JSON text. Anything that cannot be decided is thrown, which means refuse.
 */
public final class Governor {
    private Governor() {}

    // -- the owner's and a peer's side ------------------------------------------

    private static Policy policy(Map<String, Object> request) {
        return Policy.fromJson(GuardNative.write(LimitRules.ask(request).get("policy")));
    }

    /**
     * The policy of the governor's guard for {@link InputLevels}: the owner is
     * the root, and others speak only under the owner's grant. A credential needs both proofs, Ed25519
     * and ML-DSA.
     *
     * @param maxLifetime such as {@code "1h"}, or null
     * @param keysJson keys pinned by DID, as {@code trust.keys}: {@code {did: {"ed25519": ..., "mldsa": ...}}},
     *     each a Multikey, or null. A did:key names only its Ed25519 key, so the guard finds a did:key's
     *     ML-DSA key here.
     */
    public static Policy inputPolicy(String ownerDid, String governorDid, String maxLifetime, String keysJson) {
        return policy(LimitRules.request("fn", "governor.request", "kind", "inputPolicy", "owner", ownerDid,
                "governor", governorDid, "maxLifetime", maxLifetime, "keys", pins(keysJson)));
    }

    /**
     * The policy of a tool's guard. A credential needs both proofs, Ed25519 and ML-DSA.
     *
     * @param ownerDid the owner
     * @param target the tool server's name
     * @param tools each tool's tier: {@code routine}, {@code sensitive} or {@code critical}
     * @param keysJson keys pinned by DID, as in {@link #inputPolicy}, or null
     */
    public static Policy toolPolicy(String ownerDid, String target, Map<String, String> tools, String keysJson) {
        return policy(LimitRules.request("fn", "governor.request", "kind", "toolPolicy", "owner", ownerDid,
                "target", target, "tools", tools, "keys", pins(keysJson)));
    }

    private static Map<String, Object> pins(String keysJson) {
        return keysJson == null ? null : JsonReader.objectStrict(keysJson);
    }

    private static String hashed(Object content, String member) {
        return LimitRules.text(LimitRules.ask(
                map("fn", "governor.request", "kind", "hash", "content", content)).get(member));
    }

    /** The SHA-256, in hex, of a request's content: text, a map or a list. */
    public static String contentHash(Object content) {
        return hashed(content, "sha256");
    }

    /** The resource that a credential for this content names. */
    public static String inputResource(Object content) {
        return hashed(content, "resource");
    }

    private static String signedRequest(String kind, AgentIdentity signer, Instant now, Map<String, Object> members,
            String... nameAndJson) {
        Map<String, Object> request = LimitRules.request("fn", "governor.request", "kind", kind,
                "did", signer.did(), "now", LimitRules.time(now == null ? Instant.now() : now));
        request.putAll(members);
        return GuardNative.write(LimitRules.attach(signer,
                LimitRules.askText(LimitRules.with(request, nameAndJson)), true));
    }

    /**
     * The owner's credential for a request.
     *
     * @param content the request: text, a map or a list
     * @param now the time, or null for now
     */
    public static String signOwnerRequest(AgentIdentity owner, Object content, String governorDid, long validSeconds,
            Instant now) {
        return signedRequest("ownerRequest", owner, now,
                LimitRules.request("content", content, "governor", governorDid, "validSeconds", validSeconds));
    }

    /** The owner's grant that lets a peer speak to the governor in these scopes. */
    public static String peerGrant(AgentIdentity owner, String peerDid, List<String> scopes, String governorDid,
            long validSeconds, Instant now) {
        return signedRequest("peerGrant", owner, now, LimitRules.request("peer", peerDid, "scopes", scopes,
                "governor", governorDid, "validSeconds", validSeconds));
    }

    /**
     * A peer's credential for one message, under its grant, saying what it read.
     *
     * @param anchors a JSON array of what the message rests on
     * @param grant the grant from {@link #peerGrant}, or null
     */
    public static String signPeerMessage(AgentIdentity peer, Object content, String scope, String governorDid,
            String anchors, String grant, long validSeconds, Instant now) {
        return signedRequest("peerMessage", peer, now, LimitRules.request("content", content, "scope", scope,
                "governor", governorDid, "validSeconds", validSeconds, "grant", grant),
                "anchors", array(anchors));
    }

    private static String array(String text) {
        if (!(JsonReader.parseStrict(text) instanceof List)) {
            throw new IllegalArgumentException("expected a JSON array");
        }
        return text;
    }

    // -- compiling a task ----------------------------------------------------------

    /** What {@link #compileTask} is given. */
    public static final class TaskRequest {
        private final String tools;
        private final String assignment;
        private final String standing;
        private final String workerDid;
        private final String target;
        private Long validSeconds;
        private Long workerEpoch;
        private Instant now;

        /**
         * A task to compile.
         *
         * @param tools what your policy compiler returned, a JSON object
         * @param assignment what {@link InputLevels#assign} said
         * @param standing the grant, or grant chain, that the governor holds
         * @param workerDid the worker
         * @param target the tool server's name
         */
        public TaskRequest(String tools, String assignment, String standing, String workerDid, String target) {
            this.tools = tools;
            this.assignment = assignment;
            this.standing = standing;
            this.workerDid = workerDid;
            this.target = target;
        }

        /** How long the grants last. Left out: two minutes. */
        public TaskRequest validSeconds(long validSeconds) {
            this.validSeconds = validSeconds;
            return this;
        }

        /** The worker's epoch from {@link IssuingEpochs}. */
        public TaskRequest workerEpoch(long workerEpoch) {
            this.workerEpoch = workerEpoch;
            return this;
        }

        /** When. Left out: now. */
        public TaskRequest now(Instant now) {
            this.now = now;
            return this;
        }
    }

    /** Check a task policy against the levels of its request, and sign a grant for each tool. */
    public static TaskPlan compileTask(AgentIdentity governor, TaskRequest task) {
        Object standing = JsonReader.parseStrict(task.standing);
        Map<String, Object> request = LimitRules.request("fn", "governor.compile", "standing", task.standing,
                "governor", governor.did(), "worker", task.workerDid, "target", task.target,
                "now", LimitRules.time(task.now == null ? Instant.now() : task.now),
                "validSeconds", task.validSeconds, "workerEpoch", task.workerEpoch);
        Map<String, Object> out = LimitRules.askText(LimitRules.with(request,
                "tools", LimitRules.object(task.tools, "tools"),
                "assignment", LimitRules.object(task.assignment, "assignment")));
        Map<String, String> grants = new LinkedHashMap<>();
        for (Map.Entry<String, Object> grant : GuardNative.object(out.get("grants")).entrySet()) {
            // The chain the worker signs under: the standing chain, then this grant.
            Map<String, Object> signed = LimitRules.attach(governor, GuardNative.object(grant.getValue()), true);
            grants.put(grant.getKey(), GuardNative.write(LimitRules.grantChain(standing, signed)));
        }
        return new TaskPlan(grants, LimitRules.json(out.get("sources")), LimitRules.text(out.get("policyHash")),
                (long) LimitRules.number(out.get("validSeconds")));
    }

    // -- the worker's side ----------------------------------------------------------

    /** What {@link #signGovernedCall} can also say. */
    public static final class CallOptions {
        private BiFunction<String, String, String> escrow;
        private Long validSeconds;
        private Instant now;

        /**
         * Seals the reason before the call is signed, as a critical tool needs.
         * It is given the agent's DID and the digest of the reason, and gives
         * back the escrow's receipt as JSON text.
         */
        public CallOptions escrow(BiFunction<String, String, String> escrow) {
            this.escrow = escrow;
            return this;
        }

        /** How long the call lasts. Left out: 60 seconds. */
        public CallOptions validSeconds(long validSeconds) {
            this.validSeconds = validSeconds;
            return this;
        }

        /** When. Left out: now. */
        public CallOptions now(Instant now) {
            this.now = now;
            return this;
        }
    }

    /** A signed call and its Reasoned Action Proof. */
    public static final class GovernedCall {
        private final String credential;
        private final String reasonedAction;

        private GovernedCall(String credential, String reasonedAction) {
            this.credential = credential;
            this.reasonedAction = reasonedAction;
        }

        /** The credential to send with the call. */
        public String credential() {
            return credential;
        }

        /** The signed reason. */
        public String reasonedAction() {
            return reasonedAction;
        }
    }

    /**
     * The worker signs one call under the grant chain issued for the tool.
     *
     * @param arguments the JSON text of the tool's arguments
     * @param anchors a JSON array of why
     * @param options the rest, or null
     */
    public static GovernedCall signGovernedCall(AgentIdentity worker, String grant, String tool, String arguments,
            String target, String anchors, CallOptions options) {
        CallOptions o = options == null ? new CallOptions() : options;
        Instant now = o.now == null ? Instant.now() : o.now;
        Map<String, Object> request = LimitRules.request("fn", "governor.prepareCall", "grant", grant,
                "tool", tool, "arguments", arguments, "target", target, "did", worker.did(),
                "now", LimitRules.time(now), "validSeconds", o.validSeconds,
                "sealed", o.escrow == null ? null : true);
        String why = array(anchors);
        Map<String, Object> step = LimitRules.askText(LimitRules.with(request, "anchors", why));
        if ("seal".equals(step.get("next"))) {
            if (o.escrow == null) throw LimitRules.noStep();
            String receipt = o.escrow.apply(LimitRules.text(step.get("agentDid")),
                    LimitRules.text(step.get("committedDigest")));
            if (receipt == null) throw new Vouch.VouchException("the escrow did not seal the reason");
            request.put("escrowReceipt", receipt);
            request.put("signNow", LimitRules.time(o.now == null ? Instant.now() : o.now));
            step = LimitRules.askText(LimitRules.with(request, "anchors", why));
        }
        return new GovernedCall(GuardNative.write(LimitRules.attach(worker, step, true)),
                GuardNative.write(LimitRules.attach(worker, GuardNative.object(step.get("reasonedAction")), true)));
    }

    // -- ending a worker's authority ---------------------------------------------------

    /**
     * A {@code publish} function for tools this program can call: every tool
     * gets the state, and the answer is the epoch each one holds.
     */
    public static Function<String, List<Long>> publishTo(AuthorityEpochs... tools) {
        List<AuthorityEpochs> all = List.of(tools);
        if (all.isEmpty()) {
            throw new IllegalArgumentException("publishTo needs at least one tool");
        }
        return state -> {
            List<Long> held = new ArrayList<>();
            RuntimeException failed = null;
            // Every tool gets it, even when an earlier one did not take it.
            for (AuthorityEpochs tool : all) {
                try {
                    held.add(tool.publish(state));
                } catch (RuntimeException e) {
                    failed = e;
                }
            }
            if (failed != null) throw failed;
            return held;
        };
    }

    // -- the decision record -------------------------------------------------------

    /** The members of one decision record. */
    public static final class DecisionRecord {
        private final String assignment;
        private final String requestId;
        private final String governorDid;
        private final String verdict;
        private List<String> reasons;
        private String tools;
        private String argumentSources;
        private Map<String, String> grants;
        private String weightsDigest;
        private String configHash;
        private Map<String, Double> checks;
        private Instant timestamp;

        /**
         * A record of one decision.
         *
         * @param assignment what {@link InputLevels#assign} said
         * @param requestId the request
         * @param governorDid who decided
         * @param verdict {@code allow} or {@code deny}
         */
        public DecisionRecord(String assignment, String requestId, String governorDid, String verdict) {
            this.assignment = assignment;
            this.requestId = requestId;
            this.governorDid = governorDid;
            this.verdict = verdict;
        }

        /** Why. */
        public DecisionRecord reasons(List<String> reasons) {
            this.reasons = reasons;
            return this;
        }

        /** The compiled task policy, a JSON object. */
        public DecisionRecord tools(String tools) {
            this.tools = tools;
            return this;
        }

        /** {@link TaskPlan#sources}. */
        public DecisionRecord argumentSources(String argumentSources) {
            this.argumentSources = argumentSources;
            return this;
        }

        /** {@link TaskPlan#grants}. An {@code allow} needs them. */
        public DecisionRecord grants(Map<String, String> grants) {
            this.grants = grants;
            return this;
        }

        /** The digest of the governor's model weights. */
        public DecisionRecord weightsDigest(String weightsDigest) {
            this.weightsDigest = weightsDigest;
            return this;
        }

        /** The hash of the governor's configuration. */
        public DecisionRecord configHash(String configHash) {
            this.configHash = configHash;
            return this;
        }

        /** The governor's own results, names to numbers. */
        public DecisionRecord checks(Map<String, Double> checks) {
            this.checks = checks;
            return this;
        }

        /** When. Left out: now. */
        public DecisionRecord timestamp(Instant timestamp) {
            this.timestamp = timestamp;
            return this;
        }
    }

    /** The unsigned record of one decision. */
    public static String buildDecisionRecord(DecisionRecord r) {
        String grants = null;
        if (r.grants != null) {
            StringBuilder out = new StringBuilder("{");
            r.grants.forEach((tool, chain) -> {
                if (out.length() > 1) out.append(',');
                out.append(GuardNative.write(tool)).append(':').append(array(chain));
            });
            grants = out.append('}').toString();
        }
        Map<String, Object> request = LimitRules.request("fn", "governor.record", "requestId", r.requestId,
                "governor", r.governorDid, "verdict", r.verdict, "reasons", r.reasons,
                "weightsDigest", r.weightsDigest, "configHash", r.configHash, "checks", r.checks,
                "now", LimitRules.time(r.timestamp == null ? Instant.now() : r.timestamp));
        return LimitRules.json(LimitRules.askText(LimitRules.with(request,
                "assignment", LimitRules.object(r.assignment, "assignment"),
                "tools", r.tools == null ? null : LimitRules.object(r.tools, "tools"),
                "argumentSources", r.argumentSources == null ? null
                        : LimitRules.object(r.argumentSources, "argumentSources"),
                "grants", grants)).get("record"));
    }

    /** The record with the governor's proof. */
    public static String signDecisionRecord(String record, AgentIdentity governor) {
        Map<String, Object> read = JsonReader.objectStrict(record);
        if (read.containsKey("proof")) {
            throw new IllegalArgumentException("the record is signed already");
        }
        if (!governor.did().equals(read.get("governor"))) {
            throw new IllegalArgumentException("the signer is not the record's governor");
        }
        return GuardNative.write(LimitRules.withProof(governor, read, Instant.now()));
    }

    /** Whether a signed record holds, and if not, why. */
    public static final class DecisionCheck {
        private final boolean ok;
        private final String reason;

        private DecisionCheck(boolean ok, String reason) {
            this.ok = ok;
            this.reason = reason;
        }

        /** Whether it is well formed and signed by the governor. */
        public boolean ok() {
            return ok;
        }

        /** Why not, or null. */
        public String reason() {
            return reason;
        }
    }

    /**
     * Check a signed record.
     *
     * @param publicKey the governor's key, or null to use the one a did:key names
     */
    public static DecisionCheck verifyDecisionRecord(String record, String governorDid, String publicKey) {
        Map<String, Object> answer = LimitRules.ask(LimitRules.request("fn", "governor.verifyRecord",
                "record", record, "governor", governorDid, "publicKey", publicKey));
        return new DecisionCheck(LimitRules.bool(answer.get("ok")), (String) answer.get("reason"));
    }
}
