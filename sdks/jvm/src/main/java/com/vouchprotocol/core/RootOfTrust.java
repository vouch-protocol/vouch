package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Predicate;

/** Trust anchored in one pinned Vouch Protocol root: build the chain and walk it. */
public final class RootOfTrust {

    public static final String ACTION_ISSUE_AGENT_IDENTITY = "issueAgentIdentity";

    /** When a trust credential starts and how long it lasts. */
    public static final class BuildOptions {
        /** Null: the default for the kind of credential. */
        public Long validSeconds;
        public Instant validFrom;
        public Instant created;
        public String credentialStatusJson;
        public String credentialId;
        /**
         * Sign with the signer's ML-DSA key too. Default: true. False signs with
         * the Ed25519 key alone, as a signer with no ML-DSA key must.
         */
        public boolean postQuantum = true;
    }

    /** What a chain is checked with. */
    public static final class ChainOptions {
        public String actionCredential;
        public String rootCredential;
        public String requiredAction = ACTION_ISSUE_AGENT_IDENTITY;
        /**
         * DID to Ed25519 public key (base64): the keys you already hold. A pinned
         * key only finds a DID's key and never makes that DID trusted: a chain of
         * grants the action carries must start at the trusted root.
         */
        public Map<String, String> pinnedKeys;
        /**
         * DID to ML-DSA public key (base64), as {@link AgentIdentity#mldsaPublicKeyB64()}
         * gives it. A did:key names only its Ed25519 key, so pin each ML-DSA key
         * here.
         */
        public Map<String, String> mldsaKeys;
        /**
         * Default: true. False accepts the Ed25519 proof alone from a signer whose
         * ML-DSA key is not pinned. A proof set is still checked in full.
         */
        public boolean requirePostQuantum = true;
        public long clockSkewSeconds = 30;
        public Predicate<String> isRevoked;
        /** Where an accepted action is remembered. Null: this process's. */
        public ReplayStore replayStore;
        /** False to accept the same action credential again. */
        public boolean replay = true;
    }

    public static final class ChainResult {
        public final boolean ok;
        public final String reason;
        public final String agentDid;
        public final String issuerDid;
        public final String rootDid;
        public final String attributesJson;
        public final String actionJson;

        private ChainResult(boolean ok, String reason, String agentDid, String issuerDid, String rootDid,
                String attributesJson, String actionJson) {
            this.ok = ok;
            this.reason = reason;
            this.agentDid = agentDid;
            this.issuerDid = issuerDid;
            this.rootDid = rootDid;
            this.attributesJson = attributesJson;
            this.actionJson = actionJson;
        }
    }

    private static final MemoryReplayStore USED = new MemoryReplayStore();

    private RootOfTrust() {}

    /** A fresh did:key identity. */
    public static AgentIdentity generateDidKeyIdentity() {
        return AgentIdentity.create((String) null);
    }

    /** The root's own credential. A null scope is ["ai-agent", "robot"]. */
    public static String buildRootOfTrust(AgentIdentity root, String name, List<String> scope, BuildOptions options) {
        Map<String, Object> request = map("kind", "root", "name", name);
        if (scope != null) request.put("scope", scope);
        return build(root, request, options);
    }

    /** The root recognizes {@code issuerDid}. Null actions is ["issueAgentIdentity"]. */
    public static String buildRecognizedIssuer(
            AgentIdentity root, String issuerDid, List<String> recognizedActions, BuildOptions options) {
        Map<String, Object> request = map("kind", "recognizedIssuer", "subjectDid", issuerDid);
        if (recognizedActions != null) request.put("recognizedActions", recognizedActions);
        return build(root, request, options);
    }

    /** A recognized issuer binds an agent's DID to its attributes (a JSON object). */
    public static String buildAgentIdentityCredential(
            AgentIdentity issuer, String subjectDid, String attributesJson, BuildOptions options) {
        Object attributes = TrustNative.read(attributesJson);
        if (attributes == null) throw new Vouch.VouchException("attributes must be a non-empty dict");
        return build(issuer, map("kind", "agentIdentity", "subjectDid", subjectDid, "attributes", attributes), options);
    }

    private static Map<String, Object> ask(Map<String, Object> request) {
        return TrustNative.ask(TrustNative::root, request, Vouch.VouchException::new);
    }

    // Build the unsigned credential in the core, then sign it: both proofs, or
    // the Ed25519 proof alone with postQuantum false.
    private static String build(AgentIdentity signer, Map<String, Object> request, BuildOptions options) {
        BuildOptions o = options == null ? new BuildOptions() : options;
        request.put("op", "build");
        request.put("issuerDid", signer.did());
        request.put("credentialId", o.credentialId != null ? o.credentialId : "urn:uuid:" + UUID.randomUUID());
        request.put("validFrom", ProtocolTime.formatProtocolTime(o.validFrom != null ? o.validFrom : Instant.now()));
        if (o.validSeconds != null) request.put("validSeconds", o.validSeconds);
        if (o.credentialStatusJson != null) {
            Object status = TrustNative.read(o.credentialStatusJson);
            if (status == null) throw new Vouch.VouchException("credential_status must be a dict");
            request.put("credentialStatus", status);
        }
        Object credential = ask(request).get("credential");
        return signer.signBuilt(credential, ProtocolTime.formatProtocolTime(o.created != null ? o.created : Instant.now()),
                o.postQuantum, "set postQuantum = false in the BuildOptions");
    }

    // The ML-DSA pins as the core takes them: DID to "u..." Multikey.
    private static Map<String, Object> mldsaMultikeys(Map<String, String> keys) {
        Map<String, Object> out = map();
        if (keys == null) return out;
        for (Map.Entry<String, String> entry : keys.entrySet()) {
            out.put(entry.getKey(), Multikey.encodeMldsaPublic(Base64.getDecoder().decode(entry.getValue())));
        }
        return out;
    }

    private static ChainResult refuse(String reason) {
        return new ChainResult(false, reason, null, null, null, null, null);
    }

    private static final class Used {
        private String issuer;
        private String key;
        private double expiresAt;
        private boolean singleUse;
    }

    public static ChainResult verifyIdentityChain(
            String identityCredential, String recognizedIssuerCredential, String trustedRoot) {
        return verifyIdentityChain(identityCredential, recognizedIssuerCredential, trustedRoot, new ChainOptions());
    }

    /**
     * Verify an agent identity against one pinned Vouch Protocol root: the root
     * recognizes the issuer, the issuer names the agent, and the action (when
     * given) is the agent's own.
     */
    public static ChainResult verifyIdentityChain(
            String identityCredential, String recognizedIssuerCredential, String trustedRoot, ChainOptions options) {
        ProtocolTime.checkClockSkew(options.clockSkewSeconds);
        Map<String, Object> mldsaKeys = mldsaMultikeys(options.mldsaKeys);
        Object identity = TrustNative.read(identityCredential);
        Object recognized = TrustNative.read(recognizedIssuerCredential);
        Object root = options.rootCredential == null ? null : TrustNative.read(options.rootCredential);
        if (identity == null || recognized == null || (options.rootCredential != null && root == null)) {
            return refuse("malformed_request");
        }
        List<Object> keys = new ArrayList<>();
        Map<String, Object> revoked = map();
        Map<String, Object> request = map("op", "verifyChain", "identity", identity, "recognized", recognized,
                "trustedRoot", trustedRoot == null ? "" : trustedRoot,
                "hasAction", options.actionCredential != null, "requiredAction", options.requiredAction,
                "clockSkewSeconds", options.clockSkewSeconds, "keys", keys,
                "checkRevoked", options.isRevoked != null, "revoked", revoked,
                "requirePostQuantum", options.requirePostQuantum, "mldsaKeys", mldsaKeys);
        if (root != null) request.put("root", root);

        Used used = null;
        Object result = null;
        for (int step = 0; step < 16 && result == null; step++) {
            request.put("now", TrustNative.micros(null));
            Map<String, Object> answer = ask(request);
            if (answer.containsKey("result")) {
                result = answer.get("result");
                break;
            }
            Object question = answer.get("ask");
            String kind = JsonReader.string(question, "kind");
            if ("key".equals(kind)) {
                String did = JsonReader.string(question, "did");
                String key = options.pinnedKeys == null ? null : options.pinnedKeys.get(did);
                if (key == null) key = AgentIdentity.publicKeyForIssuer(did);
                keys.add(map("did", did, "vm", JsonReader.member(question, "vm"), "publicKey", key));
            } else if ("revoked".equals(kind) && options.isRevoked != null) {
                String which = JsonReader.string(question, "which");
                revoked.put(which, options.isRevoked.test(
                        "identity".equals(which) ? identityCredential : recognizedIssuerCredential));
            } else if ("action".equals(kind) && options.actionCredential != null) {
                String[] refusal = new String[1];
                used = decideAction(trustedRoot, options, mldsaKeys, refusal);
                // The verifier's refusal goes with the verdict, so the core can tell a
                // chain that does not start at the trusted root from a bad signature.
                request.put("action", map("valid", used != null, "issuer", used == null ? null : used.issuer,
                        "reason", refusal[0]));
            } else {
                return refuse("malformed_request");
            }
        }
        if (result == null) return refuse("malformed_request");
        if (!Boolean.TRUE.equals(JsonReader.member(result, "ok"))) {
            String reason = JsonReader.string(result, "reason");
            return refuse(reason == null ? "" : reason);
        }

        // Answering took time: a credential that ended meanwhile no longer counts.
        String over = ended(identity, recognized, root, options.clockSkewSeconds);
        if (over != null) return refuse(over);
        if (used != null && used.singleUse && options.replay) {
            ReplayStore store = options.replayStore != null ? options.replayStore : USED;
            boolean first;
            try {
                first = store.checkAndMark(used.key,
                        Instant.ofEpochSecond((long) Math.ceil(used.expiresAt)), Instant.now());
            } catch (Exception e) {
                return refuse("the replay store could not answer");
            }
            if (!first) return refuse("this credential was already used");
            over = ended(identity, recognized, root, options.clockSkewSeconds);
            if (over != null) return refuse(over);
        }
        Object attributes = JsonReader.member(result, "attributes");
        return new ChainResult(true, null, JsonReader.string(result, "agentDid"),
                JsonReader.string(result, "issuerDid"), JsonReader.string(result, "rootDid"),
                attributes == null ? null : GuardNative.write(attributes), options.actionCredential);
    }

    // The core's decision on the action credential, null when it does not verify.
    // The pinned keys only find keys. A chain of grants the action carries must
    // start at trustedRoot, never at a DID that is only pinned; an action with
    // no chain is the agent's own and needs none.
    private static Used decideAction(
            String trustedRoot, ChainOptions options, Map<String, Object> mldsaKeys, String[] refusal) {
        List<Object> roots = new ArrayList<>();
        roots.add(trustedRoot == null ? "" : trustedRoot);
        Map<String, Object> request = map("credential", options.actionCredential, "now", TrustNative.micros(null),
                "trustedRoot", roots, "chainRequiredOutsideRoots", false,
                "clockSkewSeconds", options.clockSkewSeconds, "statusLists", map(), "checkStatus", true,
                "requirePostQuantum", options.requirePostQuantum, "mldsaKeys", mldsaKeys,
                "callersByName", new ArrayList<>());
        try {
            if (options.pinnedKeys != null && !options.pinnedKeys.isEmpty()) {
                Map<String, Object> trusted = map();
                for (Map.Entry<String, String> entry : options.pinnedKeys.entrySet()) {
                    String x = Base64.getUrlEncoder().withoutPadding()
                            .encodeToString(Base64.getDecoder().decode(entry.getValue()));
                    trusted.put(entry.getKey(), GuardNative.write(map("kty", "OKP", "crv", "Ed25519", "x", x)));
                }
                request.put("trustedKeys", trusted);
            }
            Map<String, Object> answer = JsonReader.object(TrustNative.decision(GuardNative.write(request)));
            if (!TrustNative.yes(answer, "valid")) {
                Object why = answer.get("reason");
                refusal[0] = why instanceof String ? (String) why : null;
                return null;
            }
            Object replay = answer.get("replay");
            Used used = new Used();
            used.issuer = JsonReader.string(answer.get("passport"), "issuer");
            used.key = JsonReader.string(replay, "key");
            if (used.issuer == null || used.key == null) return null;
            used.expiresAt = ((Number) JsonReader.member(replay, "expiresAt")).doubleValue();
            used.singleUse = Boolean.TRUE.equals(JsonReader.member(replay, "singleUse"));
            return used;
        } catch (IllegalArgumentException | Vouch.VouchException e) {
            return null;
        }
    }

    // The core's refusal for the first credential of the chain that has ended.
    private static String ended(Object identity, Object recognized, Object root, long skew) {
        long now = Instant.now().getEpochSecond();
        Object[] held = {recognized, identity, root};
        String[] prefixes = {"recognized_issuer_", "identity_", "root_"};
        for (int i = 0; i < held.length; i++) {
            if (held[i] == null) continue;
            boolean over = true;
            try {
                String until = JsonReader.string(held[i], "validUntil");
                over = now - ProtocolTime.parseProtocolTime(until).getEpochSecond() > skew;
            } catch (ProtocolTime.ProtocolTimeException e) {
                over = true;
            }
            if (over) return prefixes[i] + "expired";
        }
        return null;
    }
}
