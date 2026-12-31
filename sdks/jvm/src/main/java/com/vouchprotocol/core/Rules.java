package com.vouchprotocol.core;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Rules written in code, checked exactly as {@code vouch-policy.json} is.
 *
 * <pre>
 *   Rules rules = new Rules()
 *       .target("crm")
 *       .trustedRoot(boss.did())
 *       .allow("read_customer", "customers/**");
 *   Guard gate = new Guard(rules);
 * </pre>
 *
 * Each method gives back new rules and leaves the old ones as they were, so
 * keep what it returns. Nothing is allowed by default, and with nobody trusted
 * nobody may call. A mistake fails at the line that made it, with the message
 * the policy file would get.
 */
public final class Rules {

    static final String SOURCE = "<rules>";

    private static final String ROOT_TWICE = "name the trusted root once";

    private final Map<String, Object> document;
    private final GuardNative.Core core;

    /** Rules that trust nobody and allow nothing. */
    public Rules() {
        this(GuardNative.CORE);
    }

    Rules(GuardNative.Core core) {
        this(JsonReader.objectStrict("{\"version\":1,\"rules\":[]}"), core);
    }

    private Rules(Map<String, Object> document, GuardNative.Core core) {
        this.document = document;
        this.core = core;
    }

    /**
     * The name callers sign for. A rule that names no target is for this one.
     *
     * @param target such as the name of your service
     * @return the new rules
     */
    public Rules target(String target) {
        return with("target", target, "target is given twice");
    }

    /**
     * Whose grants a caller may act under.
     *
     * @param dids one DID or more
     * @return the new rules
     */
    public Rules trustedRoot(String... dids) {
        return trustedRoot(Arrays.asList(dids));
    }

    /**
     * Whose grants a caller may act under.
     *
     * @param dids the DIDs. An empty list trusts nobody.
     * @return the new rules
     */
    public Rules trustedRoot(Collection<String> dids) {
        return trust(Collections.singletonMap("roots", dids), ROOT_TWICE);
    }

    /**
     * Who may call on their own, with no grant.
     *
     * @param dids one DID or more
     * @return the new rules
     */
    public Rules issuers(String... dids) {
        return trust(Collections.singletonMap("issuers", Arrays.asList(dids)), "issuers is given twice");
    }

    /**
     * Pin the keys of a DID: its Ed25519 key and its ML-DSA key, as Multikeys
     * ("z..." and "u..."). A did:key names only its Ed25519 key, so the guard
     * needs the ML-DSA key pinned here to check a post-quantum proof.
     *
     * @param did the DID
     * @param ed25519 its Ed25519 key, "z..."
     * @param mldsa its ML-DSA key, "u...", or null when it has none
     * @return the new rules
     * @throws PolicyException the keys of this DID are pinned already
     */
    public Rules trustKey(String did, String ed25519, String mldsa) {
        Map<String, Object> trust = new LinkedHashMap<>();
        if (document.containsKey("trust")) trust.putAll(GuardNative.object(document.get("trust")));
        Map<String, Object> keys = new LinkedHashMap<>();
        if (trust.containsKey("keys")) keys.putAll(GuardNative.object(trust.get("keys")));
        if (keys.containsKey(did)) throw new PolicyException("the keys of " + did + " are pinned twice: pin them once");
        Map<String, Object> pin = new LinkedHashMap<>();
        pin.put("ed25519", ed25519);
        if (mldsa != null) pin.put("mldsa", mldsa);
        keys.put(did, pin);
        trust.put("keys", keys);
        Map<String, Object> next = new LinkedHashMap<>(document);
        next.put("trust", trust);
        return checked(next);
    }

    /** {@link #trustKey(String, String, String)} with the Ed25519 key alone. */
    public Rules trustKey(String did, String ed25519) {
        return trustKey(did, ed25519, null);
    }

    /**
     * {@link #trustKey(String, String, String)} for an identity you hold: its
     * DID, its Ed25519 key, and its ML-DSA key when it has one.
     */
    public Rules trustKey(AgentIdentity identity) {
        java.util.Objects.requireNonNull(identity, "identity");
        StringBuilder standard = new StringBuilder(identity.publicKeyB64().replace('-', '+').replace('_', '/'));
        while (standard.length() % 4 != 0) standard.append('=');
        String ed25519 = Multikey.encodeEd25519Public(java.util.Base64.getDecoder().decode(standard.toString()));
        String key = identity.mldsaPublicKeyB64();
        String mldsa = key == null ? null : Multikey.encodeMldsaPublic(java.util.Base64.getDecoder().decode(key));
        return trustKey(identity.did(), ed25519, mldsa);
    }

    /**
     * Any other part of a policy file, such as {@code checks} or
     * {@code credential}, as the file writes it.
     *
     * @param name the part's name
     * @param value its members: maps, lists, text, numbers and booleans
     * @return the new rules
     */
    public Rules section(String name, Map<String, ?> value) {
        if ("rules".equals(name)) {
            throw new PolicyException(SOURCE + ": add rules with allow(...), one at a time");
        }
        String twice = name + " is given twice";
        return "trust".equals(name) ? trust(value, twice) : with(name, value, twice);
    }

    /**
     * Also allow an action on a resource, for every caller the rules trust.
     *
     * @param action the tool or action name, or {@code *} for any
     * @param resource what it may act on, such as {@code reports/**} (any depth) or {@code reports/*} (one level)
     * @return the new rules
     */
    public Rules allow(String action, String resource) {
        return allow(action, resource, new Allow());
    }

    /**
     * Also allow an action on a resource, with more said about it.
     *
     * @param action the tool or action name, or {@code *} for any
     * @param resource what it may act on
     * @param options whose calls the rule is for, and what else it says
     * @return the new rules
     */
    public Rules allow(String action, String resource, Allow options) {
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("action", action);
        if (options.target != null) entry.put("target", options.target);
        entry.put("resource", resource);
        if (options.tier != null) entry.put("tier", options.tier);
        if (options.id != null) entry.put("id", options.id);
        if (options.except != null) entry.put("except", options.except);
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("fn", "allow");
        request.put("document", document);
        request.put("did", options.did);
        request.put("entry", entry);
        Map<String, Object> answer = GuardNative.askOrFail(core::policyRules, request, SOURCE);
        if (!(answer.get("document") instanceof Map)) {
            throw new PolicyException(SOURCE + ": the Vouch Protocol library gave no usable answer (no document)");
        }
        return new Rules(GuardNative.object(answer.get("document")), core);
    }

    /** What more a rule can say. */
    public static final class Allow {
        private String did = "*";
        private String target;
        private String tier;
        private String id;
        private Collection<String> except;

        /** A rule for every caller the rules trust. */
        public Allow() {}

        /**
         * Whose calls the rule is for.
         *
         * @param did the caller's DID, or {@code *} for every caller the rules trust
         * @return this
         */
        public Allow did(String did) {
            this.did = did;
            return this;
        }

        /**
         * The target, when it is not the one the rules name.
         *
         * @param target the target
         * @return this
         */
        public Allow target(String target) {
            this.target = target;
            return this;
        }

        /**
         * How much is at stake.
         *
         * @param tier {@code routine}, {@code sensitive} or {@code critical}
         * @return this
         */
        public Allow tier(String tier) {
            this.tier = tier;
            return this;
        }

        /**
         * A name for the rule, shown in every decision it makes.
         *
         * @param id the name
         * @return this
         */
        public Allow id(String id) {
            this.id = id;
            return this;
        }

        /**
         * What the rule leaves out. It is refused for everyone.
         *
         * @param resources patterns such as {@code reports/private/**}
         * @return this
         */
        public Allow except(String... resources) {
            this.except = Arrays.asList(resources);
            return this;
        }
    }

    /**
     * The policy these rules are.
     *
     * @return the policy
     * @throws PolicyException when VOUCH_REPLAY_STORE names a store that cannot be used
     */
    public Policy policy() {
        return read(document, System.getenv("VOUCH_REPLAY_STORE"));
    }

    /**
     * The rules as {@code vouch-policy.json} holds them, for when they outgrow
     * the code.
     *
     * @return JSON text
     */
    public String toJson() {
        return GuardNative.write(document);
    }

    private Rules trust(Map<String, ?> more, String twice) {
        Map<String, Object> trust = new LinkedHashMap<>();
        if (document.containsKey("trust")) {
            trust.putAll(GuardNative.object(document.get("trust")));
        }
        for (Map.Entry<String, ?> e : more.entrySet()) {
            if (trust.containsKey(e.getKey())) {
                throw new PolicyException(SOURCE + ": " + ("roots".equals(e.getKey()) ? ROOT_TWICE : twice));
            }
            trust.put(e.getKey(), e.getValue());
        }
        Map<String, Object> next = new LinkedHashMap<>(document);
        next.put("trust", trust);
        return checked(next);
    }

    private Rules with(String name, Object value, String twice) {
        if (document.containsKey(name)) {
            throw new PolicyException(SOURCE + ": " + twice);
        }
        Map<String, Object> next = new LinkedHashMap<>(document);
        next.put(name, value);
        return checked(next);
    }

    /** A copy that nobody can change, once the file's own checks have passed it. */
    private Rules checked(Map<String, Object> next) {
        Map<String, Object> copy;
        try {
            copy = JsonReader.objectStrict(GuardNative.write(next));
        } catch (RuntimeException e) {
            throw new PolicyException(SOURCE + ": holds a value a policy file cannot hold (" + e.getMessage() + ")", e);
        }
        read(copy, null);
        return new Rules(copy, core);
    }

    private Policy read(Map<String, Object> document, String replayStoreEnv) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("document", document);
        return Policy.read(request, SOURCE, null, core, replayStoreEnv);
    }
}
