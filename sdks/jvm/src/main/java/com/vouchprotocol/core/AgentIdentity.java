package com.vouchprotocol.core;

/**
 * The clearer name for {@link VouchAgent}: it holds an identity and signs with
 * it. It is a VouchAgent and adds nothing, so it works everywhere a VouchAgent
 * is taken (such as {@link VouchFleet}), and code that uses VouchAgent keeps
 * working unchanged. The Python, TypeScript, C++, Swift, .NET and Java SDKs all
 * use this name.
 *
 * <pre>
 *   AgentIdentity agent = AgentIdentity.create("agent.example");
 *   String signed = agent.sign("read", "did:web:files", "https://files/x");
 *   boolean ok = agent.verify(signed);
 * </pre>
 */
public final class AgentIdentity extends VouchAgent {

    private AgentIdentity(String did, String seedB64, String publicB64, int defaultExpirySeconds) {
        super(did, seedB64, publicB64, defaultExpirySeconds);
    }

    private AgentIdentity(String did, String seedB64, String publicB64, int defaultExpirySeconds, boolean freshKeys) {
        super(did, seedB64, publicB64, defaultExpirySeconds, freshKeys);
    }

    /** The identity this computer saved (see {@link VouchAgent#load()}). */
    public static AgentIdentity load() {
        return load((String) null);
    }

    /** The saved identity of {@code did}. */
    public static AgentIdentity load(String did) {
        java.util.Map<String, Object> keys = savedKeys(did);
        AgentIdentity agent = new AgentIdentity((String) keys.get("did"), (String) keys.get("ed25519Seed"),
                (String) keys.get("ed25519PublicKey"), DEFAULT_EXPIRY_SECONDS, true);
        agent.adopt(postQuantumKeys(keys), null);
        return agent;
    }

    /** An identity whose key is held elsewhere (see {@link VouchAgent#fromBackend}). */
    public static AgentIdentity fromBackend(String did, String publicKey,
            java.util.function.Function<byte[], byte[]> sign) {
        AgentIdentity agent = new AgentIdentity(did, "", publicKeyOfBackend(publicKey, sign),
                DEFAULT_EXPIRY_SECONDS, true);
        agent.adopt(new java.util.LinkedHashMap<>(), sign);
        agent.checkBackend();
        return agent;
    }

    /**
     * Mint a fresh identity. With a domain it is did:web, without one (null) did:key.
     *
     * @param domain the did:web domain, or null for a did:key
     * @return the new identity
     */
    public static AgentIdentity create(String domain) {
        return create(domain, DEFAULT_EXPIRY_SECONDS);
    }

    /**
     * Mint a fresh identity whose credentials last the given number of seconds by default.
     *
     * @param domain the did:web domain, or null for a did:key
     * @param defaultExpirySeconds how long a credential it signs lasts, unless sign is told otherwise
     * @return the new identity
     */
    public static AgentIdentity create(String domain, int defaultExpirySeconds) {
        VouchAgent fresh = VouchAgent.create(domain, defaultExpirySeconds);
        AgentIdentity agent = new AgentIdentity(fresh.did(), fresh.seedB64(), fresh.publicKeyB64(),
                defaultExpirySeconds, true);
        agent.adopt(fresh.heldKeys(), null);
        return agent;
    }

    /**
     * Rehydrate an identity from stored key material (no new identity is minted).
     *
     * @param did the identity's DID
     * @param seedB64 its Ed25519 seed, base64
     * @param publicB64 its Ed25519 public key, base64
     * @return the identity
     */
    public static AgentIdentity load(String did, String seedB64, String publicB64) {
        return new AgentIdentity(did, seedB64, publicB64, DEFAULT_EXPIRY_SECONDS);
    }
}
