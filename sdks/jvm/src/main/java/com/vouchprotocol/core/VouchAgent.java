package com.vouchprotocol.core;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.function.DoubleSupplier;

/**
 * Ergonomic developer-experience layer over {@link Vouch}.
 *
 * Mirrors the Agent helper in the Python and TypeScript SDKs: one object that
 * holds an identity and signs and verifies, so callers do not build credential
 * JSON or pass seeds and public keys around by hand. The credential it produces
 * is the same wire format every Vouch Protocol SDK uses; this class only adds ergonomics
 * over the existing core calls in {@link Vouch}.
 *
 * <pre>
 *   VouchAgent agent = VouchAgent.create("agent.example");
 *   String signed = agent.sign("read", "did:web:files", "https://files/x");
 *   boolean ok = agent.verify(signed);
 *   agent.did();
 * </pre>
 *
 * With a domain the identity is {@code did:web:<domain>}; without one it is a
 * self-certifying {@code did:key}. The credential body is built in-language, the
 * same way the Python, TypeScript, and Go SDKs build it, and signed through the
 * core.
 *
 * {@link AgentIdentity} is the clearer name for this class. It is a
 * VouchAgent, so it works everywhere a VouchAgent is taken.
 */
public class VouchAgent {

    static final int DEFAULT_EXPIRY_SECONDS = 300;

    private final String did;
    private final String seedB64;
    private final String publicB64;
    private final int defaultExpirySeconds;
    // Issuers this agent trusts (DID to base64 Ed25519 key), and the short-lived
    // credentials it has accepted (replay key to keep-until, epoch seconds).
    private final Map<String, String> trusted = new HashMap<>();
    private final ReplayMemory seen = new ReplayMemory();
    // The clock the replay mark reads, in seconds since the epoch, with the
    // part of a second. Tests set another one.
    DoubleSupplier markClock = () -> Instant.now().toEpochMilli() / 1000.0;

    // Package-private: only AgentIdentity, in this package, derives from this
    // class. The methods are final, so it signs and verifies exactly as this does.
    VouchAgent(String did, String seedB64, String publicB64, int defaultExpirySeconds) {
        this.did = did;
        this.seedB64 = seedB64;
        this.publicB64 = publicB64;
        this.defaultExpirySeconds = defaultExpirySeconds;
    }

    /** Mint a fresh identity. With a domain it is did:web, without one did:key. */
    public static VouchAgent create(String domain) {
        return create(domain, DEFAULT_EXPIRY_SECONDS);
    }

    public static VouchAgent create(String domain, int defaultExpirySeconds) {
        String kp = Vouch.generateEd25519();
        String seed = jsonString(kp, "seed_b64");
        String pub = jsonString(kp, "public_b64");
        String did = (domain != null && !domain.isEmpty())
                ? "did:web:" + domain
                : jsonString(kp, "did_key");
        return new VouchAgent(did, seed, pub, defaultExpirySeconds);
    }

    /** Rehydrate an agent from stored key material (no new identity is minted). */
    public static VouchAgent load(String did, String seedB64, String publicB64) {
        return new VouchAgent(did, seedB64, publicB64, DEFAULT_EXPIRY_SECONDS);
    }

    public final String did() {
        return did;
    }

    public final String publicKeyB64() {
        return publicB64;
    }

    /** Package-private: the raw seed, for same-package ergonomic layers (e.g. VouchFleet). */
    final String seedB64() {
        return seedB64;
    }

    /** Sign an intent as a Vouch Protocol credential, returning the signed credential JSON. */
    public final String sign(String action, String target, String resource) {
        return sign(action, target, resource, defaultExpirySeconds);
    }

    public final String sign(String action, String target, String resource, int validSeconds) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        String validFrom = iso(now);
        String validUntil = iso(now.plusSeconds(validSeconds));
        String credentialId = "urn:uuid:" + UUID.randomUUID();
        String unsigned = VouchCredentials.build(
                did, action, target, resource, validFrom, validUntil, credentialId);
        return Vouch.sign(unsigned, seedB64, signerMethod(did), validFrom);
    }

    /**
     * Trust another issuer: its DID and its Ed25519 public key (base64). Only this
     * agent's own DID and the issuers named here are accepted; a did:key is
     * accepted only once it is named here with its key.
     */
    public final synchronized void trust(String issuerDid, String issuerPublicB64) {
        if (issuerDid == null || issuerDid.isEmpty() || issuerPublicB64 == null || issuerPublicB64.isEmpty()) {
            throw new IllegalArgumentException("trust needs a DID and its public key");
        }
        trusted.put(issuerDid, issuerPublicB64);
    }

    /**
     * Verify a credential with the core's decision, the same rules as every other
     * SDK: the issuer must be this agent or one it trusts ({@link #trust}), under
     * the pinned key; the proof, the issuer binding and the validity window must
     * hold; and a short-lived credential is accepted once.
     */
    @SuppressWarnings("unchecked")
    public final synchronized boolean verify(String credentialJson) {
        StringBuilder keys = new StringBuilder("{");
        keys.append(VouchCredentials.str(did)).append(':').append(VouchCredentials.str(jwkText(publicB64)));
        for (Map.Entry<String, String> e : trusted.entrySet()) {
            if (e.getKey().equals(did)) continue;
            keys.append(',').append(VouchCredentials.str(e.getKey())).append(':')
                    .append(VouchCredentials.str(jwkText(e.getValue())));
        }
        keys.append('}');
        String request = "{\"credential\":" + VouchCredentials.str(credentialJson)
                + ",\"now\":" + VouchCredentials.str(iso(Instant.now()))
                + ",\"clockSkewSeconds\":30,\"trustedKeys\":" + keys
                + ",\"requireTrustedIssuer\":true,\"checkStatus\":false}";
        Map<String, Object> decision;
        try {
            decision = (Map<String, Object>) JsonReader.parse(Vouch.verifyDecision(request));
        } catch (RuntimeException e) {
            return false;
        }
        if (!Boolean.TRUE.equals(decision.get("valid"))) {
            return false;
        }
        Object replayValue = decision.get("replay");
        if (!(replayValue instanceof Map)) {
            return true;
        }
        Map<String, Object> replay = (Map<String, Object>) replayValue;
        if (!Boolean.TRUE.equals(replay.get("singleUse"))) {
            return true;
        }
        String key = String.valueOf(replay.get("key"));
        double expires = ((Number) replay.get("expiresAt")).doubleValue();
        // Read once more here: a credential that ended while it was being checked
        // is refused. The core keeps a key until validUntil plus the largest skew
        // any verifier may allow (120 s); this agent allows 30 s.
        double now = markClock.getAsDouble();
        final double largestSkew = 120, skew = 30;
        if (expires - largestSkew + skew < now) {
            return false;
        }
        return seen.remember(key, expires, now);
    }

    /**
     * Check a credential's signature and validity window under one key (base64),
     * with no issuer check and no replay memory. Prefer {@link #verify}, which
     * pins the issuer.
     */
    @SuppressWarnings("unchecked")
    public static boolean verifyWith(String credentialJson, String publicB64) {
        String result = Vouch.verify(credentialJson, publicB64, iso(Instant.now()), 30);
        Object parsed = JsonReader.parse(result);
        return parsed instanceof Map && Boolean.TRUE.equals(((Map<String, Object>) parsed).get("valid"));
    }

    // An Ed25519 key (base64) as JWK text, the form trustedKeys takes.
    private static String jwkText(String publicKeyB64) {
        String x = publicKeyB64.replace('+', '-').replace('/', '_').replaceAll("=+$", "");
        return "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + x + "\"}";
    }

    /**
     * Resolve the Ed25519 public key (base64) for a did:key issuer. Returns null
     * for non-did:key issuers, which need an explicit key or DID-document lookup.
     */
    public static String publicKeyForIssuer(String issuer) {
        if (issuer == null || !issuer.startsWith("did:key:")) {
            return null;
        }
        try {
            byte[] pub = Multibase.decodeEd25519DidKey(issuer);
            return Base64.getEncoder().encodeToString(pub);
        } catch (RuntimeException e) {
            return null;
        }
    }

    // -- internal helpers -----------------------------------------------------

    /**
     * The verificationMethod an Ed25519 proof by {@code did} names: a did:key
     * names its key the way the did:key method does, with the key value as the
     * fragment ({@code did:key:<mb>#<mb>}); any other DID names {@code <did>#key-1}.
     */
    public static String signerMethod(String did) {
        String prefix = "did:key:";
        if (did.startsWith(prefix)) {
            String mb = did.substring(prefix.length());
            if (!mb.isEmpty() && mb.indexOf('#') < 0) {
                return did + "#" + mb;
            }
        }
        return did + "#key-1";
    }

    static String iso(Instant instant) {
        return instant.truncatedTo(ChronoUnit.SECONDS).toString().replace("Z", "") + "Z";
    }

    /** Read a top-level string field from a JSON document. */
    static String jsonString(String json, String key) {
        String value = JsonReader.string(JsonReader.object(json), key);
        if (value == null) {
            throw new VouchAgentException("field not found: " + key);
        }
        return value;
    }

    /** Thrown when the ergonomic layer cannot parse or build a value. */
    public static final class VouchAgentException extends RuntimeException {
        public VouchAgentException(String message) {
            super(message);
        }
    }
}
