package com.vouchprotocol.core;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.StringJoiner;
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

    // Keys from outside are checked here, so no way of loading them can skip it.
    // Package-private: only AgentIdentity, in this package, derives from this
    // class. The methods are final, so it signs and verifies exactly as this does.
    VouchAgent(String did, String seedB64, String publicB64, int defaultExpirySeconds) {
        this(did, seedB64, publicB64, defaultExpirySeconds, false);
    }

    private VouchAgent(String did, String seedB64, String publicB64, int defaultExpirySeconds, boolean freshKeys) {
        this.did = did;
        this.seedB64 = seedB64;
        this.publicB64 = publicB64;
        this.defaultExpirySeconds = defaultExpirySeconds;
        if (!freshKeys && !checksWhatItSigns()) {
            throw new VouchAgentException("the DID, the seed and the public key do not belong together");
        }
    }

    // An identity can check what it signs. The core refuses a did:key that is
    // another key's, and a public key that is not the seed's. Some DIDs the core
    // does not take as a trusted name (a did:web on an IP address, say): for
    // those the one-key check shows the public key is the seed's.
    private boolean checksWhatItSigns() {
        if (did == null || seedB64 == null || !isKeyText(publicB64)) {
            return false;
        }
        try {
            String signed = sign("check", "self", "self", DEFAULT_EXPIRY_SECONDS);
            return verify(signed, StatusCheck.byCaller()).valid()
                    || (!did.startsWith("did:key:") && verifyWith(signed, publicB64));
        } catch (RuntimeException e) {
            return false;
        }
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
        return new VouchAgent(did, seed, pub, defaultExpirySeconds, true);
    }

    /**
     * Rehydrate an agent from stored key material (no new identity is minted).
     * The public key must be the seed's, and a did:key must be that key's own, or
     * this throws a {@link VouchAgentException}. Any other DID is not compared
     * with the key.
     */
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
        String signed = null;
        try {
            String unsigned = VouchCredentials.build(
                    did, action, target, resource, validFrom, validUntil, credentialId);
            signed = Vouch.sign(unsigned, seedB64, signerMethod(did), validFrom);
            return signed;
        } finally {
            if (Telemetry.enabled()) {
                Map<String, Object> intent = new LinkedHashMap<>();
                intent.put("action", action);
                intent.put("target", target);
                intent.put("resource", resource);
                Telemetry.signed(did, intent, signed);
            }
        }
    }

    /**
     * Trust another issuer: its DID and its Ed25519 public key (base64). Only this
     * agent's own DID and the issuers named here are accepted; a did:key is
     * accepted only once it is named here with its key. Throws
     * IllegalArgumentException when the DID is empty or the key is not a 32-byte
     * key in base64.
     */
    public final synchronized void trust(String issuerDid, String issuerPublicB64) {
        if (issuerDid == null || issuerDid.isEmpty() || !isKeyText(issuerPublicB64)) {
            throw new IllegalArgumentException("trust needs a DID and its public key");
        }
        trusted.put(issuerDid, issuerPublicB64);
    }

    /**
     * Verify a credential with the core's decision, the same rules as every other
     * SDK. True only when all of this holds: the issuer is this agent or one it
     * trusts ({@link #trust}), under the pinned key; the proof, the issuer binding,
     * the validity window and any delegation chain hold; a short-lived credential
     * is shown for the first time; and the credential names no status list. For one
     * that does, pass a {@link StatusCheck}. It does not compare the credential
     * with the call you are about to run: read its action, target and resource for
     * that.
     */
    public final boolean verify(String credentialJson) {
        return verify(credentialJson, StatusCheck.NO_LISTS).valid();
    }

    /**
     * The same, with the status lists you fetched ({@link StatusCheck#lists}) or
     * with the status left to your own code ({@link StatusCheck#byCaller}), and
     * with the reason of a refusal.
     */
    public final synchronized VerifyOutcome verify(String credentialJson, StatusCheck status) {
        StringBuilder keys = new StringBuilder("{");
        keys.append(VouchCredentials.str(did)).append(':').append(VouchCredentials.str(jwkText(publicB64)));
        for (Map.Entry<String, String> e : trusted.entrySet()) {
            if (e.getKey().equals(did)) continue;
            keys.append(',').append(VouchCredentials.str(e.getKey())).append(':')
                    .append(VouchCredentials.str(jwkText(e.getValue())));
        }
        keys.append('}');
        // No StatusCheck at all is the same as one with no lists.
        StatusCheck check = status == null ? StatusCheck.NO_LISTS : status;
        String request = "{\"credential\":" + VouchCredentials.str(credentialJson)
                + ",\"now\":" + VouchCredentials.str(iso(Instant.now()))
                + ",\"clockSkewSeconds\":30,\"trustedKeys\":" + keys
                + ",\"requireTrustedIssuer\":true,\"statusLists\":" + readableLists(check)
                + ",\"checkStatus\":" + (check.statusLists != null) + "}";
        String answer;
        try {
            answer = Vouch.verifyDecision(request);
        } catch (RuntimeException e) {
            return spanned(VerifyOutcome.refused(e.getMessage()), null, credentialJson);
        }
        return spanned(accept(answer), answer, credentialJson);
    }

    // Put the outcome on a span, and give it back unchanged.
    private static VerifyOutcome spanned(VerifyOutcome outcome, String answer, String credential) {
        if (Telemetry.enabled()) {
            Object passport = null;
            if (outcome.valid()) {
                passport = JsonReader.member(JsonReader.parse(answer), "passport");
            }
            Telemetry.verified(outcome.valid(), outcome.reason(), passport, credential);
        }
        return outcome;
    }

    // The statusLists object of a request, as JSON text. A list that cannot be
    // read is left out, and for it the core says status_unavailable.
    private static String readableLists(StatusCheck check) {
        StringJoiner lists = new StringJoiner(",", "{", "}");
        if (check.statusLists != null) {
            for (Map.Entry<String, String> e : check.statusLists.entrySet()) {
                if (e.getKey() == null || !isReadableList(e.getValue())) continue;
                lists.add(VouchCredentials.str(e.getKey()) + ":" + e.getValue());
            }
        }
        return lists.toString();
    }

    // True when the core reads the text as one JSON object with no key named
    // twice. The grant digest is the core's strictest reader, and only that read
    // is wanted here, so the digest itself is dropped.
    private static boolean isOneJsonObject(String text) {
        if (text == null || text.indexOf('\0') >= 0) {
            return false;
        }
        try {
            Vouch.grantDigest(text);
            return true;
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    // True when a status list can go into a verify request: it is one JSON object
    // (isOneJsonObject), and it still reads where it will sit in the request, two
    // levels down, so a page too deep for the request is left out.
    private static boolean isReadableList(String text) {
        return isOneJsonObject(text) && isOneJsonObject("{\"a\":{\"b\":" + text + "}}");
    }

    /**
     * Read the core's answer to a verify request, and mark a credential for one
     * use as used. Only a whole answer is a yes: a part that is missing, or is not
     * what the core sends, is a refusal.
     */
    final synchronized VerifyOutcome accept(String answer) {
        if (!isOneJsonObject(answer)) {
            return VerifyOutcome.refused(null);
        }
        Object decision;
        try {
            decision = JsonReader.parse(answer);
        } catch (RuntimeException e) {
            return VerifyOutcome.refused(null);
        }
        if (!Boolean.TRUE.equals(JsonReader.member(decision, "valid"))) {
            return VerifyOutcome.refused(JsonReader.string(decision, "reason"));
        }
        Object replay = JsonReader.member(decision, "replay");
        String key = JsonReader.string(replay, "key");
        Object singleUse = JsonReader.member(replay, "singleUse");
        Object expiresAt = JsonReader.member(replay, "expiresAt");
        if (key == null || key.isEmpty() || !(singleUse instanceof Boolean)
                || !(expiresAt instanceof Double) || !Double.isFinite((Double) expiresAt)) {
            return VerifyOutcome.refused(null);
        }
        double keepUntil = (Double) expiresAt;
        // Read once more here: a credential that ended while it was being
        // checked is refused.
        double now = markClock.getAsDouble();
        if (keepUntil < now) {
            return VerifyOutcome.refused(null);
        }
        if (!Boolean.TRUE.equals(singleUse)) {
            return VerifyOutcome.GOOD;
        }
        // The core keeps a key until validUntil plus the largest skew any
        // verifier may allow (120 s); this agent allows 30 s.
        final double largestSkew = 120, skew = 30;
        if (keepUntil - largestSkew + skew < now) {
            return VerifyOutcome.refused(null);
        }
        if (!seen.remember(key, keepUntil, now)) {
            return VerifyOutcome.refused("this credential was already used");
        }
        return VerifyOutcome.GOOD;
    }

    /**
     * Check a credential's signature and validity window under one key (base64),
     * with no issuer check, no replay memory and no look at a status list. Prefer
     * {@link #verify}, which pins the issuer.
     */
    @SuppressWarnings("unchecked")
    public static boolean verifyWith(String credentialJson, String publicB64) {
        String result = Vouch.verify(credentialJson, publicB64, iso(Instant.now()), 30);
        Object parsed = JsonReader.parse(result);
        return parsed instanceof Map && Boolean.TRUE.equals(((Map<String, Object>) parsed).get("valid"));
    }

    // True when the text is a 32-byte key in base64 or base64url: 43 letters of
    // those alphabets, and at most one "=" after them. The last letter holds only
    // the key's last 4 bits, so it is one of the 16 letters whose 2 low bits are
    // zero. Each key then has one text, as the Python reference reads it.
    static boolean isKeyText(String b64) {
        if (b64 == null) {
            return false;
        }
        String x = b64.endsWith("=") ? b64.substring(0, b64.length() - 1) : b64;
        if (x.length() != 43) {
            return false;
        }
        for (int i = 0; i < x.length(); i++) {
            char ch = x.charAt(i);
            boolean letter = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
            if (!letter && ch != '+' && ch != '/' && ch != '-' && ch != '_') {
                return false;
            }
        }
        return "AEIMQUYcgkosw048".indexOf(x.charAt(42)) >= 0;
    }

    // An Ed25519 key (base64) as JWK text, the form trustedKeys takes.
    private static String jwkText(String publicKeyB64) {
        if (!isKeyText(publicKeyB64)) {
            throw new VouchAgentException("the public key is not a 32-byte key in base64");
        }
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
